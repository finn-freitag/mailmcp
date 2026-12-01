"""Building and sending mails via SMTP (+ optional IMAP 'Sent' copy)."""
from __future__ import annotations

import asyncio
import imaplib
import re
import smtplib
import ssl
import time
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid
from html import unescape
from html.parser import HTMLParser
from typing import Iterable

from .db import Account, Message
from .security import decrypt


# ---------------------------------------------------------------- html -> text
class _TextExtractor(HTMLParser):
    BLOCK = {"p", "div", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "table", "ul", "ol", "blockquote", "section"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.skip = 0
        self.href: list[str | None] = []

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "head", "title"):
            self.skip += 1
        elif tag == "br":
            self.out.append("\n")
        elif tag == "li":
            self.out.append("\n• ")
        elif tag in self.BLOCK:
            self.out.append("\n\n")
        elif tag == "a":
            self.href.append(dict(attrs).get("href"))
        elif tag == "img":
            alt = dict(attrs).get("alt")
            if alt:
                self.out.append(f"[{alt}]")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head", "title"):
            self.skip = max(0, self.skip - 1)
        elif tag in self.BLOCK:
            self.out.append("\n\n")
        elif tag == "a" and self.href:
            href = self.href.pop()
            if href and href.startswith(("http://", "https://", "mailto:")):
                self.out.append(f" ({href.removeprefix('mailto:')})")

    def handle_data(self, data):
        if not self.skip:
            self.out.append(re.sub(r"\s+", " ", data))


def html_to_text(html: str) -> str:
    p = _TextExtractor()
    p.feed(html)
    text = "".join(p.out)
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n[ \t]+", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return unescape(text).strip()


def text_of(msg: Message) -> str:
    if msg.body_text:
        return msg.body_text
    if msg.body_html:
        return html_to_text(msg.body_html)
    return ""


def _addr_list(recipients: Iterable[dict]) -> list[str]:
    return [formataddr((r.get("name") or "", r["email"])) for r in recipients]


# --------------------------------------------------------------- build / send
def build_email(msg: Message, account: Account) -> EmailMessage:
    em = EmailMessage()
    em["From"] = formataddr((account.display_name or "", account.email))
    if msg.to_json:
        em["To"] = ", ".join(_addr_list(msg.to_json))
    if msg.cc_json:
        em["Cc"] = ", ".join(_addr_list(msg.cc_json))
    em["Subject"] = msg.subject or ""
    em["Date"] = formatdate(localtime=True)
    domain = account.email.rsplit("@", 1)[-1]
    em["Message-ID"] = msg.message_id_header or make_msgid(domain=domain)
    if msg.reply_to:
        em["Reply-To"] = msg.reply_to
    if msg.in_reply_to:
        em["In-Reply-To"] = msg.in_reply_to
        em["References"] = msg.references or msg.in_reply_to
    elif msg.references:
        em["References"] = msg.references
    em["X-Mailer"] = "MailMCP"

    em.set_content(text_of(msg) or " ")
    if msg.body_html:
        em.add_alternative(msg.body_html, subtype="html")
        inline = [a for a in msg.attachments if a.inline and a.content_id]
        if inline:
            html_part = em.get_payload()[-1]
            for a in inline:
                maintype, _, subtype = a.content_type.partition("/")
                html_part.add_related(
                    a.data, maintype=maintype or "application", subtype=subtype or "octet-stream",
                    cid=f"<{a.content_id}>", filename=a.filename,
                )
    for a in msg.attachments:
        if a.inline and a.content_id and msg.body_html:
            continue
        maintype, _, subtype = a.content_type.partition("/")
        em.add_attachment(
            a.data, maintype=maintype or "application", subtype=subtype or "octet-stream", filename=a.filename
        )
    return em


def _smtp_connect(account: Account, timeout: float = 30) -> smtplib.SMTP:
    ctx = ssl.create_default_context()
    if account.smtp_security == "ssl":
        smtp: smtplib.SMTP = smtplib.SMTP_SSL(account.smtp_host, account.smtp_port, timeout=timeout, context=ctx)
    else:
        smtp = smtplib.SMTP(account.smtp_host, account.smtp_port, timeout=timeout)
        smtp.ehlo()
        if account.smtp_security == "starttls":
            smtp.starttls(context=ctx)
            smtp.ehlo()
    if account.smtp_username:
        smtp.login(account.smtp_username, decrypt(account.smtp_password_enc) or "")
    return smtp


def _send_sync(em: EmailMessage, account: Account, rcpts: list[str]) -> None:
    with _smtp_connect(account) as smtp:
        smtp.send_message(em, from_addr=account.email, to_addrs=rcpts)


def _imap_append_sync(em: EmailMessage, account: Account) -> None:
    host = account.imap_host or account.smtp_host
    user = account.imap_username or account.smtp_username
    pw = decrypt(account.imap_password_enc) or decrypt(account.smtp_password_enc) or ""
    with imaplib.IMAP4_SSL(host, account.imap_port or 993, ssl_context=ssl.create_default_context(), timeout=30) as im:
        im.login(user or account.email, pw)
        folder = account.imap_sent_folder or "Sent"
        if " " in folder and not folder.startswith('"'):
            folder = f'"{folder}"'
        typ, data = im.append(folder, "\\Seen", imaplib.Time2Internaldate(time.time()), em.as_bytes())
        if typ != "OK":
            raise RuntimeError(f"IMAP APPEND failed: {data!r}")


async def send_message(msg: Message) -> tuple[str, str | None]:
    """Send `msg`. Returns (message_id_header, imap_warning). Raises on SMTP failure."""
    account = msg.account
    em = build_email(msg, account)
    rcpts = [r["email"] for r in msg.all_recipients]
    if not rcpts:
        raise ValueError("Mail has no recipients")
    await asyncio.to_thread(_send_sync, em, account, rcpts)
    warning = None
    if account.imap_enabled:
        try:
            await asyncio.to_thread(_imap_append_sync, em, account)
        except Exception as e:  # sent anyway; just report
            warning = f"Mail sent, but saving to IMAP folder failed: {e}"
    return str(em["Message-ID"]), warning


async def send_raw(account: Account, em: EmailMessage, rcpts: list[str]) -> None:
    if "From" not in em:
        em["From"] = formataddr((account.display_name or "", account.email))
    if "Date" not in em:
        em["Date"] = formatdate(localtime=True)
    if "Message-ID" not in em:
        em["Message-ID"] = make_msgid(domain=account.email.rsplit("@", 1)[-1])
    await asyncio.to_thread(_send_sync, em, account, rcpts)


async def test_smtp(account: Account) -> None:
    def _t():
        with _smtp_connect(account, timeout=15) as smtp:
            smtp.noop()

    await asyncio.to_thread(_t)

"""Notification channels: ntfy (default), e-mail, custom HTTP webhook."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
from email.message import EmailMessage
from typing import Any

import httpx
import nh3
from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import mailer
from .contacts import describe_full
from .db import Account, Message, NotificationChannel, base_url
from .security import decrypt

log = logging.getLogger("mailmcp.notify")

_tpl = Environment(
    loader=FileSystemLoader(str(__import__("pathlib").Path(__file__).parent / "templates")),
    autoescape=select_autoescape(["html"]),
)

DEFAULT_NTFY_SERVER = "https://ntfy.sh"
APPROVAL_EVENTS = ("approval_requested", "draft_updated")


def links(db: Session, msg: Message) -> dict[str, str]:
    b = base_url(db)
    return {
        "review_url": f"{b}/r/{msg.review_token}",
        "approve_url": f"{b}/a/{msg.approve_token}",
        "deny_url": f"{b}/d/{msg.deny_token}",
    }


def preview_text(msg: Message, n: int = 200) -> str:
    t = " ".join(mailer.text_of(msg).split())
    return t if len(t) <= n else t[: n - 1].rstrip() + "…"


def recipients_line(msg: Message) -> str:
    return ", ".join(describe_full(r) for r in msg.all_recipients)


def payload(db: Session, msg: Message, event: str = "approval_requested") -> dict[str, Any]:
    atts = msg.visible_attachments
    return {
        "event": event,
        "id": msg.id,
        "status": msg.status,
        "version": msg.version or 1,
        "account": {"id": msg.account.id, "name": msg.account.name, "email": msg.account.email},
        "agent": msg.api_key.name if msg.api_key else None,
        "from": msg.account.from_header,
        "to": [describe_full(r) for r in msg.to_json or []],
        "cc": [describe_full(r) for r in msg.cc_json or []],
        "bcc": [describe_full(r) for r in msg.bcc_json or []],
        "subject": msg.subject,
        "preview": preview_text(msg, 500),
        "format": "html" if msg.body_html else "text",
        "attachments": [{"filename": a.filename, "content_type": a.content_type, "size": a.size} for a in atts],
        "attachment_count": len(atts),
        "created_at": msg.created_at.isoformat() if msg.created_at else None,
        "expires_at": msg.expires_at.isoformat() if msg.expires_at else None,
        **links(db, msg),
    }


# ------------------------------------------------------------------ ntfy
def _ntfy_auth(cfg: dict[str, Any]) -> dict[str, str]:
    tok = decrypt(cfg.get("token_enc"))
    if tok:
        return {"Authorization": f"Bearer {tok}"}
    return {}


async def _ntfy(db: Session, ch: NotificationChannel, msg: Message, event: str) -> None:
    cfg = ch.config or {}
    server = (cfg.get("server") or DEFAULT_NTFY_SERVER).rstrip("/")
    lk = links(db, msg)
    atts = msg.visible_attachments
    body = f"To: {recipients_line(msg)}\n"
    if len(_accounts_count(db)) > 1:
        body = f"From: {msg.account.email}\n" + body
    body += f"Subject: {msg.subject or '(no subject)'}\n\n{preview_text(msg, 180)}"
    if atts:
        body += f"\n\n📎 {len(atts)} attachment{'s' if len(atts) != 1 else ''}"
    data: dict[str, Any] = {
        "topic": cfg.get("topic"),
        "message": body,
        "click": lk["review_url"],
        "tags": ["email"],
    }
    if event in APPROVAL_EVENTS:
        agent = f" by {msg.api_key.name}" if msg.api_key else ""
        data["title"] = (f"Updated draft (rev. {msg.version}){agent} – approve?" if event == "draft_updated"
                         else f"Approve email{agent}?")
        data["priority"] = int(cfg.get("priority") or 4)
        if cfg.get("button_mode") == "http":
            data["actions"] = [
                {"action": "http", "label": "Approve", "url": lk["approve_url"], "method": "POST", "clear": True},
                {"action": "http", "label": "Deny", "url": lk["deny_url"], "method": "POST", "clear": True},
            ]
        else:
            data["actions"] = [
                {"action": "view", "label": "Approve", "url": lk["approve_url"], "clear": True},
                {"action": "view", "label": "Deny", "url": lk["deny_url"], "clear": True},
            ]
    else:
        data["title"] = ("Email sent" if msg.status == "sent" else f"Email {msg.status}") + (
            f" by {msg.api_key.name}" if msg.api_key else "")
        data["priority"] = 3 if msg.status == "sent" else 4
        data["tags"] = ["email", "white_check_mark" if msg.status == "sent" else "warning"]
    async with httpx.AsyncClient(timeout=20) as http:
        r = await http.post(server, json=data, headers=_ntfy_auth(cfg))
        r.raise_for_status()


def _accounts_count(db: Session) -> list[int]:
    return list(db.scalars(select(Account.id)))


# ------------------------------------------------------------------ email
def _safe_html(html: str) -> str:
    return nh3.clean(
        html,
        tags=nh3.ALLOWED_TAGS | {"font", "center", "span", "div", "table", "tbody", "thead", "tr", "td", "th",
                                 "img", "hr"},
        generic_attribute_prefixes={"data-"},
        attributes={"*": {"style", "align", "width", "height", "bgcolor", "color", "class"},
                    "a": {"href", "title"}, "img": {"src", "alt", "width", "height"},
                    "td": {"colspan", "rowspan", "valign"}, "th": {"colspan", "rowspan", "valign"},
                    "font": {"face", "size", "color"}},
        url_schemes={"http", "https", "mailto", "data"},
    )


async def _email(db: Session, ch: NotificationChannel, msg: Message, event: str) -> None:
    cfg = ch.config or {}
    account = db.get(Account, int(cfg.get("account_id") or 0))
    if account is None:
        raise RuntimeError("Notification e-mail channel: sending account not found")
    to = cfg.get("to")
    if not to:
        raise RuntimeError("Notification e-mail channel: no recipient configured")
    ctx = {
        "msg": msg,
        "event": event,
        "recipients": {k: [describe_full(r) for r in getattr(msg, k) or []] for k in ("to_json", "cc_json", "bcc_json")},
        "html_body": _safe_html(msg.body_html) if msg.body_html else None,
        "text_body": mailer.text_of(msg),
        "attachments": msg.visible_attachments,
        **links(db, msg),
    }
    em = EmailMessage()
    em["To"] = to
    prefix = {"approval_requested": "[Approval needed]", "draft_updated": f"[Approval needed – updated, rev. {msg.version}]"
              }.get(event, f"[{msg.status.capitalize()}]")
    em["Subject"] = f"{prefix} {msg.subject or '(no subject)'}"
    em["X-MailMCP-Message"] = msg.id
    plain = _tpl.get_template("notify_email.txt").render(**ctx)
    html = _tpl.get_template("notify_email.html").render(**ctx)
    em.set_content(plain)
    em.add_alternative(html, subtype="html")
    await mailer.send_raw(account, em, [a.strip() for a in to.split(",") if a.strip()])


# ------------------------------------------------------------------ webhook
async def _webhook(db: Session, ch: NotificationChannel, msg: Message, event: str) -> None:
    cfg = ch.config or {}
    url = cfg.get("url")
    if not url:
        raise RuntimeError("Webhook URL missing")
    body = json.dumps(payload(db, msg, event), ensure_ascii=False).encode()
    headers = {"Content-Type": "application/json", "User-Agent": "MailMCP/1.0", "X-MailMCP-Event": event}
    for line in (cfg.get("headers") or "").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    secret = decrypt(cfg.get("secret_enc"))
    if secret:
        headers["X-MailMCP-Signature"] = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    async with httpx.AsyncClient(timeout=20) as http:
        r = await http.request(cfg.get("method") or "POST", url, content=body, headers=headers)
        r.raise_for_status()


HANDLERS = {"ntfy": _ntfy, "email": _email, "webhook": _webhook}


async def send_channel(db: Session, ch: NotificationChannel, msg: Message, event: str) -> None:
    await HANDLERS[ch.kind](db, ch, msg, event)


async def dispatch(db: Session, msg: Message, event: str = "approval_requested") -> list[str]:
    """Notify all applicable enabled channels. Returns a log of results."""
    results = []
    channels = db.scalars(select(NotificationChannel).where(NotificationChannel.enabled.is_(True))).all()
    for ch in channels:
        if not ch.applies_to(msg.account_id):
            continue
        if event not in APPROVAL_EVENTS and not ch.notify_direct_sends:
            continue
        try:
            await send_channel(db, ch, msg, event)
            results.append(f"{ch.name} ({ch.kind}): ok")
        except Exception as e:
            log.warning("Notification via %s failed: %s", ch.name, e)
            results.append(f"{ch.name} ({ch.kind}): FAILED - {e}")
    return results

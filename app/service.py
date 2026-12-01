"""Core workflow: create drafts, approve / deny, send, expire."""
from __future__ import annotations

import asyncio
import base64
import binascii
import logging
import mimetypes
from datetime import timedelta
from typing import Any

from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from . import callbacks, config, mailer, notify
from .contacts import resolve_many
from .db import Account, ApiKey, Attachment, Message, get_setting, utcnow
from .security import encrypt, token

log = logging.getLogger("mailmcp.service")


class DraftError(ValueError):
    pass


def needs_review(account: Account, key: ApiKey | None) -> bool:
    return bool(account.require_review or (key is not None and key.force_review))


def _decode_attachments(items: list[dict[str, Any]] | None) -> list[Attachment]:
    out: list[Attachment] = []
    total = 0
    for i, a in enumerate(items or []):
        fn = (a.get("filename") or f"attachment-{i + 1}").replace("/", "_").replace("\\", "_")
        raw = a.get("content_base64")
        text = a.get("content_text")
        if raw:
            try:
                data = base64.b64decode(raw, validate=False)
            except (binascii.Error, ValueError) as e:
                raise DraftError(f"Attachment '{fn}': invalid base64 ({e})") from e
        elif text is not None:
            data = str(text).encode("utf-8")
        else:
            raise DraftError(f"Attachment '{fn}': provide content_base64 or content_text")
        total += len(data)
        ctype = a.get("content_type") or mimetypes.guess_type(fn)[0] or "application/octet-stream"
        if "/" not in ctype:
            ctype = "application/octet-stream"
        cid = a.get("content_id")
        out.append(Attachment(filename=fn, content_type=ctype, size=len(data), data=data,
                              inline=bool(cid), content_id=(cid.strip("<>") if cid else None)))
    if total > config.MAX_ATTACHMENT_MB * 1024 * 1024:
        raise DraftError(f"Attachments exceed the limit of {config.MAX_ATTACHMENT_MB} MB")
    return out


async def create_message(
    db: Session,
    *,
    key: ApiKey | None,
    account: Account,
    to: list[str] | str | None,
    cc: list[str] | str | None = None,
    bcc: list[str] | str | None = None,
    subject: str = "",
    body: str = "",
    body_format: str = "text",
    text_alternative: str | None = None,
    attachments: list[dict[str, Any]] | None = None,
    reply_to: str | None = None,
    in_reply_to: str | None = None,
    references: str | None = None,
    timeout_hours: float | None = None,
    callback_url: str | None = None,
    callback_events: list[str] | None = None,
    callback_secret: str | None = None,
) -> tuple[Message, list[str]]:
    if not account.enabled:
        raise DraftError("This account is disabled")
    if key is not None and not key.may_use(account):
        raise DraftError("This API key is not allowed to use this account")
    rto, rcc, rbcc = resolve_many(db, to, key), resolve_many(db, cc, key), resolve_many(db, bcc, key)
    if not (rto or rcc or rbcc):
        raise DraftError("At least one recipient is required")
    if reply_to:
        reply_to = resolve_many(db, [reply_to], key)[0]["email"]
    fmt = (body_format or "text").lower()
    if fmt not in ("text", "html"):
        raise DraftError("body_format must be 'text' or 'html'")
    review = needs_review(account, key)
    if timeout_hours is None:
        hours = float(get_setting(db, "review_expiry_hours") or 0)
    else:
        max_h = float(get_setting(db, "max_review_expiry_hours") or 720)
        try:
            hours = float(timeout_hours)
        except (TypeError, ValueError) as e:
            raise DraftError("timeout_hours must be a number") from e
        if not (0 < hours <= max_h):
            raise DraftError(f"timeout_hours must be greater than 0 and at most {max_h:g}")
    events: list[str] | None = None
    if callback_url:
        if key is not None and not key.allow_callbacks:
            raise DraftError("This API key may not use callbacks")
        events = list(dict.fromkeys(callback_events or callbacks.DEFAULT_EVENTS))
        bad = [e for e in events if e not in callbacks.CALLBACK_EVENTS]
        if bad:
            raise DraftError(f"Unknown callback event(s) {bad}; allowed: {list(callbacks.CALLBACK_EVENTS)}")
        try:
            await asyncio.to_thread(callbacks.check_url, callback_url,
                                    bool(get_setting(db, "callback_allow_private")))
        except callbacks.CallbackURLError as e:
            raise DraftError(str(e)) from e
    elif callback_events or callback_secret:
        raise DraftError("callback_events / callback_secret require callback_url")
    msg = Message(
        account=account,
        api_key=key,
        status="pending" if review else "sending",
        requires_review=review,
        subject=(subject or "").replace("\r", " ").replace("\n", " ").strip(),
        body_text=(text_alternative if fmt == "html" else body) or None,
        body_html=body if fmt == "html" else None,
        to_json=rto, cc_json=rcc, bcc_json=rbcc,
        reply_to=reply_to, in_reply_to=in_reply_to, references=references,
        review_token=token(), approve_token=token(), deny_token=token(),
        expires_at=(utcnow() + timedelta(hours=hours)) if review and hours > 0 else None,
        callback_url=callback_url or None,
        callback_events=events,
        callback_secret_enc=encrypt(callback_secret) if callback_url and callback_secret else None,
    )
    msg.attachments = _decode_attachments(attachments)
    db.add(msg)
    db.commit()

    if review:
        results = await notify.dispatch(db, msg, "approval_requested")
        msg.notify_log = "\n".join(results) or "No notification channel configured!"
        db.commit()
        return msg, results
    await _do_send(db, msg, via="direct")
    results = await notify.dispatch(db, msg, "sent_directly")
    if results:
        msg.notify_log = "\n".join(results)
        db.commit()
    return msg, results


FINAL_STATUSES = ("sent", "denied", "expired", "cancelled")


def _finalize(db: Session, msg: Message) -> None:
    """Called after every status transition: agent callback + mail log policy."""
    callbacks.schedule(db, msg)
    if msg.status in FINAL_STATUSES and not get_setting(db, "keep_mail_log"):
        purge_content(db, msg)


def purge_content(db: Session, msg: Message) -> None:
    """Remove body and attachment data; keep metadata (status, subject, recipients, filenames)."""
    if msg.content_purged:
        return
    msg.body_text = None
    msg.body_html = None
    for a in msg.attachments:
        a.data = b""
    msg.content_purged = True
    db.commit()


def purge_sweep(db: Session) -> int:
    """Apply the mail log settings to finished mails (log disabled or retention passed)."""
    base = select(Message).where(Message.status.in_(FINAL_STATUSES), Message.content_purged.is_(False))
    if not get_setting(db, "keep_mail_log"):
        q = base
    else:
        days = float(get_setting(db, "mail_log_retention_days") or 0)
        if days <= 0:
            return 0
        cutoff = utcnow() - timedelta(days=days)
        q = base.where(or_(Message.sent_at < cutoff, Message.sent_at.is_(None) & (Message.decided_at < cutoff),
                           Message.decided_at.is_(None) & (Message.created_at < cutoff)))
    rows = db.scalars(q.limit(500)).all()
    for m in rows:
        purge_content(db, m)
    return len(rows)


async def _do_send(db: Session, msg: Message, via: str) -> Message:
    try:
        mid, warning = await mailer.send_message(msg)
        msg.status = "sent"
        msg.sent_at = utcnow()
        msg.message_id_header = mid
        msg.error = warning
    except Exception as e:
        log.warning("Sending %s failed: %s", msg.id, e)
        msg.status = "failed"
        msg.error = f"{type(e).__name__}: {e}"
    if via == "direct":
        msg.decided_via = "direct"
        msg.decided_at = utcnow()
    db.commit()
    _finalize(db, msg)
    return msg


async def approve(db: Session, msg: Message, via: str, note: str | None = None) -> tuple[bool, str]:
    """Approve + send. Returns (changed, info)."""
    if msg.status == "pending" and msg.expires_at and msg.expires_at < utcnow():
        expire_one(db, msg)
    # atomic claim, so double clicks / parallel requests never send twice
    res = db.execute(
        update(Message).where(Message.id == msg.id, Message.status.in_(("pending", "failed")))
        .values(status="sending", decided_at=utcnow(), decided_via=via, decision_note=note or None)
    )
    db.commit()
    if res.rowcount == 0:
        db.refresh(msg)
        return False, f"This email is already {msg.status}."
    db.refresh(msg)
    await _do_send(db, msg, via)
    if msg.status == "sent":
        return True, "Email approved and sent." + (f" ({msg.error})" if msg.error else "")
    return True, f"Approved, but sending failed: {msg.error}"


def deny(db: Session, msg: Message, via: str, note: str | None = None) -> tuple[bool, str]:
    res = db.execute(
        update(Message).where(Message.id == msg.id, Message.status.in_(("pending", "failed")))
        .values(status="denied", decided_at=utcnow(), decided_via=via, decision_note=note or None)
    )
    db.commit()
    db.refresh(msg)
    if res.rowcount == 0:
        return False, f"This email is already {msg.status}."
    _finalize(db, msg)
    return True, "Email denied. It will not be sent."


def cancel(db: Session, msg: Message) -> bool:
    res = db.execute(
        update(Message).where(Message.id == msg.id, Message.status == "pending")
        .values(status="cancelled", decided_at=utcnow(), decided_via="agent")
    )
    db.commit()
    db.refresh(msg)
    if res.rowcount:
        _finalize(db, msg)
    return res.rowcount > 0


def expire_one(db: Session, msg: Message) -> None:
    res = db.execute(update(Message).where(Message.id == msg.id, Message.status == "pending")
                     .values(status="expired", decided_at=utcnow(), decided_via="expiry"))
    db.commit()
    db.refresh(msg)
    if res.rowcount:
        _finalize(db, msg)


def expire_pending(db: Session) -> int:
    due = db.scalars(select(Message).where(Message.status == "pending", Message.expires_at.is_not(None),
                                           Message.expires_at < utcnow())).all()
    for m in due:
        expire_one(db, m)
    # mails stuck in "sending" (crash during send) -> failed, so they can be retried
    db.execute(
        update(Message).where(Message.status == "sending", Message.decided_at < utcnow() - timedelta(minutes=10))
        .values(status="failed", error="Sending was interrupted (server restart?). You can retry.")
    )
    db.commit()
    return len(due)


def find_by_token(db: Session, column, value: str) -> Message | None:
    if not value or len(value) > 64:
        return None
    return db.scalar(select(Message).where(column == value))

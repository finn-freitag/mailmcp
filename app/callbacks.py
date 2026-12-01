"""Agent callback webhooks: tell the agent when its mail was sent / denied / failed / expired."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import socket
from datetime import timedelta
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from .db import Message, SessionLocal, get_setting, utcnow
from .security import decrypt

log = logging.getLogger("mailmcp.callbacks")

CALLBACK_EVENTS = ("sent", "denied", "failed", "expired")
DEFAULT_EVENTS = ["sent", "denied", "failed"]
# delay before attempt n+1 (after a failed attempt n)
BACKOFF = [timedelta(minutes=1), timedelta(minutes=5), timedelta(minutes=30), timedelta(hours=2), timedelta(hours=6)]
MAX_ATTEMPTS = len(BACKOFF) + 1
LEASE = timedelta(minutes=2)


class CallbackURLError(ValueError):
    pass


def _ip_blocked(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    return not a.is_global or a.is_multicast


def check_url(url: str, allow_private: bool) -> None:
    """Validate a callback URL. Raises CallbackURLError. Does a blocking DNS lookup."""
    if not url or len(url) > 2000:
        raise CallbackURLError("callback_url missing or too long")
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise CallbackURLError("callback_url must be an absolute http(s) URL")
    if u.username or u.password:
        raise CallbackURLError("callback_url must not contain credentials - use callback_secret or a URL token")
    if allow_private:
        return
    try:
        infos = socket.getaddrinfo(u.hostname, u.port or (443 if u.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise CallbackURLError(f"callback_url host cannot be resolved: {u.hostname}") from e
    for info in infos:
        if _ip_blocked(info[4][0]):
            raise CallbackURLError(
                "callback_url points to a private/local address, which is not allowed on this server")


def wants(msg: Message, status: str) -> bool:
    return bool(msg.callback_url) and status in (msg.callback_events or DEFAULT_EVENTS)


def schedule(db: Session, msg: Message) -> bool:
    """Queue a callback for the message's current status (if the agent asked for it)."""
    if not wants(msg, msg.status):
        return False
    msg.callback_status = "pending"
    msg.callback_attempts = 0
    msg.callback_next_at = utcnow()
    msg.callback_last_error = None
    db.commit()
    kick()
    return True


def build_payload(msg: Message) -> dict[str, Any]:
    from .mcp_server import _msg_info  # same view the agent gets from get_email_status (no addresses)

    info = _msg_info(msg)
    info.pop("callback", None)
    return {"event": f"email.{msg.status}", "timestamp": utcnow().isoformat(), **info}


async def _deliver(msg: Message) -> tuple[bool, str | None, bool]:
    """Returns (ok, error, permanent)."""
    allow_private = False
    with SessionLocal() as db:
        allow_private = bool(get_setting(db, "callback_allow_private"))
    try:
        await asyncio.to_thread(check_url, msg.callback_url, allow_private)
    except CallbackURLError as e:
        return False, str(e), True
    body = json.dumps(build_payload(msg), ensure_ascii=False).encode()
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "MailMCP-Callback/1.0",
        "X-MailMCP-Event": f"email.{msg.status}",
        "X-MailMCP-Message-Id": msg.id,
        "X-MailMCP-Attempt": str((msg.callback_attempts or 0) + 1),
    }
    secret = decrypt(msg.callback_secret_enc)
    if secret:
        headers["X-MailMCP-Signature"] = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    try:
        async with httpx.AsyncClient(timeout=15, follow_redirects=False) as http:
            r = await http.post(msg.callback_url, content=body, headers=headers)
    except httpx.HTTPError as e:
        return False, f"{type(e).__name__}: {e}", False
    if 200 <= r.status_code < 300:
        return True, None, False
    return False, f"HTTP {r.status_code}", r.status_code == 410


async def process_due() -> int:
    """Deliver all due callbacks. Safe to run concurrently (rows are leased)."""
    now = utcnow()
    with SessionLocal() as db:
        ids = list(db.scalars(select(Message.id).where(
            Message.callback_status == "pending",
            or_(Message.callback_next_at.is_(None), Message.callback_next_at <= now))))
    done = 0
    for mid in ids:
        with SessionLocal() as db:
            # lease the row so parallel workers skip it
            res = db.execute(update(Message).where(
                Message.id == mid, Message.callback_status == "pending",
                or_(Message.callback_next_at.is_(None), Message.callback_next_at <= utcnow()),
            ).values(callback_next_at=utcnow() + LEASE))
            db.commit()
            if res.rowcount == 0:
                continue
            msg = db.get(Message, mid)
            if not wants(msg, msg.status):
                msg.callback_status = None
                db.commit()
                continue
            ok, err, permanent = await _deliver(msg)
            attempts = (msg.callback_attempts or 0) + 1
            msg.callback_attempts = attempts
            if ok:
                msg.callback_status = "delivered"
                msg.callback_delivered_at = utcnow()
                msg.callback_last_error = None
                msg.callback_next_at = None
            elif permanent or attempts >= MAX_ATTEMPTS:
                msg.callback_status = "failed"
                msg.callback_last_error = err
                msg.callback_next_at = None
                log.warning("Callback for %s given up after %d attempt(s): %s", mid, attempts, err)
            else:
                msg.callback_last_error = err
                msg.callback_next_at = utcnow() + BACKOFF[attempts - 1]
                log.info("Callback for %s failed (%s), retry #%d scheduled", mid, err, attempts)
            db.commit()
            done += 1
    return done


_tasks: set[asyncio.Task] = set()
main_loop: asyncio.AbstractEventLoop | None = None  # set on app startup


def kick() -> None:
    """Try delivering right away (in the background) instead of waiting for the next loop tick."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        # called from a worker thread (sync route) -> hand over to the main loop
        if main_loop is not None and main_loop.is_running():
            asyncio.run_coroutine_threadsafe(process_due(), main_loop)
        return
    t = loop.create_task(process_due())
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)

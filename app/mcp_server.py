"""MCP server exposed to AI agents (Streamable HTTP at /mcp, API key protected)."""
from __future__ import annotations

import json
import logging
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field
from sqlalchemy import select, update
from starlette.types import Receive, Scope, Send

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings

from . import config, contacts, service
from .db import Account, ApiKey, Contact, Message, SessionLocal, utcnow
from .security import hash_api_key

log = logging.getLogger("mailmcp.mcp")

INSTRUCTIONS = """MailMCP lets you send emails on behalf of the user from their configured mail accounts.

Workflow:
1. Call list_accounts to see which sender accounts you may use (and whether they require review).
2. To address people the user knows, call search_contacts with a name/company. You get opaque
   recipient references like 'contact:12' (primary address) or 'email:34' (specific address) -
   real addresses are deliberately hidden. Pass those references as recipients.
   Plain email addresses work too unless the API key is restricted to the address book.
   If a contact has a "language", write emails to that person in this language unless told otherwise.
3. Call send_email. If the account requires review, the user is notified and must approve the
   mail first; the result has status 'pending'. Use get_email_status later to check whether it was
   sent, denied (with an optional note from the user), or expired. Do not resend a pending mail.
   Optional: timeout_hours sets how long the mail may wait for approval (server default otherwise).
   While a mail is still pending you may change it with update_email (only the fields you pass change);
   the user then gets a fresh notification for the new revision. Prefer this over cancel + resend.
4. Optional callback: if you (or your automation) can receive HTTP requests, pass callback_url to
   send_email. MailMCP then POSTs a JSON status update there when the mail is sent, denied or
   fails. Add "expired" to callback_events to also be told when nobody decided before the timeout.
   Pass callback_secret to get an HMAC-SHA256 signature of the body in X-MailMCP-Signature.
"""

mcp = MCPServer(
    name="MailMCP",
    instructions=INSTRUCTIONS,
    version="1.0.0",
)


# ----------------------------------------------------------------- helpers
def _key_id(ctx: Context) -> int:
    req = ctx.request_context.request
    state = getattr(req, "scope", {}).get("state", {}) if req is not None else {}
    kid = state.get("mailmcp_key_id") if isinstance(state, dict) else getattr(state, "mailmcp_key_id", None)
    if not kid:
        raise ToolError("Not authenticated")
    return int(kid)


def _load_key(db, ctx: Context) -> ApiKey:
    key = db.get(ApiKey, _key_id(ctx))
    if key is None or key.revoked:
        raise ToolError("API key revoked")
    return key


def _resolve_account(db, key: ApiKey, account: str | int | None) -> Account:
    accounts = [a for a in db.scalars(select(Account).where(Account.enabled.is_(True)).order_by(Account.id))
                if key.may_use(a)]
    if not accounts:
        raise ToolError("No sender account available for this API key")
    if account in (None, ""):
        if len(accounts) == 1:
            return accounts[0]
        raise ToolError("Multiple accounts available - specify 'account' (id, email or name). "
                         "Use list_accounts.")
    s = str(account).strip().lower()
    for a in accounts:
        if s == str(a.id) or s == a.email.lower() or s == a.name.lower():
            return a
    raise ToolError(f"Unknown or not permitted account: {account}")


def _msg_info(m: Message) -> dict[str, Any]:
    d: dict[str, Any] = {
        "message_id": m.id,
        "status": m.status,
        "account": m.account.email,
        "to": [contacts.describe_for_ai(r) for r in m.to_json or []],
        "cc": [contacts.describe_for_ai(r) for r in m.cc_json or []],
        "bcc": [contacts.describe_for_ai(r) for r in m.bcc_json or []],
        "subject": m.subject,
        "attachments": [a.filename for a in m.attachments],
        "created_at": m.created_at.isoformat() if m.created_at else None,
    }
    if m.status == "pending" and m.expires_at:
        d["expires_at"] = m.expires_at.isoformat()
    if (m.version or 1) > 1:
        d["revision"] = m.version
        if m.updated_at:
            d["updated_at"] = m.updated_at.isoformat()
    if m.decided_at:
        d["decided_at"] = m.decided_at.isoformat()
    if m.decision_note:
        d["note_from_user"] = m.decision_note
    if m.sent_at:
        d["sent_at"] = m.sent_at.isoformat()
    if m.message_id_header and m.status == "sent":
        d["email_message_id"] = m.message_id_header
    if m.error:
        d["error"] = m.error
    if m.callback_url:
        d["callback"] = {
            "events": m.callback_events,
            "status": m.callback_status or "waiting",
            "attempts": m.callback_attempts or 0,
        }
        if m.callback_last_error:
            d["callback"]["last_error"] = m.callback_last_error
    return d


STATUS_HINT = {
    "pending": "Waiting for the user's approval. Check again later with get_email_status "
               "(or wait for your callback if you set callback_url).",
    "sent": "The email was sent.",
    "failed": "Sending failed (see error). The user can retry from MailMCP.",
}


# ----------------------------------------------------------------- tools
class AttachmentIn(BaseModel):
    filename: str = Field(description="File name incl. extension, e.g. 'report.pdf'")
    content_base64: str | None = Field(None, description="File content, base64 encoded")
    content_text: str | None = Field(None, description="Alternative to content_base64 for text files (UTF-8)")
    content_type: str | None = Field(None, description="MIME type; guessed from filename if omitted")
    content_id: str | None = Field(
        None, description="Only for inline images in HTML mails: reference it as <img src=\"cid:THIS_ID\">")


@mcp.tool(description="List the sender accounts (mailboxes) this API key may send from.")
async def list_accounts(ctx: Context) -> str:
    with SessionLocal() as db:
        key = _load_key(db, ctx)
        out = [
            {"account": a.id, "name": a.name, "email": a.email, "display_name": a.display_name,
             "requires_review": service.needs_review(a, key)}
            for a in db.scalars(select(Account).where(Account.enabled.is_(True)).order_by(Account.id))
            if key.may_use(a)
        ]
        return json.dumps(out, ensure_ascii=False, indent=1)


@mcp.tool(description="Search the user's address book by name, company, notes or label. Returns opaque "
                      "recipient references (e.g. 'contact:12', 'email:34') usable in send_email; "
                      "the actual email addresses are not revealed. 'language' is the language the user wants "
                      "emails to this person written in (null = no preference).")
async def search_contacts(
    ctx: Context,
    query: Annotated[str, Field(description="Name, part of a name, company, ... Empty lists all contacts.")] = "",
    limit: Annotated[int, Field(ge=1, le=50)] = 10,
) -> str:
    with SessionLocal() as db:
        key = _load_key(db, ctx)
        if not key.allow_contacts:
            raise ToolError("This API key may not access the address book")
        res = [contacts.contact_for_ai(c) for c in contacts.search(db, query, limit)]
        if not res:
            return json.dumps({"results": [], "hint": "No matching contact. Try a shorter query or ask the user."})
        return json.dumps({"results": res}, ensure_ascii=False, indent=1)


@mcp.tool(description="Get one address book contact by id (addresses hidden).")
async def get_contact(ctx: Context, contact_id: int) -> str:
    with SessionLocal() as db:
        key = _load_key(db, ctx)
        if not key.allow_contacts:
            raise ToolError("This API key may not access the address book")
        c = db.get(Contact, contact_id)
        if c is None or not c.emails:
            raise ToolError("Contact not found")
        return json.dumps(contacts.contact_for_ai(c), ensure_ascii=False, indent=1)


@mcp.tool(description="Send an email (plain text or HTML, with optional attachments). If the account "
                      "requires review, the user is asked to approve it first and status will be 'pending'.")
async def send_email(
    ctx: Context,
    to: Annotated[list[str], Field(description="Recipients: 'contact:<id>', 'email:<id>' (from search_contacts) "
                                               "or plain addresses like 'Jane Doe <jane@example.com>'")],
    subject: str,
    body: Annotated[str, Field(description="Mail body. Plain text, or HTML if body_format='html'")],
    body_format: Literal["text", "html"] = "text",
    account: Annotated[str | None, Field(description="Sender account (id, email or name). Optional if only "
                                                     "one account is available.")] = None,
    cc: list[str] | None = None,
    bcc: list[str] | None = None,
    attachments: list[AttachmentIn] | None = None,
    text_alternative: Annotated[str | None, Field(description="For HTML mails: optional plain-text version "
                                                              "(generated automatically if omitted)")] = None,
    reply_to: Annotated[str | None, Field(description="Optional Reply-To address / recipient reference")] = None,
    in_reply_to: Annotated[str | None, Field(description="Message-ID of the mail you are replying to "
                                                         "(for threading)")] = None,
    timeout_hours: Annotated[float | None, Field(
        description="How long the mail may wait for the user's approval before it expires (hours, may be "
                    "fractional). Default: server setting (usually 72). Ignored if no review is needed.")] = None,
    callback_url: Annotated[str | None, Field(
        description="Optional http(s) URL that receives a POST with a JSON status update when the mail's fate "
                    "is decided (see callback_events). Payload = get_email_status result + 'event' field.")] = None,
    callback_events: Annotated[list[Literal["sent", "denied", "failed", "expired"]] | None, Field(
        description="Which outcomes trigger the callback. Default: ['sent', 'denied', 'failed']. Add 'expired' "
                    "to be notified when the approval timeout passed without a decision.")] = None,
    callback_secret: Annotated[str | None, Field(
        description="Optional secret; the callback body is then signed: "
                    "X-MailMCP-Signature: sha256=<hex HMAC-SHA256(body, secret)>")] = None,
) -> str:
    with SessionLocal() as db:
        key = _load_key(db, ctx)
        acc = _resolve_account(db, key, account)
        try:
            msg, notified = await service.create_message(
                db, key=key, account=acc, to=to, cc=cc, bcc=bcc, subject=subject, body=body,
                body_format=body_format, text_alternative=text_alternative,
                attachments=[a.model_dump() for a in attachments or []],
                reply_to=reply_to, in_reply_to=in_reply_to, timeout_hours=timeout_hours,
                callback_url=callback_url, callback_events=callback_events, callback_secret=callback_secret,
            )
        except (service.DraftError, contacts.RecipientError) as e:
            raise ToolError(str(e)) from e
        info = _msg_info(msg)
        info["hint"] = STATUS_HINT.get(msg.status, "")
        if msg.status == "pending" and not any(r.endswith(": ok") for r in notified):
            info["warning"] = "No notification could be delivered to the user - tell them a mail awaits approval."
        return json.dumps(info, ensure_ascii=False, indent=1)


@mcp.tool(description="Get the current status of an email you sent (pending, sent, denied, failed, expired, "
                      "cancelled), incl. the user's note if they denied it.")
async def get_email_status(ctx: Context, message_id: str) -> str:
    with SessionLocal() as db:
        key = _load_key(db, ctx)
        m = db.get(Message, message_id)
        if m is None or m.api_key_id != key.id:
            raise ToolError("Unknown message_id")
        if m.status == "pending" and m.expires_at and m.expires_at < utcnow():
            service.expire_one(db, m)
        info = _msg_info(m)
        info["hint"] = STATUS_HINT.get(m.status, "")
        return json.dumps(info, ensure_ascii=False, indent=1)


@mcp.tool(description="List recent emails sent through this API key.")
async def list_emails(
    ctx: Context,
    status: Literal["pending", "sent", "denied", "failed", "expired", "cancelled"] | None = None,
    limit: Annotated[int, Field(ge=1, le=100)] = 20,
) -> str:
    with SessionLocal() as db:
        key = _load_key(db, ctx)
        q = select(Message).where(Message.api_key_id == key.id)
        if status:
            q = q.where(Message.status == status)
        rows = db.scalars(q.order_by(Message.created_at.desc()).limit(limit)).all()
        return json.dumps([_msg_info(m) for m in rows], ensure_ascii=False, indent=1)


@mcp.tool(description="Change an email that is still pending review. Only the fields you pass are changed "
                      "(lists/attachments are replaced as a whole; pass [] to clear cc/bcc/attachments). "
                      "The user is notified about the new revision; links to the old revision stop working.")
async def update_email(
    ctx: Context,
    message_id: str,
    to: Annotated[list[str] | None, Field(description="New recipients (replaces the list)")] = None,
    cc: list[str] | None = None,
    bcc: list[str] | None = None,
    subject: str | None = None,
    body: Annotated[str | None, Field(description="New body (plain text or HTML per body_format)")] = None,
    body_format: Annotated[Literal["text", "html"] | None, Field(
        description="Only needed when switching format; requires body")] = None,
    text_alternative: str | None = None,
    attachments: Annotated[list[AttachmentIn] | None, Field(
        description="New attachment list (replaces all attachments; [] removes them)")] = None,
    reply_to: str | None = None,
    timeout_hours: Annotated[float | None, Field(
        description="New approval timeout, counted from now")] = None,
) -> str:
    with SessionLocal() as db:
        key = _load_key(db, ctx)
        m = db.get(Message, message_id)
        if m is None or m.api_key_id != key.id:
            raise ToolError("Unknown message_id")
        kw: dict[str, Any] = {}
        for name, val in (("to", to), ("cc", cc), ("bcc", bcc), ("subject", subject), ("body", body),
                          ("body_format", body_format), ("text_alternative", text_alternative),
                          ("reply_to", reply_to), ("timeout_hours", timeout_hours)):
            if val is not None:
                kw[name] = val
        if attachments is not None:
            kw["attachments"] = [a.model_dump() for a in attachments]
        try:
            m, notified = await service.update_message(db, m, key=key, **kw)
        except (service.DraftError, contacts.RecipientError) as e:
            raise ToolError(str(e)) from e
        info = _msg_info(m)
        info["hint"] = f"Draft updated to revision {m.version}; the user was notified again. " + STATUS_HINT["pending"]
        if not any(r.endswith(": ok") for r in notified):
            info["warning"] = "No notification could be delivered to the user - tell them a mail awaits approval."
        return json.dumps(info, ensure_ascii=False, indent=1)


@mcp.tool(description="Withdraw an email that is still pending review.")
async def cancel_email(ctx: Context, message_id: str) -> str:
    with SessionLocal() as db:
        key = _load_key(db, ctx)
        m = db.get(Message, message_id)
        if m is None or m.api_key_id != key.id:
            raise ToolError("Unknown message_id")
        if not service.cancel(db, m):
            return json.dumps({"ok": False, "status": m.status, "hint": "Only pending mails can be cancelled."})
        return json.dumps({"ok": True, "status": "cancelled"})


# ----------------------------------------------------------------- ASGI glue
# Builds the session manager; we route requests to it ourselves.
mcp.streamable_http_app(
    stateless_http=True,
    json_response=True,
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    max_request_body_size=(config.MAX_ATTACHMENT_MB * 2 + 5) * 1024 * 1024,
)


def _extract_key(scope: Scope) -> str | None:
    headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
    auth = headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    if headers.get("x-api-key"):
        return headers["x-api-key"].strip()
    if config.ALLOW_QUERY_API_KEY:
        from urllib.parse import parse_qs

        q = parse_qs(scope.get("query_string", b"").decode())
        if q.get("api_key"):
            return q["api_key"][0]
    return None


async def _deny(send: Send, status: int, msg: str) -> None:
    body = json.dumps({"error": msg}).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), (b"www-authenticate", b'Bearer realm="MailMCP"')]})
    await send({"type": "http.response.body", "body": body})


class MCPEndpoint:
    """ASGI app: API-key auth in front of the MCP streamable HTTP transport."""

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        raw = _extract_key(scope)
        if not raw:
            return await _deny(send, 401, "Missing API key (use 'Authorization: Bearer <key>')")
        with SessionLocal() as db:
            key = db.scalar(select(ApiKey).where(ApiKey.key_hash == hash_api_key(raw)))
            if key is None or key.revoked:
                return await _deny(send, 401, "Invalid API key")
            now = utcnow()
            if key.last_used_at is None or (now - key.last_used_at).total_seconds() > 60:
                db.execute(update(ApiKey).where(ApiKey.id == key.id).values(last_used_at=now))
                db.commit()
            kid = key.id
        scope.setdefault("state", {})["mailmcp_key_id"] = kid
        await mcp.session_manager.handle_request(scope, receive, send)


mcp_endpoint = MCPEndpoint()

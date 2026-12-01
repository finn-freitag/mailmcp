"""Admin web UI (password protected)."""
from __future__ import annotations

import asyncio
import time
from email.message import EmailMessage
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import String, func, or_, select
from sqlalchemy.orm import Session, selectinload

from .. import callbacks, carddav, config, contacts, mailer, notify, service
from ..db import (
    Account,
    AddressSource,
    ApiKey,
    Contact,
    ContactEmail,
    Message,
    NotificationChannel,
    base_url,
    get_db,
    get_setting,
    session_scope,
    set_setting,
)
from ..security import decrypt, encrypt, hash_api_key, hash_password, new_api_key, token, verify_password
from .common import SECURITY_HEADERS, TEMPLATES, rewrite_cid
from .public import attachment_response, html_body_response

router = APIRouter()


class NeedsLogin(Exception):
    pass


class NeedsSetup(Exception):
    pass


def admin_password_hash(db: Session) -> str | None:
    if config.ADMIN_PASSWORD:
        return None
    return get_setting(db, "admin_password_hash")


def check_password(db: Session, pw: str) -> bool:
    if config.ADMIN_PASSWORD:
        import hmac

        return hmac.compare_digest(pw.encode(), config.ADMIN_PASSWORD.encode())
    return verify_password(pw, get_setting(db, "admin_password_hash"))


def require_admin(request: Request, db: Session = Depends(get_db)) -> Session:
    if not config.ADMIN_PASSWORD and not get_setting(db, "admin_password_hash"):
        raise NeedsSetup()
    if not request.session.get("admin") or request.session.get("pwv") != _pw_version(db):
        raise NeedsLogin()
    return db


def _pw_version(db: Session) -> str:
    h = config.ADMIN_PASSWORD or get_setting(db, "admin_password_hash") or ""
    return hash_api_key(h)[:12]


def flash(request: Request, text: str, kind: str = "ok") -> None:
    request.session.setdefault("flash", []).append([kind, text])


def render(request: Request, db: Session, name: str, **ctx: Any) -> HTMLResponse:
    ctx.setdefault("flashes", request.session.pop("flash", []))
    ctx["pending_count"] = db.scalar(select(func.count()).select_from(Message).where(Message.status == "pending"))
    ctx["nav"] = name.split("/")[-1].split(".")[0]
    r = TEMPLATES.TemplateResponse(request, name, ctx)
    r.headers.update(SECURITY_HEADERS)
    return r


def back(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def _ids(values: list[str]) -> list[int] | None:
    ids = [int(v) for v in values if str(v).isdigit()]
    return ids or None


# ------------------------------------------------------------------ auth
_failed: dict[str, list[float]] = {}


@router.get("/", include_in_schema=False)
def root():
    return back("/admin")


@router.get("/setup", response_class=HTMLResponse)
def setup_page(request: Request, db: Session = Depends(get_db)):
    if config.ADMIN_PASSWORD or get_setting(db, "admin_password_hash"):
        return back("/login")
    return TEMPLATES.TemplateResponse(request, "admin/setup.html", {"base_url": base_url(db), "error": None})


@router.post("/setup")
async def setup_save(request: Request, db: Session = Depends(get_db)):
    if config.ADMIN_PASSWORD or get_setting(db, "admin_password_hash"):
        return back("/login")
    f = await request.form()
    pw, pw2 = str(f.get("password", "")), str(f.get("password2", ""))
    err = None
    if len(pw) < 10:
        err = "Password must have at least 10 characters."
    elif pw != pw2:
        err = "Passwords do not match."
    if err:
        return TEMPLATES.TemplateResponse(request, "admin/setup.html", {"base_url": f.get("base_url"), "error": err})
    set_setting(db, "admin_password_hash", hash_password(pw))
    if f.get("base_url"):
        set_setting(db, "base_url", str(f.get("base_url")).strip().rstrip("/"))
    db.commit()
    request.session.clear()
    request.session.update(admin=True, pwv=_pw_version(db))
    flash(request, "Welcome! Start by adding a mail account and a notification channel.")
    return back("/admin")


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, db: Session = Depends(get_db)):
    if not config.ADMIN_PASSWORD and not get_setting(db, "admin_password_hash"):
        return back("/setup")
    return TEMPLATES.TemplateResponse(request, "admin/login.html", {"error": None, "next": request.query_params.get("next", "")})


@router.post("/login")
async def login(request: Request, db: Session = Depends(get_db)):
    ip = request.client.host if request.client else "?"
    now = time.time()
    attempts = [t for t in _failed.get(ip, []) if now - t < 900]
    _failed[ip] = attempts
    f = await request.form()
    if len(attempts) >= 10:
        return TEMPLATES.TemplateResponse(request, "admin/login.html",
                                          {"error": "Too many failed attempts. Try again later.", "next": ""}, status_code=429)
    if not check_password(db, str(f.get("password", ""))):
        attempts.append(now)
        await asyncio.sleep(1)
        return TEMPLATES.TemplateResponse(request, "admin/login.html", {"error": "Wrong password.", "next": f.get("next", "")},
                                          status_code=401)
    _failed.pop(ip, None)
    request.session.clear()
    request.session.update(admin=True, pwv=_pw_version(db))
    nxt = str(f.get("next") or "")
    return back(nxt if nxt.startswith("/admin") else "/admin")


@router.post("/logout")
def logout(request: Request):
    request.session.clear()
    return back("/login")


# ------------------------------------------------------------------ dashboard / messages
@router.get("/admin", response_class=HTMLResponse)
def dashboard(request: Request, db: Session = Depends(require_admin)):
    pending = db.scalars(select(Message).where(Message.status == "pending").order_by(Message.created_at.desc())).all()
    recent = db.scalars(select(Message).where(Message.status != "pending").order_by(Message.created_at.desc()).limit(10)).all()
    stats = {
        "accounts": db.scalar(select(func.count()).select_from(Account)),
        "contacts": db.scalar(select(func.count()).select_from(Contact)),
        "channels": db.scalar(select(func.count()).select_from(NotificationChannel).where(NotificationChannel.enabled.is_(True))),
        "api_keys": db.scalar(select(func.count()).select_from(ApiKey).where(ApiKey.revoked.is_(False))),
    }
    return render(request, db, "admin/dashboard.html", pending=pending, recent=recent, stats=stats,
                  mcp_url=base_url(db) + "/mcp")


@router.get("/admin/messages", response_class=HTMLResponse)
def messages(request: Request, status: str = "", page: int = 1, db: Session = Depends(require_admin)):
    q = select(Message)
    if status:
        q = q.where(Message.status == status)
    per = 50
    rows = db.scalars(q.order_by(Message.created_at.desc()).offset((page - 1) * per).limit(per + 1)).all()
    return render(request, db, "admin/messages.html", rows=rows[:per], status=status, page=page, more=len(rows) > per)


@router.get("/admin/sent", response_class=HTMLResponse)
def sent(request: Request, q: str = "", account: int = 0, page: int = 1, db: Session = Depends(require_admin)):
    query = select(Message).where(Message.status == "sent")
    if account:
        query = query.where(Message.account_id == account)
    if q.strip():
        like = f"%{q.strip().lower()}%"
        query = query.where(or_(func.lower(Message.subject).like(like), func.lower(Message.body_text).like(like),
                                func.lower(Message.body_html).like(like),
                                func.lower(func.cast(Message.to_json, String)).like(like),
                                func.lower(func.cast(Message.cc_json, String)).like(like),
                                func.lower(func.cast(Message.bcc_json, String)).like(like)))
    per = 50
    rows = db.scalars(query.order_by(Message.sent_at.desc()).offset((page - 1) * per).limit(per + 1)).all()
    accounts_ = db.scalars(select(Account).order_by(Account.name)).all()
    return render(request, db, "admin/sent.html", rows=rows[:per], q=q, account=account, page=page,
                  more=len(rows) > per, accounts=accounts_, keep_log=get_setting(db, "keep_mail_log"),
                  retention=get_setting(db, "mail_log_retention_days"))


def _msg(db: Session, mid: str) -> Message:
    m = db.get(Message, mid)
    if m is None:
        raise _NotFound()
    return m


class _NotFound(Exception):
    pass


@router.get("/admin/messages/{mid}", response_class=HTMLResponse)
def message_detail(mid: str, request: Request, db: Session = Depends(require_admin)):
    m = _msg(db, mid)
    return render(request, db, "admin/message.html", msg=m, base=f"/admin/messages/{m.id}", admin=True,
                  links=notify.links(db, m))


@router.get("/admin/messages/{mid}/body")
def message_body(mid: str, db: Session = Depends(require_admin)):
    m = _msg(db, mid)
    return html_body_response(rewrite_cid(m.body_html or "", f"/admin/messages/{mid}/cid"))


@router.get("/admin/messages/{mid}/att/{att_id}")
def message_att(mid: str, att_id: int, download: int = 0, db: Session = Depends(require_admin)):
    m = _msg(db, mid)
    a = next((x for x in m.attachments if x.id == att_id), None)
    return attachment_response(a, bool(download)) if a else Response(status_code=404)


@router.get("/admin/messages/{mid}/cid/{cid:path}")
def message_cid(mid: str, cid: str, db: Session = Depends(require_admin)):
    m = _msg(db, mid)
    a = next((x for x in m.attachments if x.content_id == cid), None)
    return attachment_response(a, False) if a else Response(status_code=404)


@router.post("/admin/messages/{mid}/approve")
async def message_approve(mid: str, request: Request, db: Session = Depends(require_admin)):
    m = _msg(db, mid)
    f = await request.form()
    v = str(f.get("version") or "")
    _, info = await service.approve(db, m, "admin", (f.get("note") or "").strip() or None,
                                    expected_version=int(v) if v.isdigit() else None)
    flash(request, info, "ok" if m.status == "sent" else "error")
    return back(f"/admin/messages/{mid}")


@router.post("/admin/messages/{mid}/deny")
async def message_deny(mid: str, request: Request, db: Session = Depends(require_admin)):
    m = _msg(db, mid)
    f = await request.form()
    v = str(f.get("version") or "")
    _, info = service.deny(db, m, "admin", (f.get("note") or "").strip() or None,
                           expected_version=int(v) if v.isdigit() else None)
    flash(request, info)
    return back(f"/admin/messages/{mid}")


@router.post("/admin/messages/{mid}/renotify")
async def message_renotify(mid: str, request: Request, db: Session = Depends(require_admin)):
    m = _msg(db, mid)
    res = await notify.dispatch(db, m, "approval_requested")
    m.notify_log = "\n".join(res) or "No notification channel configured!"
    db.commit()
    flash(request, "Notifications sent: " + ("; ".join(res) or "no channel configured"))
    return back(f"/admin/messages/{mid}")


@router.post("/admin/messages/{mid}/callback")
async def message_callback_retry(mid: str, request: Request, db: Session = Depends(require_admin)):
    m = _msg(db, mid)
    if callbacks.schedule(db, m):
        await callbacks.process_due()
        db.refresh(m)
        flash(request, f"Callback: {m.callback_status}" + (f" ({m.callback_last_error})" if m.callback_last_error else ""),
              "ok" if m.callback_status == "delivered" else "error")
    else:
        flash(request, f"The agent did not request a callback for status '{m.status}'.", "error")
    return back(f"/admin/messages/{mid}")


@router.post("/admin/messages/{mid}/delete")
def message_delete(mid: str, request: Request, db: Session = Depends(require_admin)):
    m = _msg(db, mid)
    db.delete(m)
    db.commit()
    flash(request, "Message deleted.")
    return back("/admin/messages")


# ------------------------------------------------------------------ accounts
@router.get("/admin/accounts", response_class=HTMLResponse)
def accounts(request: Request, db: Session = Depends(require_admin)):
    rows = db.scalars(select(Account).order_by(Account.name)).all()
    return render(request, db, "admin/accounts.html", rows=rows)


@router.get("/admin/accounts/{aid}", response_class=HTMLResponse)
def account_edit(aid: str, request: Request, db: Session = Depends(require_admin)):
    acc = Account(smtp_port=587, smtp_security="starttls", require_review=True, enabled=True, imap_port=993,
                  imap_sent_folder="Sent", imap_enabled=False) if aid == "new" else db.get(Account, int(aid))
    if acc is None:
        raise _NotFound()
    return render(request, db, "admin/account_edit.html", acc=acc, is_new=(aid == "new"))


@router.post("/admin/accounts/{aid}")
async def account_save(aid: str, request: Request, db: Session = Depends(require_admin)):
    f = await request.form()
    acc = Account() if aid == "new" else db.get(Account, int(aid))
    if acc is None:
        raise _NotFound()
    acc.name = str(f.get("name") or f.get("email")).strip()
    acc.email = str(f.get("email", "")).strip()
    acc.display_name = str(f.get("display_name", "")).strip() or None
    acc.smtp_host = str(f.get("smtp_host", "")).strip()
    acc.smtp_port = int(f.get("smtp_port") or 587)
    acc.smtp_security = str(f.get("smtp_security") or "starttls")
    acc.smtp_username = str(f.get("smtp_username", "")).strip() or None
    if f.get("smtp_password"):
        acc.smtp_password_enc = encrypt(str(f.get("smtp_password")))
    acc.require_review = f.get("require_review") == "on"
    acc.enabled = f.get("enabled") == "on"
    acc.imap_enabled = f.get("imap_enabled") == "on"
    acc.imap_host = str(f.get("imap_host", "")).strip() or None
    acc.imap_port = int(f.get("imap_port") or 993)
    acc.imap_username = str(f.get("imap_username", "")).strip() or None
    if f.get("imap_password"):
        acc.imap_password_enc = encrypt(str(f.get("imap_password")))
    acc.imap_sent_folder = str(f.get("imap_sent_folder") or "Sent").strip()
    if not acc.email or not acc.smtp_host:
        flash(request, "Email address and SMTP host are required.", "error")
        return back(f"/admin/accounts/{aid}")
    if aid == "new":
        db.add(acc)
    db.commit()
    flash(request, f"Account '{acc.name}' saved.")
    return back("/admin/accounts")


@router.post("/admin/accounts/{aid}/delete")
def account_delete(aid: int, request: Request, db: Session = Depends(require_admin)):
    acc = db.get(Account, aid)
    if acc is not None:
        if db.scalar(select(func.count()).select_from(Message).where(Message.account_id == aid)):
            acc.enabled = False
            flash(request, "Account has messages in history - it was disabled instead of deleted.")
        else:
            db.delete(acc)
            flash(request, "Account deleted.")
        db.commit()
    return back("/admin/accounts")


@router.post("/admin/accounts/{aid}/test")
async def account_test(aid: int, request: Request, db: Session = Depends(require_admin)):
    acc = db.get(Account, aid)
    f = await request.form()
    to = str(f.get("to") or "").strip()
    try:
        if to:
            em = EmailMessage()
            em["To"] = to
            em["Subject"] = "MailMCP test email"
            em.set_content(f"This is a test email from MailMCP, sent via account '{acc.name}' ({acc.email}).")
            await mailer.send_raw(acc, em, [to])
            flash(request, f"Test email sent to {to}.")
        else:
            await mailer.test_smtp(acc)
            flash(request, f"SMTP login for {acc.email} successful.")
    except Exception as e:
        flash(request, f"SMTP test failed: {type(e).__name__}: {e}", "error")
    return back(f"/admin/accounts/{aid}")


# ------------------------------------------------------------------ contacts
@router.get("/admin/contacts", response_class=HTMLResponse)
def contacts_page(request: Request, q: str = "", db: Session = Depends(require_admin)):
    if q:
        rows = contacts.search(db, q, 500)
    else:
        rows = db.scalars(select(Contact).options(selectinload(Contact.emails)).order_by(func.lower(Contact.name))).all()
    sources = db.scalars(select(AddressSource).order_by(AddressSource.name)).all()
    return render(request, db, "admin/contacts.html", rows=rows, q=q, sources=sources)


@router.get("/admin/contacts/export.vcf")
def contacts_export(db: Session = Depends(require_admin)):
    rows = db.scalars(select(Contact).options(selectinload(Contact.emails))).all()
    return Response("".join(contacts.to_vcard(c) for c in rows), media_type="text/vcard",
                    headers={"Content-Disposition": "attachment; filename=mailmcp-contacts.vcf"})


@router.post("/admin/contacts/import")
async def contacts_import(request: Request, db: Session = Depends(require_admin)):
    f = await request.form()
    up = f.get("file")
    if not up or not hasattr(up, "read"):
        flash(request, "No file selected.", "error")
        return back("/admin/contacts")
    text = (await up.read()).decode("utf-8", errors="replace")
    cards = contacts.parse_vcards(text)
    added = updated = 0
    for card in cards:
        c = None
        if card.uid:
            c = db.scalar(select(Contact).where(Contact.remote_uid == card.uid, Contact.source_id.is_(None)))
        if c is None:
            c = Contact(name=card.name)
            db.add(c)
            added += 1
        else:
            updated += 1
        contacts.apply_card(c, card)
    db.commit()
    flash(request, f"Imported {added} new and updated {updated} contacts (cards without email are skipped).")
    return back("/admin/contacts")


@router.get("/admin/contacts/{cid}", response_class=HTMLResponse)
def contact_edit(cid: str, request: Request, db: Session = Depends(require_admin)):
    c = Contact(name="") if cid == "new" else db.get(Contact, int(cid))
    if c is None:
        raise _NotFound()
    return render(request, db, "admin/contact_edit.html", c=c, is_new=(cid == "new"))


@router.post("/admin/contacts/{cid}")
async def contact_save(cid: str, request: Request, db: Session = Depends(require_admin)):
    f = await request.form()
    c = Contact() if cid == "new" else db.get(Contact, int(cid))
    if c is None:
        raise _NotFound()
    language = contacts.language_name(str(f.get("language", "")))
    if c.source_id:  # synced: only the local language preference is editable
        c.language = language
        db.commit()
        flash(request, f"Language for '{c.name}' saved.")
        return back("/admin/contacts")
    c.language = language
    c.name = str(f.get("name", "")).strip()
    c.organization = str(f.get("organization", "")).strip() or None
    c.notes = str(f.get("notes", "")).strip() or None
    emails = f.getlist("email")
    labels = f.getlist("label")
    primary = str(f.get("primary") or "0")
    new = []
    for i, e in enumerate(emails):
        e = str(e).strip()
        if not e:
            continue
        if not contacts.EMAIL_RE.match(e):
            flash(request, f"Invalid email address: {e}", "error")
            return back(f"/admin/contacts/{cid}")
        new.append(ContactEmail(email=e, label=(str(labels[i]).strip() if i < len(labels) else "") or None,
                                is_primary=(str(i) == primary), position=i))
    if not c.name or not new:
        flash(request, "Name and at least one email address are required.", "error")
        return back(f"/admin/contacts/{cid}")
    if not any(e.is_primary for e in new):
        new[0].is_primary = True
    c.emails.clear()
    db.flush()
    c.emails.extend(new)
    if cid == "new":
        db.add(c)
    db.commit()
    flash(request, f"Contact '{c.name}' saved.")
    return back("/admin/contacts")


@router.post("/admin/contacts/{cid}/delete")
def contact_delete(cid: int, request: Request, db: Session = Depends(require_admin)):
    c = db.get(Contact, cid)
    if c is not None:
        db.delete(c)
        db.commit()
        flash(request, "Contact deleted.")
    return back("/admin/contacts")


# ------------------------------------------------------------------ address sources (CardDAV)
@router.get("/admin/sources/{sid}", response_class=HTMLResponse)
def source_edit(sid: str, request: Request, db: Session = Depends(require_admin)):
    s = AddressSource(sync_interval_minutes=60, enabled=True, url="") if sid == "new" else db.get(AddressSource, int(sid))
    if s is None:
        raise _NotFound()
    return render(request, db, "admin/source_edit.html", s=s, is_new=(sid == "new"))


@router.post("/admin/sources/{sid}")
async def source_save(sid: str, request: Request, db: Session = Depends(require_admin)):
    f = await request.form()
    s = AddressSource(kind="carddav") if sid == "new" else db.get(AddressSource, int(sid))
    s.name = str(f.get("name") or "CardDAV").strip()
    s.url = str(f.get("url", "")).strip()
    s.username = str(f.get("username", "")).strip() or None
    if f.get("password"):
        s.password_enc = encrypt(str(f.get("password")))
    s.sync_interval_minutes = max(5, int(f.get("sync_interval_minutes") or 60))
    s.enabled = f.get("enabled") == "on"
    if sid == "new":
        db.add(s)
    db.commit()
    try:
        status = await asyncio.to_thread(_sync_in_thread, s.id)
        flash(request, f"Saved. Sync: {status}")
    except Exception as e:
        flash(request, f"Saved, but sync failed: {e}", "error")
    return back("/admin/contacts")


def _sync_in_thread(source_id: int) -> str:
    with session_scope() as db:
        s = db.get(AddressSource, source_id)
        return carddav.sync_source(db, s)


@router.post("/admin/sources/{sid}/sync")
async def source_sync(sid: int, request: Request, db: Session = Depends(require_admin)):
    try:
        status = await asyncio.to_thread(_sync_in_thread, sid)
        flash(request, status)
    except Exception as e:
        flash(request, f"Sync failed: {e}", "error")
    return back("/admin/contacts")


@router.post("/admin/sources/{sid}/delete")
def source_delete(sid: int, request: Request, db: Session = Depends(require_admin)):
    s = db.get(AddressSource, sid)
    if s is not None:
        db.delete(s)
        db.commit()
        flash(request, "Address book source and its synced contacts removed.")
    return back("/admin/contacts")


# ------------------------------------------------------------------ notification channels
@router.get("/admin/notifications", response_class=HTMLResponse)
def channels(request: Request, db: Session = Depends(require_admin)):
    rows = db.scalars(select(NotificationChannel).order_by(NotificationChannel.id)).all()
    accounts_ = {a.id: a for a in db.scalars(select(Account))}
    return render(request, db, "admin/notifications.html", rows=rows, accounts=accounts_)


@router.get("/admin/notifications/{nid}", response_class=HTMLResponse)
def channel_edit(nid: str, request: Request, kind: str = "ntfy", db: Session = Depends(require_admin)):
    if nid == "new":
        cfg: dict[str, Any] = {}
        if kind == "ntfy":
            cfg = {"server": notify.DEFAULT_NTFY_SERVER, "topic": "mailmcp-" + token(12).replace("_", "").replace("-", "")[:16].lower(),
                   "priority": 4, "button_mode": "view"}
        elif kind == "webhook":
            cfg = {"method": "POST"}
        ch = NotificationChannel(kind=kind, name={"ntfy": "ntfy", "email": "Email", "webhook": "Webhook"}.get(kind, kind),
                                 enabled=True, config=cfg, notify_direct_sends=False)
    else:
        ch = db.get(NotificationChannel, int(nid))
        if ch is None:
            raise _NotFound()
    accounts_ = db.scalars(select(Account).order_by(Account.name)).all()
    return render(request, db, "admin/channel_edit.html", ch=ch, cfg=ch.config or {}, is_new=(nid == "new"),
                  accounts=accounts_)


@router.post("/admin/notifications/{nid}")
async def channel_save(nid: str, request: Request, db: Session = Depends(require_admin)):
    f = await request.form()
    if nid == "new":
        ch = NotificationChannel(kind=str(f.get("kind")))
    else:
        ch = db.get(NotificationChannel, int(nid))
    old = dict(ch.config or {})
    ch.name = str(f.get("name") or ch.kind).strip()
    ch.enabled = f.get("enabled") == "on"
    ch.notify_direct_sends = f.get("notify_direct_sends") == "on"
    ch.account_ids = _ids(f.getlist("account_ids"))
    cfg: dict[str, Any] = {}
    if ch.kind == "ntfy":
        cfg["server"] = (str(f.get("server") or notify.DEFAULT_NTFY_SERVER)).strip().rstrip("/")
        cfg["topic"] = str(f.get("topic", "")).strip()
        cfg["priority"] = int(f.get("priority") or 4)
        cfg["button_mode"] = "http" if f.get("button_mode") == "http" else "view"
        cfg["token_enc"] = encrypt(str(f.get("token"))) if f.get("token") else old.get("token_enc")
        if f.get("clear_token") == "on":
            cfg["token_enc"] = None
        if not cfg["topic"]:
            flash(request, "Topic is required.", "error")
            return back(f"/admin/notifications/{nid}?kind={ch.kind}")
    elif ch.kind == "email":
        cfg["account_id"] = int(f.get("account_id") or 0)
        cfg["to"] = str(f.get("to", "")).strip()
    elif ch.kind == "webhook":
        cfg["url"] = str(f.get("url", "")).strip()
        cfg["method"] = str(f.get("method") or "POST").upper()
        cfg["headers"] = str(f.get("headers", "")).strip()
        cfg["secret_enc"] = encrypt(str(f.get("secret"))) if f.get("secret") else old.get("secret_enc")
        if f.get("clear_secret") == "on":
            cfg["secret_enc"] = None
    ch.config = cfg
    if nid == "new":
        db.add(ch)
    db.commit()
    flash(request, f"Channel '{ch.name}' saved. Use 'Test' to send a sample notification.")
    return back("/admin/notifications")


@router.post("/admin/notifications/{nid}/delete")
def channel_delete(nid: int, request: Request, db: Session = Depends(require_admin)):
    ch = db.get(NotificationChannel, nid)
    if ch:
        db.delete(ch)
        db.commit()
        flash(request, "Channel deleted.")
    return back("/admin/notifications")


@router.post("/admin/notifications/{nid}/test")
async def channel_test(nid: int, request: Request, db: Session = Depends(require_admin)):
    """Sends a sample approval request for a fake (not stored) message whose links are inert."""
    ch = db.get(NotificationChannel, nid)
    acc = db.scalar(select(Account).order_by(Account.id))
    if acc is None:
        acc = Account(id=0, name="Example", email="you@example.com", smtp_host="-")
    fake = Message(id="test", account=acc, account_id=acc.id, status="pending", subject="MailMCP test notification",
                   body_text="Hello! This is how approval requests will look like. The buttons of this test "
                             "notification do not do anything.",
                   to_json=[{"email": "jane.doe@example.com", "name": "Jane Doe"}], cc_json=[], bcc_json=[],
                   review_token="test", approve_token="test", deny_token="test")
    fake.attachments = []
    try:
        await notify.send_channel(db, ch, fake, "approval_requested")
        flash(request, f"Test notification sent via '{ch.name}'.")
    except Exception as e:
        flash(request, f"Test failed: {type(e).__name__}: {e}", "error")
    finally:
        db.expunge_all()
    return back("/admin/notifications")


# ------------------------------------------------------------------ API keys
@router.get("/admin/keys", response_class=HTMLResponse)
def keys(request: Request, db: Session = Depends(require_admin)):
    rows = db.scalars(select(ApiKey).order_by(ApiKey.revoked, ApiKey.created_at.desc())).all()
    accounts_ = db.scalars(select(Account).order_by(Account.name)).all()
    new_key = request.session.pop("new_key", None)
    return render(request, db, "admin/keys.html", rows=rows, accounts=accounts_, new_key=new_key,
                  mcp_url=base_url(db) + "/mcp", allow_query=config.ALLOW_QUERY_API_KEY)


def _apply_key_form(k: ApiKey, f) -> None:
    k.name = str(f.get("name") or "AI agent").strip()
    k.account_ids = None if f.get("all_accounts") == "on" else (_ids(f.getlist("account_ids")) or [])
    k.force_review = f.get("force_review") == "on"
    k.allow_raw_addresses = f.get("allow_raw_addresses") == "on"
    k.allow_contacts = f.get("allow_contacts") == "on"
    k.allow_callbacks = f.get("allow_callbacks") == "on"


@router.post("/admin/keys/new")
async def key_create(request: Request, db: Session = Depends(require_admin)):
    f = await request.form()
    raw = new_api_key()
    k = ApiKey(key_hash=hash_api_key(raw), key_prefix=raw[:10])
    _apply_key_form(k, f)
    db.add(k)
    db.commit()
    request.session["new_key"] = {"id": k.id, "key": raw, "name": k.name}
    return back("/admin/keys")


@router.post("/admin/keys/{kid}")
async def key_save(kid: int, request: Request, db: Session = Depends(require_admin)):
    f = await request.form()
    k = db.get(ApiKey, kid)
    _apply_key_form(k, f)
    db.commit()
    flash(request, f"API key '{k.name}' updated.")
    return back("/admin/keys")


@router.post("/admin/keys/{kid}/revoke")
def key_revoke(kid: int, request: Request, db: Session = Depends(require_admin)):
    k = db.get(ApiKey, kid)
    k.revoked = True
    db.commit()
    flash(request, f"API key '{k.name}' revoked.")
    return back("/admin/keys")


# ------------------------------------------------------------------ settings
@router.get("/admin/settings", response_class=HTMLResponse)
def settings_page(request: Request, db: Session = Depends(require_admin)):
    return render(request, db, "admin/settings.html",
                  s={k: get_setting(db, k) for k in ("base_url", "review_expiry_hours", "link_mode",
                                                     "max_review_expiry_hours", "callback_allow_private",
                                                     "keep_mail_log", "mail_log_retention_days",
                                                     "allow_draft_updates")},
                  env_password=bool(config.ADMIN_PASSWORD))


@router.post("/admin/settings")
async def settings_save(request: Request, db: Session = Depends(require_admin)):
    f = await request.form()
    if f.get("base_url"):
        set_setting(db, "base_url", str(f.get("base_url")).strip().rstrip("/"))
    try:
        set_setting(db, "review_expiry_hours", max(0.0, float(f.get("review_expiry_hours") or 72)))
    except ValueError:
        pass
    set_setting(db, "link_mode", "click" if f.get("link_mode") == "click" else "auto")
    try:
        set_setting(db, "max_review_expiry_hours", max(0.1, float(f.get("max_review_expiry_hours") or 720)))
    except ValueError:
        pass
    set_setting(db, "callback_allow_private", f.get("callback_allow_private") == "on")
    set_setting(db, "allow_draft_updates", f.get("allow_draft_updates") == "on")
    keep = f.get("keep_mail_log") == "on"
    if not keep and get_setting(db, "keep_mail_log"):
        flash(request, "Mail log disabled: contents of finished mails are being removed.", "warn")
    set_setting(db, "keep_mail_log", keep)
    try:
        set_setting(db, "mail_log_retention_days", max(0.0, float(f.get("mail_log_retention_days") or 0)))
    except ValueError:
        pass
    new_pw = str(f.get("new_password") or "")
    if new_pw and not config.ADMIN_PASSWORD:
        if not check_password(db, str(f.get("current_password") or "")):
            flash(request, "Current password is wrong - password not changed.", "error")
            db.commit()
            return back("/admin/settings")
        if len(new_pw) < 10:
            flash(request, "New password must have at least 10 characters.", "error")
            db.commit()
            return back("/admin/settings")
        set_setting(db, "admin_password_hash", hash_password(new_pw))
        db.commit()
        request.session.update(pwv=_pw_version(db))
        flash(request, "Password changed.")
    db.commit()
    service.purge_sweep(db)
    flash(request, "Settings saved.")
    return back("/admin/settings")


__all__ = ["router", "NeedsLogin", "NeedsSetup", "_NotFound", "decrypt"]

"""Unauthenticated, token-protected review / approve / deny pages."""
from __future__ import annotations

from urllib.parse import quote

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.orm import Session

from .. import service
from ..db import Attachment, Message, get_db, get_setting, utcnow
from .common import SECURITY_HEADERS, TEMPLATES, rewrite_cid

router = APIRouter()


def _page(request: Request, name: str, status: int = 200, **ctx) -> HTMLResponse:
    r = TEMPLATES.TemplateResponse(request, name, ctx, status_code=status)
    r.headers.update(SECURITY_HEADERS)
    return r


def _not_found(request: Request) -> HTMLResponse:
    return _page(request, "public/result.html", 404, title="Link invalid",
                 text="This link is invalid or the email was deleted.", kind="error", msg=None)


def _missing(request: Request, db: Session, token: str) -> HTMLResponse:
    """Unknown token - maybe a link from a notification of an older draft revision."""
    msg = service.find_superseded(db, token)
    if msg is None:
        return _not_found(request)
    if msg.status == "pending":
        text = (f"The AI agent changed this draft after this notification was sent (now revision {msg.version}). "
                "Links of older revisions no longer work, so nothing was approved or denied. "
                "Please review the current version.")
    else:
        text = f"This draft was changed later and is now {msg.status}."
    return _page(request, "public/result.html", 409, title="Draft was updated", text=text, kind="info", msg=msg)


def _ctx_for(msg: Message) -> dict:
    return {"msg": msg, "base": f"/r/{msg.review_token}"}


# ------------------------------------------------------------ review page
@router.get("/r/{token}", response_class=HTMLResponse)
def review(token: str, request: Request, db: Session = Depends(get_db)):
    msg = service.find_by_token(db, Message.review_token, token)
    if msg is None:
        return _missing(request, db, token)
    if msg.status == "pending" and msg.expires_at and msg.expires_at < utcnow():
        service.expire_one(db, msg)
    return _page(request, "public/review.html", **_ctx_for(msg), admin=False)


@router.get("/r/{token}/body")
def review_body(token: str, db: Session = Depends(get_db)):
    msg = service.find_by_token(db, Message.review_token, token)
    if msg is None or not msg.body_html:
        return Response(status_code=404)
    html = rewrite_cid(msg.body_html, f"/r/{token}/cid")
    return html_body_response(html)


def html_body_response(html: str) -> Response:
    return Response(
        html,
        media_type="text/html; charset=utf-8",
        headers={
            **SECURITY_HEADERS,
            # no scripts, no forms, no navigation; images & styles allowed for a faithful preview
            "Content-Security-Policy": "default-src 'none'; img-src * data: blob:; style-src 'unsafe-inline' *; "
                                       "font-src * data:; form-action 'none'; frame-ancestors 'self'; sandbox allow-same-origin",
        },
    )


def attachment_response(a: Attachment, download: bool) -> Response:
    if a.message.content_purged:
        return Response("Attachment content was not kept.", status_code=410, headers=SECURITY_HEADERS)
    inline_ok = a.content_type.startswith("image/") and a.content_type != "image/svg+xml" \
        or a.content_type == "application/pdf"
    disp = "inline" if (inline_ok and not download) else "attachment"
    return Response(
        a.data,
        media_type=a.content_type if inline_ok else "application/octet-stream",
        headers={
            **SECURITY_HEADERS,
            "Content-Disposition": f"{disp}; filename*=UTF-8''{quote(a.filename)}",
            "Content-Security-Policy": "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; sandbox",
        },
    )


@router.get("/r/{token}/att/{att_id}")
def review_attachment(token: str, att_id: int, download: int = 0, db: Session = Depends(get_db)):
    msg = service.find_by_token(db, Message.review_token, token)
    a = next((x for x in msg.attachments if x.id == att_id), None) if msg else None
    if a is None:
        return Response(status_code=404)
    return attachment_response(a, bool(download))


@router.get("/r/{token}/cid/{cid:path}")
def review_cid(token: str, cid: str, db: Session = Depends(get_db)):
    msg = service.find_by_token(db, Message.review_token, token)
    a = next((x for x in msg.attachments if x.content_id == cid), None) if msg else None
    if a is None:
        return Response(status_code=404)
    return attachment_response(a, False)


@router.post("/r/{token}/approve", response_class=HTMLResponse)
async def review_approve(token: str, request: Request, db: Session = Depends(get_db)):
    msg = service.find_by_token(db, Message.review_token, token)
    if msg is None:
        return _missing(request, db, token)
    form = await request.form()
    changed, info = await service.approve(db, msg, "review_page", (form.get("note") or "").strip() or None,
                                          expected_version=_ver(form))
    return _result(request, msg, info, changed)


@router.post("/r/{token}/deny", response_class=HTMLResponse)
async def review_deny(token: str, request: Request, db: Session = Depends(get_db)):
    msg = service.find_by_token(db, Message.review_token, token)
    if msg is None:
        return _missing(request, db, token)
    form = await request.form()
    changed, info = service.deny(db, msg, "review_page", (form.get("note") or "").strip() or None,
                                 expected_version=_ver(form))
    return _result(request, msg, info, changed)


def _ver(form) -> int | None:
    v = str(form.get("version") or "")
    return int(v) if v.isdigit() else None


def _result(request: Request, msg: Message, info: str, changed: bool) -> HTMLResponse:
    kind = {"sent": "success", "denied": "denied", "failed": "error"}.get(msg.status, "info")
    title = {"sent": "Email sent", "denied": "Email denied", "failed": "Sending failed"}.get(
        msg.status, f"Email {msg.status}")
    return _page(request, "public/result.html", title=title, text=info, kind=kind, msg=msg)


# ------------------------------------------------------------ one-click links
def _link_page(request: Request, db: Session, msg: Message, action: str, token: str) -> HTMLResponse:
    if msg.status not in ("pending", "failed"):
        return _result(request, msg, f"This email is already {msg.status}.", False)
    mode = get_setting(db, "link_mode") or "auto"
    return _page(request, "public/confirm.html", msg=msg, action=action, post_url=f"/{action[0]}/{token}",
                 auto=(mode == "auto"), review_url=f"/r/{msg.review_token}")


@router.get("/a/{token}", response_class=HTMLResponse)
def approve_link(token: str, request: Request, db: Session = Depends(get_db)):
    msg = service.find_by_token(db, Message.approve_token, token)
    return _missing(request, db, token) if msg is None else _link_page(request, db, msg, "approve", token)


@router.post("/a/{token}", response_class=HTMLResponse)
async def approve_link_post(token: str, request: Request, db: Session = Depends(get_db)):
    msg = service.find_by_token(db, Message.approve_token, token)
    if msg is None:
        return _missing(request, db, token)
    changed, info = await service.approve(db, msg, "approve_link")
    return _result(request, msg, info, changed)


@router.get("/d/{token}", response_class=HTMLResponse)
def deny_link(token: str, request: Request, db: Session = Depends(get_db)):
    msg = service.find_by_token(db, Message.deny_token, token)
    return _missing(request, db, token) if msg is None else _link_page(request, db, msg, "deny", token)


@router.post("/d/{token}", response_class=HTMLResponse)
def deny_link_post(token: str, request: Request, db: Session = Depends(get_db)):
    msg = service.find_by_token(db, Message.deny_token, token)
    if msg is None:
        return _missing(request, db, token)
    changed, info = service.deny(db, msg, "deny_link")
    return _result(request, msg, info, changed)

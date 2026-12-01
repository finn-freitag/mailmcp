"""MailMCP - FastAPI application entry point."""
from __future__ import annotations

import asyncio
import contextlib
import logging
from datetime import timedelta
from urllib.parse import quote, urlparse

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select
from starlette.middleware.sessions import SessionMiddleware
from starlette.routing import Route

from . import __version__, callbacks, carddav, config, service
from .db import AddressSource, init_db, session_scope, utcnow
from .mcp_server import mcp, mcp_endpoint
from .web import admin, public
from .web.common import TEMPLATES

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("mailmcp")


class _RedactKeys(logging.Filter):
    """Never log API keys passed as query parameter."""

    def filter(self, record: logging.LogRecord) -> bool:
        if record.args and isinstance(record.args, tuple):
            record.args = tuple(
                (a.split("?api_key=")[0] + "?api_key=***") if isinstance(a, str) and "api_key=" in a else a
                for a in record.args
            )
        return True


logging.getLogger("uvicorn.access").addFilter(_RedactKeys())


async def _background() -> None:
    while True:
        try:
            with session_scope() as db:
                n = service.expire_pending(db)
                if n:
                    log.info("Expired %d pending mail(s)", n)
                purged = service.purge_sweep(db)
                if purged:
                    log.info("Mail log: removed contents of %d finished mail(s)", purged)
                sources = db.scalars(select(AddressSource).where(AddressSource.enabled.is_(True))).all()
                due = [s.id for s in sources
                       if s.last_sync_at is None or utcnow() - s.last_sync_at >= timedelta(minutes=s.sync_interval_minutes)]
            for sid in due:
                try:
                    await asyncio.to_thread(admin._sync_in_thread, sid)
                except Exception as e:  # logged in sync_source
                    log.debug("sync %s failed: %s", sid, e)
            await callbacks.process_due()
        except Exception:
            log.exception("Background task error")
        await asyncio.sleep(30)


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    callbacks.main_loop = asyncio.get_running_loop()
    task = asyncio.create_task(_background())
    async with mcp.session_manager.run():
        log.info("MailMCP %s started. MCP endpoint: /mcp", __version__)
        yield
    task.cancel()


app = FastAPI(title="MailMCP", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.router.routes.append(Route("/mcp", endpoint=mcp_endpoint, methods=["GET", "POST", "DELETE"]))
app.mount("/static", StaticFiles(directory=str(__import__("pathlib").Path(__file__).parent / "static")), name="static")
app.include_router(public.router)
app.include_router(admin.router)


@app.middleware("http")
async def csrf_origin_check(request: Request, call_next):
    """Admin forms: reject cross-site POSTs (in addition to SameSite=Lax cookies).

    Primary signal is the browser-set Sec-Fetch-Site header, which reverse proxies don't alter.
    Only for old browsers without it we fall back to comparing Origin with the known hosts.
    """
    if request.method == "POST" and (request.url.path.startswith("/admin") or request.url.path in ("/logout", "/setup")):
        site = request.headers.get("sec-fetch-site")
        if site is not None:
            blocked = site not in ("same-origin", "none")
        else:
            origin = request.headers.get("origin") or request.headers.get("referer")
            blocked = False
            if origin and origin != "null":
                from .db import base_url

                with session_scope() as db:
                    allowed = {request.headers.get("host"), request.headers.get("x-forwarded-host"),
                               urlparse(config.BASE_URL).netloc, urlparse(base_url(db)).netloc}
                blocked = urlparse(origin).netloc not in allowed
        if blocked:
            log.warning("Blocked cross-site POST to %s (Sec-Fetch-Site=%s, Origin=%s)", request.url.path,
                        site, request.headers.get("origin"))
            return HTMLResponse(
                "<h1>Request blocked</h1><p>This form was submitted from another site, so MailMCP refused it "
                "(CSRF protection). Open the admin UI directly and try again.</p><p><a href='/admin'>Back</a></p>",
                status_code=403)
    return await call_next(request)


app.add_middleware(SessionMiddleware, secret_key=config.SECRET_KEY, session_cookie="mailmcp_session",
                   max_age=14 * 24 * 3600, same_site="lax", https_only=config.SECURE_COOKIES)


@app.exception_handler(admin.NeedsLogin)
async def _needs_login(request: Request, exc):
    return RedirectResponse("/login?next=" + quote(request.url.path), status_code=303)


@app.exception_handler(admin.NeedsSetup)
async def _needs_setup(request: Request, exc):
    return RedirectResponse("/setup", status_code=303)


@app.exception_handler(admin._NotFound)
async def _nf(request: Request, exc):
    return HTMLResponse("<h1>Not found</h1><p><a href='/admin'>Back</a></p>", status_code=404)


@app.get("/healthz", include_in_schema=False)
def healthz():
    return {"ok": True, "version": __version__}


def run() -> None:
    import os

    import uvicorn

    uvicorn.run("app.main:app", host=os.environ.get("MAILMCP_HOST", "0.0.0.0"),
                port=int(os.environ.get("MAILMCP_PORT", "8000")), proxy_headers=True, forwarded_allow_ips="*")


if __name__ == "__main__":
    run()

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

from fastapi.templating import Jinja2Templates
from markupsafe import Markup

from ..contacts import describe_full

TEMPLATES = Jinja2Templates(directory=str(Path(__file__).resolve().parent.parent / "templates"))


def _fmt_dt(v: datetime | None) -> str:
    if not v:
        return ""
    return v.astimezone().strftime("%Y-%m-%d %H:%M")


def _fmt_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def _status_badge(s: str) -> Markup:
    labels = {"pending": "Pending review", "sending": "Sending…", "sent": "Sent", "denied": "Denied",
              "failed": "Failed", "expired": "Expired", "cancelled": "Withdrawn"}
    return Markup(f'<span class="badge badge-{s}">{labels.get(s, s)}</span>')


TEMPLATES.env.filters["dt"] = _fmt_dt
TEMPLATES.env.filters["size"] = _fmt_size
TEMPLATES.env.filters["status"] = _status_badge
TEMPLATES.env.filters["addr"] = describe_full


def rewrite_cid(html: str, prefix: str) -> str:
    return re.sub(r"""(["'(])cid:([^"')\s]+)""", lambda m: f"{m.group(1)}{prefix}/{m.group(2)}", html)


SECURITY_HEADERS = {
    "Referrer-Policy": "no-referrer",
    "X-Robots-Tag": "noindex, nofollow",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
}

from ..mailer import text_of  # noqa: E402

TEMPLATES.env.globals["text_of"] = text_of

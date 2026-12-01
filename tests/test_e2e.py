"""End-to-end test: real HTTP server, local SMTP sink, fake ntfy server, MCP over HTTP."""
from __future__ import annotations

import base64
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from email import message_from_bytes, policy
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import httpx
import pytest
from aiosmtpd.controller import Controller

ROOT = Path(__file__).resolve().parent.parent


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class SMTPSink:
    def __init__(self):
        self.messages: list[tuple[list[str], bytes]] = []

    async def handle_DATA(self, server, session, envelope):
        self.messages.append((list(envelope.rcpt_tos), envelope.content))
        return "250 OK"


@pytest.fixture(scope="module")
def env():
    smtp_port, ntfy_port, app_port = free_port(), free_port(), free_port()
    sink = SMTPSink()
    ctl = Controller(sink, hostname="127.0.0.1", port=smtp_port)
    ctl.start()

    ntfy_posts: list[dict] = []

    class Ntfy(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            ntfy_posts.append(json.loads(body))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):
            pass

    ntfy = HTTPServer(("127.0.0.1", ntfy_port), Ntfy)
    threading.Thread(target=ntfy.serve_forever, daemon=True).start()

    data = tempfile.mkdtemp()
    base = f"http://127.0.0.1:{app_port}"
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(app_port), "--host", "127.0.0.1"],
        cwd=ROOT, env={**os.environ, "MAILMCP_DATA_DIR": data, "MAILMCP_BASE_URL": base},
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    for _ in range(100):
        try:
            if httpx.get(base + "/healthz").status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    yield {"base": base, "smtp_port": smtp_port, "ntfy": f"http://127.0.0.1:{ntfy_port}", "sink": sink,
           "ntfy_posts": ntfy_posts}
    proc.terminate()
    out = proc.communicate(timeout=10)[0].decode()
    if os.environ.get("SHOW_LOG"):
        print(out)
    ctl.stop()
    ntfy.shutdown()


def mcp_call(base: str, key: str, tool: str, args: dict) -> dict:
    h = {"Authorization": f"Bearer {key}", "Accept": "application/json, text/event-stream",
         "Content-Type": "application/json", "MCP-Protocol-Version": "2025-06-18"}
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "test", "version": "1"}}}
    r = httpx.post(base + "/mcp", json=init, headers=h)
    assert r.status_code == 200, r.text
    r = httpx.post(base + "/mcp", headers=h,
                   json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": args}})
    assert r.status_code == 200, r.text
    return r.json()


def tool_json(res: dict):
    assert "result" in res, res
    assert not res["result"].get("isError"), res
    return json.loads(res["result"]["content"][0]["text"])


def test_full_flow(env):
    base = env["base"]
    c = httpx.Client(base_url=base, follow_redirects=False)

    # first run setup
    assert c.get("/admin").headers["location"] == "/setup"
    r = c.post("/setup", data={"password": "supersecret1", "password2": "supersecret1", "base_url": base})
    assert r.status_code == 303
    assert c.get("/admin").status_code == 200

    # cross-site POST is blocked
    assert c.post("/admin/settings", data={}, headers={"Origin": "https://evil.example"}).status_code == 403

    # account (review on), second account (review off)
    r = c.post("/admin/accounts/new", data={
        "name": "Work", "email": "me@work.example", "display_name": "Me Work", "smtp_host": "127.0.0.1",
        "smtp_port": env["smtp_port"], "smtp_security": "none", "require_review": "on", "enabled": "on"})
    assert r.status_code == 303
    c.post("/admin/accounts/new", data={
        "name": "Private", "email": "me@home.example", "smtp_host": "127.0.0.1",
        "smtp_port": env["smtp_port"], "smtp_security": "none", "enabled": "on"})

    # ntfy channel + email channel + webhook
    r = c.post("/admin/notifications/new", data={"kind": "ntfy", "name": "Phone", "server": env["ntfy"],
                                                  "topic": "mailmcp-test", "priority": "4", "enabled": "on",
                                                  "button_mode": "view", "notify_direct_sends": "on"})
    assert r.status_code == 303
    c.post("/admin/notifications/new", data={"kind": "email", "name": "Mail", "account_id": "2",
                                              "to": "owner@home.example", "enabled": "on"})

    # contact
    r = c.post("/admin/contacts/new", data={"name": "Jürgen Müller", "organization": "ACME GmbH", "notes": "landlord",
                                             "email": ["juergen@acme.example", "jm@private.example"],
                                             "label": ["work", "home"], "primary": "0"})
    assert r.status_code == 303
    # vCard import
    vcf = ("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Erika Mustermann\r\nUID:abc-1\r\nORG:Example Inc\r\n"
           "EMAIL;TYPE=INTERNET,WORK:erika@example.org\r\nEND:VCARD\r\n"
           "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:No Mail\r\nEND:VCARD\r\n")
    r = c.post("/admin/contacts/import", files={"file": ("c.vcf", vcf, "text/vcard")})
    assert r.status_code == 303

    # api key
    r = c.post("/admin/keys/new", data={"name": "Claude", "all_accounts": "on", "allow_contacts": "on",
                                         "allow_raw_addresses": "on"})
    page = c.get("/admin/keys").text
    key = re.search(r"(mmcp_[A-Za-z0-9_\-]+)", page).group(1)

    # --- MCP auth
    assert httpx.post(base + "/mcp", json={}).status_code == 401
    assert httpx.post(base + "/mcp", json={}, headers={"Authorization": "Bearer nope"}).status_code == 401

    accounts = tool_json(mcp_call(base, key, "list_accounts", {}))
    assert {a["email"] for a in accounts} == {"me@work.example", "me@home.example"}

    found = tool_json(mcp_call(base, key, "search_contacts", {"query": "jurgen"}))["results"]
    assert found and found[0]["name"] == "Jürgen Müller"
    assert "acme.example" not in json.dumps(found)  # addresses hidden
    ref_home = found[0]["emails"][1]["recipient"]

    # --- send with review
    att = base64.b64encode(b"%PDF-1.4 test").decode()
    res = tool_json(mcp_call(base, key, "send_email", {
        "account": "Work", "to": [found[0]["recipient"]], "cc": [ref_home], "subject": "Rent",
        "body": "<p>Hello <b>Jürgen</b>,</p><p>see attached.</p><img src=\"cid:logo1\">", "body_format": "html",
        "attachments": [{"filename": "invoice.pdf", "content_base64": att},
                        {"filename": "logo.png", "content_base64": base64.b64encode(b"\x89PNG").decode(),
                         "content_id": "logo1"}],
    }))
    assert res["status"] == "pending"
    assert "acme.example" not in json.dumps(res)
    mid = res["message_id"]
    assert len(env["sink"].messages) == 1  # only the notification email so far
    notif_rcpts, notif_raw = env["sink"].messages[0]
    assert notif_rcpts == ["owner@home.example"]
    notif = message_from_bytes(notif_raw, policy=policy.default)
    assert "[Approval needed] Rent" in notif["Subject"]

    post = env["ntfy_posts"][-1]
    assert post["topic"] == "mailmcp-test"
    assert "Jürgen Müller" in post["message"] and "1 attachment" in post["message"]
    labels = [a["label"] for a in post["actions"]]
    assert labels == ["Approve", "Deny"]
    review_url, approve_url = post["click"], post["actions"][0]["url"]

    # review page shows everything
    rv = httpx.get(review_url)
    assert rv.status_code == 200 and "juergen@acme.example" in rv.text and "invoice.pdf" in rv.text
    assert httpx.get(review_url + "/body").headers["content-security-policy"].startswith("default-src 'none'")

    # GET approve link does NOT send (scanner safe); POST does
    assert "Approve and send" in httpx.get(approve_url).text
    assert len(env["sink"].messages) == 1
    r = httpx.post(approve_url)
    assert r.status_code == 200 and "Email sent" in r.text
    assert len(env["sink"].messages) == 2
    rcpts, raw = env["sink"].messages[1]
    assert sorted(rcpts) == ["jm@private.example", "juergen@acme.example"]
    sent = message_from_bytes(raw, policy=policy.default)
    assert sent["From"] == "Me Work <me@work.example>"
    assert sent.get_body(("html",)) is not None and sent.get_body(("plain",)) is not None
    assert [p.get_filename() for p in sent.iter_attachments()] == ["invoice.pdf"]
    # second approve does nothing
    assert "already sent" in httpx.post(approve_url).text
    assert len(env["sink"].messages) == 2

    st = tool_json(mcp_call(base, key, "get_email_status", {"message_id": mid}))
    assert st["status"] == "sent"

    # --- deny flow with note via review page
    res = tool_json(mcp_call(base, key, "send_email", {"account": "Work", "to": ["Bob <bob@example.net>"],
                                                       "subject": "Hi", "body": "plain text"}))
    tok = env["ntfy_posts"][-1]["click"].rsplit("/", 1)[1]
    r = httpx.post(f"{base}/r/{tok}/deny", data={"note": "too informal"})
    assert "denied" in r.text.lower()
    st = tool_json(mcp_call(base, key, "get_email_status", {"message_id": res["message_id"]}))
    assert st["status"] == "denied" and st["note_from_user"] == "too informal"

    # --- direct send (account without review)
    before = len(env["sink"].messages)
    res = tool_json(mcp_call(base, key, "send_email", {"account": "me@home.example", "to": ["contact:2"],
                                                       "subject": "Direct", "body": "hi"}))
    assert res["status"] == "sent"
    assert len(env["sink"].messages) == before + 1
    assert env["ntfy_posts"][-1]["title"].startswith("Email sent")

    # --- restricted key: address book only, forced review
    c.post("/admin/keys/new", data={"name": "Restricted", "account_ids": ["2"], "force_review": "on",
                                     "allow_contacts": "on"})
    key2 = re.search(r"(mmcp_[A-Za-z0-9_\-]+)", c.get("/admin/keys").text).group(1)
    r = mcp_call(base, key2, "send_email", {"to": ["x@example.com"], "subject": "x", "body": "x"})
    assert r["result"]["isError"] and "address book" in r["result"]["content"][0]["text"]
    res = tool_json(mcp_call(base, key2, "send_email", {"to": ["contact:2"], "subject": "x", "body": "x"}))
    assert res["status"] == "pending"
    r = mcp_call(base, key2, "send_email", {"account": "Work", "to": ["contact:2"], "subject": "x", "body": "x"})
    assert r["result"]["isError"]
    # cancel
    assert tool_json(mcp_call(base, key2, "cancel_email", {"message_id": res["message_id"]}))["ok"]
    # key 2 can't see key 1's mail
    assert mcp_call(base, key2, "get_email_status", {"message_id": mid})["result"]["isError"]

    # admin pages render
    for p in ["/admin", "/admin/messages", f"/admin/messages/{mid}", "/admin/accounts", "/admin/accounts/1",
              "/admin/accounts/new", "/admin/contacts", "/admin/contacts/1", "/admin/contacts/new",
              "/admin/sources/new", "/admin/notifications", "/admin/notifications/1",
              "/admin/notifications/new?kind=webhook", "/admin/notifications/new?kind=email",
              "/admin/keys", "/admin/settings", "/admin/contacts/export.vcf"]:
        assert c.get(p).status_code == 200, p
    # query-param key works
    r = httpx.post(base + f"/mcp?api_key={key}", headers={"Accept": "application/json, text/event-stream"},
                   json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert r.status_code == 200 and "send_email" in r.text

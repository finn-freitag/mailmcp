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

    cb_port = free_port()
    callbacks: list[dict] = []
    cb_status = {"code": 200}

    class CB(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            callbacks.append({"path": self.path, "headers": dict(self.headers), "body": body})
            self.send_response(cb_status["code"])
            self.end_headers()

        def log_message(self, *a):
            pass

    cbs = HTTPServer(("127.0.0.1", cb_port), CB)
    threading.Thread(target=cbs.serve_forever, daemon=True).start()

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
           "ntfy_posts": ntfy_posts, "cb_url": f"http://127.0.0.1:{cb_port}", "callbacks": callbacks,
           "cb_status": cb_status, "client": None}
    proc.terminate()
    out = proc.communicate(timeout=10)[0].decode()
    if os.environ.get("SHOW_LOG"):
        print(out)
    ctl.stop()
    ntfy.shutdown()
    cbs.shutdown()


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
    env["client"] = c

    # first run setup
    assert c.get("/admin").headers["location"] == "/setup"
    r = c.post("/setup", data={"password": "supersecret1", "password2": "supersecret1", "base_url": base})
    assert r.status_code == 303
    assert c.get("/admin").status_code == 200

    # cross-site POST is blocked
    assert c.post("/admin/settings", data={}, headers={"Origin": "https://evil.example"}).status_code == 403
    assert c.post("/admin/settings", data={}, headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    # behind a reverse proxy the Host header may differ from the public origin - must still work
    r = c.post("/admin/settings", data={"base_url": base, "review_expiry_hours": "72", "keep_mail_log": "on"},
               headers={"Origin": "https://mailmcp.public.example", "Sec-Fetch-Site": "same-origin"})
    assert r.status_code == 303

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
                                             "label": ["work", "home"], "primary": "0",
                                             "language": "de"})
    assert r.status_code == 303
    # vCard import
    vcf = ("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Erika Mustermann\r\nUID:abc-1\r\nORG:Example Inc\r\n"
           "EMAIL;TYPE=INTERNET,WORK:erika@example.org\r\nLANG:en-GB\r\nEND:VCARD\r\n"
           "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:No Mail\r\nEND:VCARD\r\n")
    r = c.post("/admin/contacts/import", files={"file": ("c.vcf", vcf, "text/vcard")})
    assert r.status_code == 303

    # api key
    r = c.post("/admin/keys/new", data={"name": "Claude", "all_accounts": "on", "allow_contacts": "on", "allow_callbacks": "on",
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
    assert found[0]["language"] == "German"  # 'de' normalised
    erika = tool_json(mcp_call(base, key, "search_contacts", {"query": "erika"}))["results"][0]
    assert erika["language"] == "English"  # from vCard LANG
    assert "LANG:de" in c.get("/admin/contacts/export.vcf").text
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
    env["key"] = key
    # query-param key works
    r = httpx.post(base + f"/mcp?api_key={key}", headers={"Accept": "application/json, text/event-stream"},
                   json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert r.status_code == 200 and "send_email" in r.text


def wait_for(pred, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.05)
    return False


def test_callbacks_and_timeout(env):
    import hashlib
    import hmac

    base, key, c, cbs = env["base"], env["key"], env["client"], env["callbacks"]
    send = lambda **kw: mcp_call(base, key, "send_email", {"account": "Work", "to": ["contact:1"],
                                                            "subject": "CB", "body": "x", **kw})

    # loopback callback URLs are blocked by default (SSRF protection)
    r = send(callback_url=env["cb_url"] + "/hook")
    assert r["result"]["isError"] and "private" in r["result"]["content"][0]["text"]
    # invalid timeout / event / secret without url
    assert send(timeout_hours=10000)["result"]["isError"]
    assert send(callback_secret="x")["result"]["isError"]

    c.post("/admin/settings", data={"base_url": base, "review_expiry_hours": "72", "link_mode": "auto",
                                    "max_review_expiry_hours": "720", "callback_allow_private": "on", "keep_mail_log": "on", "allow_draft_updates": "on"})

    # --- approve -> 'email.sent' callback, signed
    res = tool_json(send(callback_url=env["cb_url"] + "/hook?t=abc", callback_secret="s3cret", timeout_hours=2))
    assert res["callback"]["status"] == "waiting"
    exp = res["expires_at"]
    from datetime import datetime, timezone
    left = (datetime.fromisoformat(exp) - datetime.now(timezone.utc)).total_seconds()
    assert 7000 < left <= 7200
    approve_url = env["ntfy_posts"][-1]["actions"][0]["url"]
    httpx.post(approve_url)
    assert wait_for(lambda: len(cbs) == 1)
    cb = cbs[-1]
    payload = json.loads(cb["body"])
    assert cb["path"] == "/hook?t=abc"
    assert payload["event"] == "email.sent" and payload["message_id"] == res["message_id"]
    assert "acme.example" not in cb["body"].decode()  # no addresses leaked
    sig = hmac.new(b"s3cret", cb["body"], hashlib.sha256).hexdigest()
    assert cb["headers"]["X-MailMCP-Signature"] == "sha256=" + sig
    st = tool_json(mcp_call(base, key, "get_email_status", {"message_id": res["message_id"]}))
    assert st["callback"]["status"] == "delivered"

    # --- deny via sync link route -> immediate callback (no waiting for the background loop)
    res = tool_json(send(callback_url=env["cb_url"] + "/deny"))
    httpx.post(env["ntfy_posts"][-1]["actions"][1]["url"])
    assert wait_for(lambda: len(cbs) == 2)
    assert json.loads(cbs[-1]["body"])["event"] == "email.denied"

    # --- timeout without 'expired' event -> no callback
    res = tool_json(send(callback_url=env["cb_url"] + "/noexp", timeout_hours=0.0003))
    time.sleep(1.3)
    st = tool_json(mcp_call(base, key, "get_email_status", {"message_id": res["message_id"]}))
    assert st["status"] == "expired"
    time.sleep(0.5)
    assert len(cbs) == 2

    # --- timeout with 'expired' event -> callback
    res = tool_json(send(callback_url=env["cb_url"] + "/exp", timeout_hours=0.0003,
                         callback_events=["sent", "expired"]))
    time.sleep(1.3)
    tool_json(mcp_call(base, key, "get_email_status", {"message_id": res["message_id"]}))
    assert wait_for(lambda: len(cbs) == 3)
    assert cbs[-1]["path"] == "/exp" and json.loads(cbs[-1]["body"])["event"] == "email.expired"
    # expired link can't be approved anymore
    assert "already expired" in httpx.post(env["ntfy_posts"][-1]["actions"][0]["url"]).text

    # --- failing receiver -> retry scheduled, visible in status
    env["cb_status"]["code"] = 500
    res = tool_json(send(callback_url=env["cb_url"] + "/fail"))
    httpx.post(env["ntfy_posts"][-1]["actions"][1]["url"])
    assert wait_for(lambda: len(cbs) == 4)
    time.sleep(0.3)
    st = tool_json(mcp_call(base, key, "get_email_status", {"message_id": res["message_id"]}))
    assert st["callback"]["status"] == "pending" and st["callback"]["last_error"] == "HTTP 500"
    # admin "retry callback" button delivers once the receiver works again
    env["cb_status"]["code"] = 200
    r = c.post(f"/admin/messages/{res['message_id']}/callback")
    assert r.status_code == 303 and len(cbs) == 5
    assert c.get(f"/admin/messages/{res['message_id']}").status_code == 200

    # --- key without callback permission
    c.post("/admin/keys/new", data={"name": "NoCB", "all_accounts": "on", "allow_contacts": "on",
                                     "allow_raw_addresses": "on"})
    key3 = re.search(r"(mmcp_[A-Za-z0-9_\-]+)", c.get("/admin/keys").text).group(1)
    r = mcp_call(base, key3, "send_email", {"account": "Work", "to": ["contact:1"], "subject": "x", "body": "x",
                                            "callback_url": env["cb_url"]})
    assert r["result"]["isError"] and "callbacks" in r["result"]["content"][0]["text"]


def test_mail_log(env):
    base, key, c = env["base"], env["key"], env["client"]
    settings = {"base_url": base, "review_expiry_hours": "72", "link_mode": "auto",
                "max_review_expiry_hours": "720", "callback_allow_private": "on", "allow_draft_updates": "on"}

    # Sent tab lists sent mails, searchable by subject / body / recipient
    page = c.get("/admin/sent").text
    assert "Rent" in page and "Direct" in page
    assert "Rent" in c.get("/admin/sent", params={"q": "jürgen"}).text  # recipient name, body text
    assert "Rent" not in c.get("/admin/sent", params={"q": "nothing-matches-this"}).text
    assert "Direct" in c.get("/admin/sent", params={"account": 2}).text
    assert "Rent" not in c.get("/admin/sent", params={"account": 2}).text

    # an expired mail is still fully readable (log on by default)
    res = tool_json(mcp_call(base, key, "send_email", {"account": "Work", "to": ["contact:1"], "subject": "Old",
                                                       "body": "keep me readable", "timeout_hours": 0.0003,
                                                       "attachments": [{"filename": "a.txt", "content_text": "hi"}]}))
    time.sleep(1.3)
    assert tool_json(mcp_call(base, key, "get_email_status", {"message_id": res["message_id"]}))["status"] == "expired"
    detail = c.get(f"/admin/messages/{res['message_id']}").text
    assert "keep me readable" in detail
    review = env["ntfy_posts"][-1]["click"]
    assert "keep me readable" in httpx.get(review).text

    # disable the log -> finished mails lose content, metadata stays; pending ones are untouched
    pend = tool_json(mcp_call(base, key, "send_email", {"account": "Work", "to": ["contact:1"], "subject": "Pend",
                                                        "body": "still pending"}))
    c.post("/admin/settings", data=settings)  # keep_mail_log unchecked
    detail = c.get(f"/admin/messages/{res['message_id']}").text
    assert "keep me readable" not in detail and "was not kept" in detail and "a.txt" in detail
    att_id = re.search(r"/att/(\d+)", httpx.get(review).text)
    assert att_id is None  # no download links any more
    assert "still pending" in c.get(f"/admin/messages/{pend['message_id']}").text
    st = tool_json(mcp_call(base, key, "get_email_status", {"message_id": res["message_id"]}))
    assert st["subject"] == "Old" and st["attachments"] == ["a.txt"]
    assert "not kept" in c.get("/admin/sent").text or "disabled" in c.get("/admin/sent").text

    # deny while log is disabled -> purged immediately
    httpx.post(env["ntfy_posts"][-1]["actions"][1]["url"])
    assert "still pending" not in c.get(f"/admin/messages/{pend['message_id']}").text

    # re-enable with short retention -> purged by the sweep after it passed
    c.post("/admin/settings", data={**settings, "keep_mail_log": "on", "mail_log_retention_days": "0.00001"})
    fresh = tool_json(mcp_call(base, key, "send_email", {"account": "me@home.example", "to": ["contact:2"],
                                                         "subject": "Fresh", "body": "fresh body"}))
    assert "fresh body" in c.get(f"/admin/messages/{fresh['message_id']}").text
    time.sleep(1.2)
    c.post("/admin/settings", data={**settings, "keep_mail_log": "on", "mail_log_retention_days": "0.00001"})
    assert "fresh body" not in c.get(f"/admin/messages/{fresh['message_id']}").text
    c.post("/admin/settings", data={**settings, "keep_mail_log": "on", "mail_log_retention_days": "0"})


def test_draft_update(env):
    base, key, c, sink = env["base"], env["key"], env["client"], env["sink"]
    call = lambda tool, args: mcp_call(base, key, tool, args)

    res = tool_json(call("send_email", {"account": "Work", "to": ["contact:1"], "subject": "Draft v1",
                                         "body": "first version",
                                         "attachments": [{"filename": "old.txt", "content_text": "old"}]}))
    mid = res["message_id"]
    old = env["ntfy_posts"][-1]
    old_review, old_approve = old["click"], old["actions"][0]["url"]

    # validation
    assert call("update_email", {"message_id": mid})["result"]["isError"]  # nothing to update
    assert call("update_email", {"message_id": mid, "to": []})["result"]["isError"]  # no recipients left
    assert call("update_email", {"message_id": mid, "body_format": "html"})["result"]["isError"]  # format w/o body

    before = len(sink.messages)
    upd = tool_json(call("update_email", {"message_id": mid, "subject": "Draft v2", "body": "<p>second <b>version</b></p>",
                                          "body_format": "html", "cc": ["contact:2"], "attachments": [],
                                          "timeout_hours": 5}))
    assert upd["revision"] == 2 and upd["subject"] == "Draft v2" and upd["attachments"] == []
    assert upd["status"] == "pending"
    new = env["ntfy_posts"][-1]
    assert new["title"].startswith("Updated draft (rev. 2)")
    assert new["click"] != old_review and new["actions"][0]["url"] != old_approve
    # the email notification channel got an "updated" mail too
    assert "updated, rev. 2" in message_from_bytes(sink.messages[-1][1], policy=policy.default)["Subject"]
    assert len(sink.messages) == before + 1

    # old links do nothing but point to the new revision
    r = httpx.post(old_approve)
    assert r.status_code == 409 and "revision 2" in r.text
    assert httpx.get(old_review).status_code == 409
    assert len(sink.messages) == before + 1

    # admin approving a stale page (version 1) does not send
    r = c.post(f"/admin/messages/{mid}/approve", data={"version": "1"}, follow_redirects=True)
    assert "changed this draft" in r.text
    assert len(sink.messages) == before + 1
    assert "second" in httpx.get(new["click"] + "/body").text

    # current link sends the new content
    assert "Email sent" in httpx.post(new["actions"][0]["url"]).text
    sent = message_from_bytes(sink.messages[-1][1], policy=policy.default)
    assert sent["Subject"] == "Draft v2" and "Erika" in sent["Cc"]
    assert list(sent.iter_attachments()) == []
    # no updates after the decision
    r = call("update_email", {"message_id": mid, "subject": "too late"})
    assert r["result"]["isError"] and "sent" in r["result"]["content"][0]["text"]

    # opt-out
    settings = {"base_url": base, "review_expiry_hours": "72", "link_mode": "auto", "max_review_expiry_hours": "720",
                "callback_allow_private": "on", "keep_mail_log": "on"}
    c.post("/admin/settings", data=settings)
    res = tool_json(call("send_email", {"account": "Work", "to": ["contact:1"], "subject": "x", "body": "x"}))
    r = call("update_email", {"message_id": res["message_id"], "subject": "y"})
    assert r["result"]["isError"] and "disabled" in r["result"]["content"][0]["text"]
    c.post("/admin/settings", data={**settings, "allow_draft_updates": "on"})

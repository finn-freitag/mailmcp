"""CardDAV sync against a real Radicale server (skipped if radicale isn't installed)."""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import tempfile
import time

import httpx
import pytest

pytest.importorskip("radicale")


def _port() -> int:
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def test_carddav_sync(tmp_path, monkeypatch):
    port = _port()
    storage = tmp_path / "rad"
    proc = subprocess.Popen([sys.executable, "-m", "radicale", "--server-hosts", f"127.0.0.1:{port}",
                             "--storage-filesystem-folder", str(storage), "--auth-type", "none"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        base = f"http://127.0.0.1:{port}"
        for _ in range(50):
            try:
                httpx.get(base); break
            except httpx.HTTPError:
                time.sleep(0.1)
        auth = ("alice", "x")
        book = f"{base}/alice/contacts/"
        r = httpx.request("MKCOL", book, auth=auth, content=b"""<?xml version="1.0"?>
<mkcol xmlns="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav"><set><prop>
<resourcetype><collection/><C:addressbook/></resourcetype><displayname>Contacts</displayname></prop></set></mkcol>""")
        assert r.status_code in (201, 200), r.text

        def put(name, vcf):
            r = httpx.put(book + name, auth=auth, content=vcf.encode(), headers={"Content-Type": "text/vcard"})
            assert r.status_code in (201, 204), r.text
        put("a.vcf", "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:a\r\nFN:Anna Schmidt\r\nEMAIL;TYPE=HOME:anna@example.org\r\nEND:VCARD\r\n")
        put("b.vcf", "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:b\r\nFN:Ben Ohne\r\nEND:VCARD\r\n")

        monkeypatch.setenv("MAILMCP_DATA_DIR", tempfile.mkdtemp())
        from app import carddav, db as dbm, security
        dbm.init_db()
        with dbm.session_scope() as db:
            src = dbm.AddressSource(name="rad", url=base + "/", username="alice", password_enc=security.encrypt("x"))
            db.add(src); db.flush()
            status = carddav.sync_source(db, src)
            assert "1 contacts" in status, status
            names = [c.name for c in db.scalars(dbm.select(dbm.Contact))]
            assert names == ["Anna Schmidt"]
            anna = db.scalar(dbm.select(dbm.Contact))
            anna.language = "French"  # local preference on a synced contact
            db.commit()
            # update + delete on server
            put("a.vcf", "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:a\r\nFN:Anna Meier\r\nEMAIL:anna@example.org\r\nEND:VCARD\r\n")
            put("c.vcf", "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:c\r\nFN:Carl\r\nEMAIL:c@example.org\r\nEND:VCARD\r\n")
            carddav.sync_source(db, src)
            assert sorted(c.name for c in db.scalars(dbm.select(dbm.Contact))) == ["Anna Meier", "Carl"]
            anna = db.scalar(dbm.select(dbm.Contact).where(dbm.Contact.name == "Anna Meier"))
            assert anna.language == "French"  # survives re-sync of a changed card
            httpx.delete(book + "c.vcf", auth=auth)
            carddav.sync_source(db, src)
            assert [c.name for c in db.scalars(dbm.select(dbm.Contact))] == ["Anna Meier"]
    finally:
        proc.terminate()

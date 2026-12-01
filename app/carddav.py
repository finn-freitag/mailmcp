"""Minimal CardDAV client (one-way pull sync: remote -> MailMCP).

Works with Nextcloud, ownCloud, iCloud, Fastmail, mailbox.org, Radicale, Baïkal,
SOGo, Synology, posteo, ... - any RFC 6352 server with Basic auth / app passwords.
"""
from __future__ import annotations

import logging
from urllib.parse import urljoin
from xml.etree import ElementTree as ET

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from .contacts import apply_card, parse_vcards
from .db import AddressSource, Contact, utcnow
from .security import decrypt

log = logging.getLogger("mailmcp.carddav")

NS = {"d": "DAV:", "c": "urn:ietf:params:xml:ns:carddav"}

PROP_PRINCIPAL = """<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:current-user-principal/>
<d:resourcetype/></d:prop></d:propfind>"""
PROP_HOME = """<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav">
<d:prop><c:addressbook-home-set/></d:prop></d:propfind>"""
PROP_LIST = """<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:displayname/>
<d:getetag/></d:prop></d:propfind>"""


def _multiget(hrefs: list[str]) -> str:
    inner = "".join(f"<d:href>{h}</d:href>" for h in hrefs)
    return f"""<?xml version="1.0"?><c:addressbook-multiget xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav">
<d:prop><d:getetag/><c:address-data/></d:prop>{inner}</c:addressbook-multiget>"""


class CardDAVError(Exception):
    pass


class CardDAVClient:
    def __init__(self, url: str, username: str | None, password: str | None):
        self.url = url if url.endswith("/") else url + "/"
        auth = httpx.BasicAuth(username, password or "") if username else None
        self.http = httpx.Client(auth=auth, timeout=60, follow_redirects=True,
                                 headers={"User-Agent": "MailMCP-CardDAV/1.0"})

    def close(self) -> None:
        self.http.close()

    def _req(self, method: str, url: str, body: str, depth: str) -> ET.Element:
        r = self.http.request(method, url, content=body.encode(),
                              headers={"Depth": depth, "Content-Type": "application/xml; charset=utf-8"})
        if r.status_code == 401:
            raise CardDAVError("Authentication failed (401) - check username / app password")
        if r.status_code not in (207, 200):
            raise CardDAVError(f"{method} {url} -> HTTP {r.status_code}")
        try:
            return ET.fromstring(r.content)
        except ET.ParseError as e:
            raise CardDAVError(f"Invalid XML from server: {e}") from e

    def _abs(self, href: str) -> str:
        return urljoin(self.url, href)

    @staticmethod
    def _is_addressbook(resp: ET.Element) -> bool:
        return resp.find(".//d:resourcetype/c:addressbook", NS) is not None

    def discover(self) -> list[tuple[str, str]]:
        """Return [(url, displayname)] of address books reachable from the configured URL."""
        # 1. maybe the URL is already an address book (or a home set containing them)
        books = self._list_books(self.url)
        if books:
            return books
        # 2. principal discovery (try URL, then /.well-known/carddav)
        principal = None
        for cand in (self.url, urljoin(self.url, "/.well-known/carddav")):
            try:
                root = self._req("PROPFIND", cand, PROP_PRINCIPAL, "0")
            except CardDAVError as e:
                if "401" in str(e):
                    raise
                continue
            el = root.find(".//d:current-user-principal/d:href", NS)
            if el is not None and el.text:
                principal = self._abs(el.text)
                break
        if not principal:
            raise CardDAVError("No address book found at this URL (no current-user-principal)")
        root = self._req("PROPFIND", principal, PROP_HOME, "0")
        el = root.find(".//c:addressbook-home-set/d:href", NS)
        if el is None or not el.text:
            raise CardDAVError("Server did not report an addressbook-home-set")
        books = self._list_books(self._abs(el.text))
        if not books:
            raise CardDAVError("No address books found for this account")
        return books

    def _list_books(self, url: str) -> list[tuple[str, str]]:
        try:
            root = self._req("PROPFIND", url, PROP_LIST, "1")
        except CardDAVError as e:
            if "401" in str(e):
                raise
            return []
        out = []
        for resp in root.findall("d:response", NS):
            if self._is_addressbook(resp):
                href = resp.findtext("d:href", namespaces=NS) or ""
                name = resp.findtext(".//d:displayname", namespaces=NS) or href.rstrip("/").rsplit("/", 1)[-1]
                out.append((self._abs(href), name))
        return out

    def list_cards(self, book_url: str) -> dict[str, str]:
        """href(abs) -> etag for all vCards in the book."""
        root = self._req("PROPFIND", book_url, PROP_LIST, "1")
        out = {}
        book_abs = book_url.rstrip("/")
        for resp in root.findall("d:response", NS):
            href = resp.findtext("d:href", namespaces=NS) or ""
            absu = self._abs(href)
            if absu.rstrip("/") == book_abs or resp.find(".//d:resourcetype/d:collection", NS) is not None:
                continue
            out[absu] = (resp.findtext(".//d:getetag", namespaces=NS) or "").strip()
        return out

    def fetch_cards(self, book_url: str, hrefs: list[str]) -> dict[str, tuple[str, str]]:
        """href(abs) -> (etag, vcard text)."""
        out: dict[str, tuple[str, str]] = {}
        for i in range(0, len(hrefs), 100):
            chunk = hrefs[i:i + 100]
            paths = [httpx.URL(h).raw_path.decode() for h in chunk]
            root = self._req("REPORT", book_url, _multiget(paths), "1")
            for resp in root.findall("d:response", NS):
                href = self._abs(resp.findtext("d:href", namespaces=NS) or "")
                data = resp.findtext(".//c:address-data", namespaces=NS)
                if data:
                    out[href] = ((resp.findtext(".//d:getetag", namespaces=NS) or "").strip(), data)
        return out


def sync_source(db: Session, source: AddressSource) -> str:
    client = CardDAVClient(source.url, source.username, decrypt(source.password_enc))
    try:
        books = client.discover()
        existing = {
            c.remote_href: c
            for c in db.scalars(
                select(Contact).where(Contact.source_id == source.id).options(selectinload(Contact.emails))
            )
        }
        seen: set[str] = set()
        added = updated = 0
        for book_url, _ in books:
            remote = client.list_cards(book_url)
            changed = [h for h, etag in remote.items() if h not in existing or existing[h].remote_etag != etag
                       or not etag]
            seen.update(remote.keys())
            fetched = client.fetch_cards(book_url, changed) if changed else {}
            for href, (etag, data) in fetched.items():
                cards = parse_vcards(data)
                c = existing.get(href)
                if not cards:
                    if c is not None:  # card lost its emails -> drop
                        db.delete(c)
                        existing.pop(href, None)
                    continue
                if c is None:
                    c = Contact(name=cards[0].name, source_id=source.id, remote_href=href)
                    db.add(c)
                    existing[href] = c
                    added += 1
                else:
                    updated += 1
                apply_card(c, cards[0])
                c.remote_etag = etag or remote.get(href)
        removed = 0
        for href, c in list(existing.items()):
            if href not in seen:
                db.delete(c)
                removed += 1
        total = len([h for h in existing if h in seen])
        status = f"OK - {len(books)} address book(s), {total} contacts with email (+{added} ~{updated} -{removed})"
        source.last_status = status
        source.last_sync_at = utcnow()
        db.commit()
        return status
    except Exception as e:
        db.rollback()
        source = db.merge(source)
        source.last_status = f"Error: {e}"
        source.last_sync_at = utcnow()
        db.commit()
        log.warning("CardDAV sync of %s failed: %s", source.name, e)
        raise
    finally:
        client.close()

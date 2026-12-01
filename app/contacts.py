"""Address book: search, recipient resolution, vCard import/export."""
from __future__ import annotations

import logging
import re
import unicodedata
from dataclasses import dataclass, field
from email.utils import parseaddr
from typing import Any

import vobject
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from .db import ApiKey, Contact, ContactEmail

log = logging.getLogger("mailmcp.contacts")

EMAIL_RE = re.compile(r"^[^@\s<>\"',;]+@[^@\s<>\"',;]+\.[^@\s<>\"',;]+$")


def _norm(s: str | None) -> str:
    if not s:
        return ""
    s = unicodedata.normalize("NFKD", s.casefold())
    s = "".join(c for c in s if not unicodedata.combining(c))
    return s.replace("ß", "ss")


def search(db: Session, query: str, limit: int = 10) -> list[Contact]:
    contacts = db.scalars(select(Contact).options(selectinload(Contact.emails))).all()
    tokens = [t for t in _norm(query).split() if t]
    scored: list[tuple[int, Contact]] = []
    for c in contacts:
        if not c.emails:
            continue
        if not tokens:
            scored.append((0, c))
            continue
        name = _norm(c.name)
        hay = " ".join([name, _norm(c.organization), _norm(c.notes), " ".join(_norm(e.label) for e in c.emails)])
        score = 0
        ok = True
        for t in tokens:
            if t not in hay:
                ok = False
                break
            if name.startswith(t):
                score += 10
            elif re.search(r"(^|\W)" + re.escape(t), name):
                score += 6
            elif t in name:
                score += 3
            else:
                score += 1
        if ok:
            scored.append((score, c))
    scored.sort(key=lambda x: (-x[0], x[1].name.casefold()))
    return [c for _, c in scored[:limit]]


LANGUAGES = {
    "de": "German", "en": "English", "fr": "French", "es": "Spanish", "it": "Italian", "nl": "Dutch",
    "pt": "Portuguese", "pl": "Polish", "da": "Danish", "sv": "Swedish", "no": "Norwegian", "nb": "Norwegian",
    "fi": "Finnish", "cs": "Czech", "tr": "Turkish", "ru": "Russian", "uk": "Ukrainian", "el": "Greek",
    "hu": "Hungarian", "ro": "Romanian", "ja": "Japanese", "zh": "Chinese", "ko": "Korean", "ar": "Arabic",
}


def language_name(value: str | None) -> str | None:
    """'de', 'de-AT', 'German' -> 'German' (unknown values are kept as given)."""
    if not value or not value.strip():
        return None
    v = value.strip()
    code = v.split("-")[0].split("_")[0].lower()
    return LANGUAGES.get(code, v)


def language_code(name: str | None) -> str | None:
    if not name:
        return None
    for code, n in LANGUAGES.items():
        if n.lower() == name.lower():
            return code
    return name if re.fullmatch(r"[A-Za-z]{2,3}(-[A-Za-z0-9]+)*", name) else None


def contact_for_ai(c: Contact) -> dict[str, Any]:
    """Representation for AI agents: never contains mail addresses."""
    prim = c.primary_email
    return {
        "contact_id": c.id,
        "recipient": f"contact:{c.id}",
        "name": c.name,
        "organization": c.organization or None,
        "notes": c.notes or None,
        "language": c.language or None,
        "emails": [
            {"recipient": f"email:{e.id}", "label": e.label or None, "primary": prim is not None and e.id == prim.id}
            for e in c.emails
        ],
    }


# ------------------------------------------------------------ recipients
class RecipientError(ValueError):
    pass


def resolve_recipient(db: Session, value: str, key: ApiKey | None) -> dict[str, Any]:
    value = (value or "").strip()
    m = re.fullmatch(r"contact:(\d+)", value, re.I)
    if m:
        if key is not None and not key.allow_contacts:
            raise RecipientError("This API key may not use the address book")
        c = db.get(Contact, int(m.group(1)))
        if c is None or not c.emails:
            raise RecipientError(f"Unknown contact or contact without email: {value}")
        e = c.primary_email
        assert e is not None
        return {"email": e.email, "name": c.name, "contact_id": c.id, "ref": f"email:{e.id}"}
    m = re.fullmatch(r"email:(\d+)", value, re.I)
    if m:
        if key is not None and not key.allow_contacts:
            raise RecipientError("This API key may not use the address book")
        e = db.get(ContactEmail, int(m.group(1)))
        if e is None:
            raise RecipientError(f"Unknown address book entry: {value}")
        return {"email": e.email, "name": e.contact.name, "contact_id": e.contact_id, "ref": f"email:{e.id}"}

    name, addr = parseaddr(value)
    if not addr or not EMAIL_RE.match(addr):
        raise RecipientError(
            f"Invalid recipient '{value}'. Use 'contact:<id>' / 'email:<id>' from search_contacts"
            + (" or a plain email address." if key is None or key.allow_raw_addresses else ".")
        )
    if key is not None and not key.allow_raw_addresses:
        raise RecipientError(
            "This API key may only send to address book entries. Use search_contacts and pass 'contact:<id>'."
        )
    return {"email": addr, "name": name or None, "contact_id": None, "ref": None}


def resolve_many(db: Session, values: list[str] | str | None, key: ApiKey | None) -> list[dict[str, Any]]:
    if not values:
        return []
    if isinstance(values, str):
        values = [v for v in re.split(r"[;\n]", values) if v.strip()] if ("contact:" in values or "email:" in values) \
            else [v for v in values.split(",") if v.strip()]
    out, seen = [], set()
    for v in values:
        r = resolve_recipient(db, v, key)
        if r["email"].lower() not in seen:
            seen.add(r["email"].lower())
            out.append(r)
    return out


def display_addr(name: str | None, email: str) -> str:
    """Human readable 'Name <addr>' (no RFC 2047 encoding)."""
    if not name:
        return email
    if any(ch in name for ch in ',;<>"@'):
        name = '"' + name.replace('"', "'") + '"'
    return f"{name} <{email}>"


def describe_for_ai(r: dict[str, Any]) -> str:
    if r.get("ref"):
        return f"{r.get('name') or 'Contact'} (address book, {r['ref']})"
    return display_addr(r.get("name"), r["email"])


def describe_full(r: dict[str, Any]) -> str:
    return display_addr(r.get("name"), r["email"])


# ------------------------------------------------------------ vCard
@dataclass
class ParsedCard:
    uid: str | None
    name: str
    organization: str | None
    notes: str | None
    emails: list[tuple[str, str | None, bool]] = field(default_factory=list)  # (email, label, preferred)
    language: str | None = None


def _types(prop) -> list[str]:
    out: list[str] = []
    for k, v in prop.params.items():
        if k.upper() == "TYPE":
            for x in v:
                out.extend(p.strip() for p in x.split(","))
        elif k.upper() == "PREF":
            out.append("PREF")
    return out


def parse_vcards(text: str) -> list[ParsedCard]:
    cards: list[ParsedCard] = []
    # vobject chokes on some exotic lines; split cards and parse individually
    chunks = re.findall(r"BEGIN:VCARD.*?END:VCARD", text, re.S | re.I)
    for chunk in chunks:
        try:
            vc = vobject.readOne(chunk, ignoreUnreadable=True)
        except Exception as e:  # pragma: no cover - depends on input
            log.warning("Skipping unparsable vCard: %s", e)
            continue
        card = parse_vcard_obj(vc)
        if card:
            cards.append(card)
    return cards


def parse_vcard_obj(vc) -> ParsedCard | None:
    c = vc.contents
    name = ""
    if "fn" in c and str(c["fn"][0].value).strip():
        name = str(c["fn"][0].value).strip()
    elif "n" in c:
        n = c["n"][0].value
        name = " ".join(x for x in [getattr(n, "prefix", ""), getattr(n, "given", ""), getattr(n, "additional", ""),
                                    getattr(n, "family", "")] if x).strip()
    org = None
    if "org" in c:
        v = c["org"][0].value
        org = " / ".join(x for x in v if x) if isinstance(v, list) else str(v)
    notes = str(c["note"][0].value) if "note" in c else None
    uid = str(c["uid"][0].value) if "uid" in c else None
    language = language_name(str(c["lang"][0].value)) if "lang" in c else None
    emails: list[tuple[str, str | None, bool]] = []
    for e in c.get("email", []):
        addr = str(e.value).strip().removeprefix("mailto:")
        if not EMAIL_RE.match(addr):
            continue
        types = _types(e)
        pref = any(t.upper() == "PREF" for t in types)
        labels = [t.lower() for t in types if t.upper() not in ("PREF", "INTERNET", "X-INTERNET")]
        emails.append((addr, labels[0] if labels else None, pref))
    if not emails:
        return None
    if not name:
        name = org or emails[0][0].split("@")[0]
    return ParsedCard(uid=uid, name=name, organization=org or None, notes=notes or None, emails=emails,
                      language=language)


def apply_card(contact: Contact, card: ParsedCard) -> None:
    contact.name = card.name
    contact.organization = card.organization
    contact.notes = card.notes
    contact.remote_uid = card.uid
    if card.language and not contact.language:  # a locally chosen language always wins
        contact.language = card.language
    has_pref = any(p for _, _, p in card.emails)
    contact.emails.clear()
    for i, (addr, label, pref) in enumerate(card.emails):
        contact.emails.append(
            ContactEmail(email=addr, label=label, is_primary=(pref if has_pref else i == 0), position=i)
        )


def to_vcard(c: Contact) -> str:
    v = vobject.vCard()
    v.add("fn").value = c.name
    parts = c.name.rsplit(" ", 1)
    v.add("n").value = vobject.vcard.Name(family=parts[-1] if len(parts) > 1 else c.name,
                                          given=parts[0] if len(parts) > 1 else "")
    if c.organization:
        v.add("org").value = [c.organization]
    if c.notes:
        v.add("note").value = c.notes
    if language_code(c.language):
        v.add("lang").value = language_code(c.language)
    v.add("uid").value = c.remote_uid or f"mailmcp-{c.id}"
    for e in c.emails:
        p = v.add("email")
        p.value = e.email
        types = ["INTERNET"]
        if e.label:
            types.append(e.label.upper())
        if e.is_primary:
            types.append("PREF")
        p.type_paramlist = types
    return v.serialize()

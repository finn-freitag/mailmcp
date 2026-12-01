from __future__ import annotations

import json
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Text,
    create_engine,
    event,
    select,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker
from sqlalchemy.types import TypeDecorator

from . import config


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class UTCDateTime(TypeDecorator):
    """SQLite drops tz info; always hand out aware UTC datetimes."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is not None and value.tzinfo is not None:
            value = value.astimezone(timezone.utc).replace(tzinfo=None)
        return value

    def process_result_value(self, value, dialect):
        if value is not None and value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value


class Base(DeclarativeBase):
    pass


class Account(Base):
    __tablename__ = "accounts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    email: Mapped[str] = mapped_column(String(320))
    display_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    smtp_host: Mapped[str] = mapped_column(String(255))
    smtp_port: Mapped[int] = mapped_column(Integer, default=587)
    smtp_security: Mapped[str] = mapped_column(String(16), default="starttls")  # ssl | starttls | none
    smtp_username: Mapped[str | None] = mapped_column(String(320), nullable=True)
    smtp_password_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    require_review: Mapped[bool] = mapped_column(Boolean, default=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    # Optional: store a copy of sent mails in the IMAP "Sent" folder
    imap_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    imap_host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    imap_port: Mapped[int] = mapped_column(Integer, default=993)
    imap_username: Mapped[str | None] = mapped_column(String(320), nullable=True)
    imap_password_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    imap_sent_folder: Mapped[str] = mapped_column(String(200), default="Sent")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    @property
    def from_header(self) -> str:
        from .contacts import display_addr

        return display_addr(self.display_name, self.email)


class AddressSource(Base):
    __tablename__ = "address_sources"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(32), default="carddav")
    url: Mapped[str] = mapped_column(Text)
    username: Mapped[str | None] = mapped_column(String(320), nullable=True)
    password_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    sync_interval_minutes: Mapped[int] = mapped_column(Integer, default=60)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_sync_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_status: Mapped[str | None] = mapped_column(Text, nullable=True)
    contacts: Mapped[list["Contact"]] = relationship(back_populates="source", cascade="all, delete-orphan")


class Contact(Base):
    __tablename__ = "contacts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(300))
    organization: Mapped[str | None] = mapped_column(String(300), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    # preferred language for mails to this person (e.g. "German"); local field, kept across syncs
    language: Mapped[str | None] = mapped_column(String(100), nullable=True)
    source_id: Mapped[int | None] = mapped_column(ForeignKey("address_sources.id"), nullable=True)
    remote_href: Mapped[str | None] = mapped_column(Text, nullable=True)
    remote_etag: Mapped[str | None] = mapped_column(Text, nullable=True)
    remote_uid: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)
    source: Mapped[AddressSource | None] = relationship(back_populates="contacts")
    emails: Mapped[list["ContactEmail"]] = relationship(
        back_populates="contact", cascade="all, delete-orphan", order_by="ContactEmail.position"
    )

    @property
    def primary_email(self) -> "ContactEmail | None":
        for e in self.emails:
            if e.is_primary:
                return e
        return self.emails[0] if self.emails else None


class ContactEmail(Base):
    __tablename__ = "contact_emails"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    contact_id: Mapped[int] = mapped_column(ForeignKey("contacts.id", ondelete="CASCADE"))
    email: Mapped[str] = mapped_column(String(320))
    label: Mapped[str | None] = mapped_column(String(100), nullable=True)
    is_primary: Mapped[bool] = mapped_column(Boolean, default=False)
    position: Mapped[int] = mapped_column(Integer, default=0)
    contact: Mapped[Contact] = relationship(back_populates="emails")


class ApiKey(Base):
    __tablename__ = "api_keys"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    key_prefix: Mapped[str] = mapped_column(String(32))
    key_hash: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    account_ids: Mapped[list[int] | None] = mapped_column(JSON, nullable=True)  # None = all accounts
    force_review: Mapped[bool] = mapped_column(Boolean, default=False)
    allow_raw_addresses: Mapped[bool] = mapped_column(Boolean, default=True)
    allow_contacts: Mapped[bool] = mapped_column(Boolean, default=True)
    allow_callbacks: Mapped[bool] = mapped_column(Boolean, default=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    def may_use(self, account: Account) -> bool:
        return self.account_ids is None or account.id in self.account_ids


class Message(Base):
    __tablename__ = "messages"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    account_id: Mapped[int] = mapped_column(ForeignKey("accounts.id"))
    api_key_id: Mapped[int | None] = mapped_column(ForeignKey("api_keys.id"), nullable=True)
    # pending | sent | denied | failed | expired | cancelled
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    requires_review: Mapped[bool] = mapped_column(Boolean, default=True)
    subject: Mapped[str] = mapped_column(Text, default="")
    body_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    body_html: Mapped[str | None] = mapped_column(Text, nullable=True)
    to_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    cc_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    bcc_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    reply_to: Mapped[str | None] = mapped_column(String(320), nullable=True)
    in_reply_to: Mapped[str | None] = mapped_column(Text, nullable=True)
    references: Mapped[str | None] = mapped_column(Text, nullable=True)
    review_token: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    approve_token: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    deny_token: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    decided_via: Mapped[str | None] = mapped_column(String(32), nullable=True)
    decision_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    sent_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    message_id_header: Mapped[str | None] = mapped_column(Text, nullable=True)
    notify_log: Mapped[str | None] = mapped_column(Text, nullable=True)
    # agent callback webhook
    callback_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    callback_secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    callback_events: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    callback_status: Mapped[str | None] = mapped_column(String(16), nullable=True)  # pending|delivered|failed
    callback_attempts: Mapped[int | None] = mapped_column(Integer, nullable=True, default=0)
    callback_next_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True, index=True)
    callback_last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    callback_delivered_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    # mail log: body + attachment data removed (log disabled / retention passed)
    content_purged: Mapped[bool] = mapped_column(Boolean, default=False)
    # draft revisions (agent may update a pending draft; every update rotates the links)
    version: Mapped[int] = mapped_column(Integer, default=1)
    updated_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    account: Mapped[Account] = relationship()
    api_key: Mapped[ApiKey | None] = relationship()
    attachments: Mapped[list["Attachment"]] = relationship(
        back_populates="message", cascade="all, delete-orphan", order_by="Attachment.id"
    )

    @property
    def all_recipients(self) -> list[dict[str, Any]]:
        return list(self.to_json or []) + list(self.cc_json or []) + list(self.bcc_json or [])

    @property
    def visible_attachments(self) -> list["Attachment"]:
        return [a for a in self.attachments if not a.inline]


class SupersededToken(Base):
    """Links from notifications of an older draft revision -> point to the current one."""

    __tablename__ = "superseded_tokens"
    token: Mapped[str] = mapped_column(String(64), primary_key=True)
    message_id: Mapped[str] = mapped_column(ForeignKey("messages.id", ondelete="CASCADE"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    message: Mapped["Message"] = relationship()


class Attachment(Base):
    __tablename__ = "attachments"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    message_id: Mapped[str] = mapped_column(ForeignKey("messages.id", ondelete="CASCADE"))
    filename: Mapped[str] = mapped_column(String(500))
    content_type: Mapped[str] = mapped_column(String(200), default="application/octet-stream")
    size: Mapped[int] = mapped_column(Integer, default=0)
    inline: Mapped[bool] = mapped_column(Boolean, default=False)
    content_id: Mapped[str | None] = mapped_column(String(200), nullable=True)
    data: Mapped[bytes] = mapped_column(LargeBinary)
    message: Mapped[Message] = relationship(back_populates="attachments")


class NotificationChannel(Base):
    __tablename__ = "notification_channels"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(16))  # ntfy | email | webhook
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    notify_direct_sends: Mapped[bool] = mapped_column(Boolean, default=False)
    # None = all accounts, else list of account ids this channel is responsible for
    account_ids: Mapped[list[int] | None] = mapped_column(JSON, nullable=True)
    config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    def applies_to(self, account_id: int) -> bool:
        return not self.account_ids or account_id in self.account_ids


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[str] = mapped_column(Text)


_connect_args = {"check_same_thread": False} if config.DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(config.DATABASE_URL, connect_args=_connect_args, pool_pre_ping=True)

if config.DATABASE_URL.startswith("sqlite"):

    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA busy_timeout=5000")
        cur.close()


SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


@contextmanager
def session_scope() -> Iterator[Session]:
    s = SessionLocal()
    try:
        yield s
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()


def get_db() -> Iterator[Session]:
    s = SessionLocal()
    try:
        yield s
    finally:
        s.close()


# ---- settings helpers -------------------------------------------------------

DEFAULT_SETTINGS: dict[str, Any] = {
    "base_url": config.BASE_URL,
    "review_expiry_hours": 72,
    # auto  = approve/deny links act immediately in a browser (JS auto-submit; link scanners don't trigger it)
    # click = links open a confirmation page with a button
    "link_mode": "auto",
    # upper limit for the pending timeout an agent may request (hours)
    "max_review_expiry_hours": 720,
    # allow agent callbacks to private / loopback / link-local addresses (e.g. LAN automation)
    "callback_allow_private": False,
    # mail log ("Sent" tab): keep contents of finished mails
    "keep_mail_log": True,
    # delete contents of finished mails after N days (0 = keep forever)
    "mail_log_retention_days": 0,
    # agents may change their own drafts while they are still pending review
    "allow_draft_updates": True,
}


def get_setting(db: Session, key: str) -> Any:
    row = db.get(Setting, key)
    if row is None:
        return DEFAULT_SETTINGS.get(key)
    try:
        return json.loads(row.value)
    except ValueError:
        return row.value


def set_setting(db: Session, key: str, value: Any) -> None:
    row = db.get(Setting, key)
    if row is None:
        db.add(Setting(key=key, value=json.dumps(value)))
    else:
        row.value = json.dumps(value)


def base_url(db: Session) -> str:
    return str(get_setting(db, "base_url") or config.BASE_URL).rstrip("/")


def init_db() -> None:
    Base.metadata.create_all(engine)
    _add_missing_columns()


def _add_missing_columns() -> None:
    """Tiny forward-only migration: add columns introduced in newer versions."""
    from sqlalchemy import inspect, text

    insp = inspect(engine)
    with engine.begin() as conn:
        for table in Base.metadata.sorted_tables:
            existing = {c["name"] for c in insp.get_columns(table.name)}
            for col in table.columns:
                if col.name in existing:
                    continue
                ddl = f'ALTER TABLE {table.name} ADD COLUMN "{col.name}" {col.type.compile(engine.dialect)}'
                default = getattr(col.default, "arg", None)
                if isinstance(default, bool):
                    ddl += f" DEFAULT {int(default)}"
                elif isinstance(default, (int, float)):
                    ddl += f" DEFAULT {default}"
                elif isinstance(default, str):
                    ddl += " DEFAULT '" + default.replace("'", "''") + "'"
                conn.execute(text(ddl))


__all__ = [
    "Account",
    "AddressSource",
    "ApiKey",
    "Attachment",
    "Contact",
    "ContactEmail",
    "Message",
    "NotificationChannel",
    "Setting",
    "select",
    "session_scope",
    "get_db",
    "utcnow",
]

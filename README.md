# MailMCP

A self-hosted [MCP](https://modelcontextprotocol.io) server that lets AI agents send emails from your mail accounts. **You stay in control.** By default every mail an agent drafts has to be approved by you, with one tap from a push notification.

```
AI agent ──MCP (API key)──▶ MailMCP ──▶ notification (ntfy / email / webhook)
                               │              │
                               │        you tap "Approve"
                               ▼              │
                          SMTP account ◀──────┘
```

## Features

- **Multiple SMTP accounts.** Agents pick a sender by id, address or name. Review can be required or turned off per account. An optional IMAP copy goes to the "Sent" folder.
- **Review workflow.** Each draft gets a page on a random, unguessable link with the full preview: HTML rendered safely in a sandbox, a plain-text tab, recipients, and attachments (image thumbnails, PDF preview, download). The page has **Approve** and **Deny** buttons, plus an optional note that the agent can read.
- **One-click links.** Each draft has its own approve link and deny link. A double click or a parallel request never sends a mail twice.
- **Notifications:**
  - **ntfy** (default): the push shows the recipients, the start of the mail and the number of attachments. Tapping the notification opens the review page. It has **Approve** and **Deny** action buttons, which either open the link in a browser or work in the background with one tap. You can use your own ntfy server, and access tokens are supported.
  - **Email**: contains the full draft, Approve/Deny buttons and a link to the review page.
  - **Custom HTTP webhook**: a JSON payload with `review_url`, `approve_url`, `deny_url` and the mail metadata. Optional HMAC signature and custom headers.
  - Each channel can be limited to certain accounts and can also report mails that were sent directly.
- **Direct sending.** Turn review off for an account and agents send immediately. An API key can still force review.
- **Address book.** Agents search by name, company or notes and get opaque references (`contact:12`, `email:34`). **They never see the real addresses.** The address book has:
  - CardDAV sync (Nextcloud, iCloud, Fastmail, mailbox.org, Posteo, Radicale, Baïkal, Synology, SOGo, …) with automatic discovery
  - vCard import/export (for Google Contacts, Outlook, Apple, Thunderbird exports)
- **API keys** per agent/client. Each key can be limited to certain accounts, made to always require review, restricted to address-book recipients only, or blocked from the address book. Keys are stored only as hashes.
- Plain-text or HTML mails, attachments, inline images (`cid:`), Reply-To, threading (`In-Reply-To`).
- Pending mails expire after a set time (default 72 h).
- Stored SMTP, IMAP and CardDAV passwords are encrypted at rest.

## Quick start (Docker Compose)

```bash
mkdir mailmcp && cd mailmcp
curl -O https://raw.githubusercontent.com/finn-freitag/mailmcp/main/docker-compose.yml
curl -o .env https://raw.githubusercontent.com/finn-freitag/mailmcp/main/.env.example
# edit .env: set MAILMCP_BASE_URL to the public URL of the instance
docker compose up -d
```

> While the repository is private, the image on GHCR is private too. Run `docker login ghcr.io -u <github-user>` with a personal access token (scope `read:packages`) first, or build locally (`build: .` in the compose file).

Open `http://<host>:8000`, set the admin password and follow the getting-started checklist:

1. **Accounts**: add your SMTP account(s). Use "Run test" to check the login.
2. **Notifications**: add ntfy. A secret random topic is generated; subscribe to it in the ntfy app. Press "Test".
3. **Address book**: add a CardDAV source or import a `.vcf` file (optional).
4. **API keys**: create a key and connect your AI client (see below).

Put MailMCP behind a reverse proxy with HTTPS (Caddy, Traefik, nginx…). Approval links must be reachable from your phone. All state lives in `./data`. Back up the whole folder, including `secret.key`, which is needed to decrypt the stored passwords.

### Configuration (environment)

| Variable | Default | |
|---|---|---|
| `MAILMCP_BASE_URL` | `http://localhost:8000` | Public URL, used for links. Can also be changed in Settings. |
| `MAILMCP_ADMIN_PASSWORD` | – | Fixed admin password. If unset, the setup page asks for one. |
| `MAILMCP_SECRET_KEY` | generated (`data/secret.key`) | Encryption and session secret |
| `MAILMCP_MAX_ATTACHMENT_MB` | `25` | Max. total attachment size per mail |
| `MAILMCP_ALLOW_QUERY_API_KEY` | `true` | Accept `?api_key=` for clients without header support |
| `MAILMCP_SECURE_COOKIES` | `true` if BASE_URL is https | |
| `MAILMCP_DATA_DIR` | `/data` (Docker) | |

## Connecting AI clients

Endpoint: `https://<your-host>/mcp` (Streamable HTTP), header `Authorization: Bearer <api key>`. `X-API-Key: <key>` also works.

**Claude Code**
```bash
claude mcp add --transport http mailmcp https://mailmcp.example.com/mcp --header "Authorization: Bearer mmcp_..."
```

**Claude Desktop / Cursor / others** (via `mcp-remote`)
```json
{
  "mcpServers": {
    "mailmcp": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://mailmcp.example.com/mcp", "--header", "Authorization: Bearer mmcp_..."]
    }
  }
}
```

**claude.ai custom connectors and other clients without custom headers:** `https://mailmcp.example.com/mcp?api_key=mmcp_...`. The key is redacted from access logs.

### Tools

| Tool | |
|---|---|
| `list_accounts` | Sender accounts the key may use, and whether they need review |
| `search_contacts(query, limit)` | Address book search. Returns `contact:<id>` / `email:<id>` references, no addresses |
| `get_contact(contact_id)` | One contact (addresses hidden) |
| `send_email(to, subject, body, body_format, account, cc, bcc, attachments, text_alternative, reply_to, in_reply_to)` | Send or submit a mail for review. Recipients are references or plain addresses. Attachments use `{filename, content_base64 \| content_text, content_type?, content_id?}` |
| `get_email_status(message_id)` | `pending`, `sent`, `denied` (+ the user's note), `failed`, `expired`, `cancelled` |
| `list_emails(status, limit)` | Recent mails of this key |
| `cancel_email(message_id)` | Withdraw a pending mail |

## Security notes

- The review, approve and deny links each contain their own 256-bit random token. Anyone with a link can act on that mail, so don't forward notifications.
- Opening an approve/deny link with GET never acts by itself. In "one click" mode (Settings), a small script in the browser submits a POST right away. Mail security scanners that prefetch links don't run it, so they can't approve mails by accident. "Confirm" mode always shows a button. A plain `POST` to the link acts immediately (used by ntfy background buttons and webhooks).
- HTML drafts are shown in a sandboxed iframe with a strict CSP: no scripts, no forms.
- On a public ntfy server, anyone who knows the topic can read your notifications (recipient, subject, preview). Keep the generated topic secret, or use your own ntfy server with access control.
- The admin UI uses a session cookie (SameSite=Lax) and blocks cross-site POSTs. Repeated wrong passwords trigger a login rate limit.

## Development

```bash
python -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
MAILMCP_DATA_DIR=./data .venv/bin/uvicorn app.main:app --reload
.venv/bin/pytest -q          # end-to-end tests (SMTP sink, fake ntfy, Radicale CardDAV)
```

Stack: Python 3.13, FastAPI, MCP Python SDK (v2), SQLAlchemy/SQLite, Jinja2. There is no JS build step.

Each push to `main` runs the tests and publishes `ghcr.io/finn-freitag/mailmcp:latest` (amd64 + arm64). Tags `vX.Y.Z` publish versioned images.

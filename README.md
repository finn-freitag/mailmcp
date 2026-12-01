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
- **Draft updates.** While a mail waits for review, the agent can change it with `update_email`. Every revision triggers a new notification and gets new approve/deny links, so links of older revisions stop working: you can never approve a version you haven't seen. This can be turned off in Settings.
- **Direct sending.** Turn review off for an account and agents send immediately. An API key can still force review.
- **Address book.** Agents search by name, company or notes and get opaque references (`contact:12`, `email:34`). **They never see the real addresses.** The address book has:
  - CardDAV sync (Nextcloud, iCloud, Fastmail, mailbox.org, Posteo, Radicale, Baïkal, Synology, SOGo, …) with automatic discovery
  - vCard import/export (for Google Contacts, Outlook, Apple, Thunderbird exports)
  - Preferred **email language** per contact (e.g. German for one person, English for another). Agents see it in search results and write in that language by default. It can also be set on synced contacts and survives re-syncs. vCard `LANG` is imported and exported.
- **API keys** per agent/client. Each key can be limited to certain accounts, made to always require review, restricted to address-book recipients only, or blocked from the address book. Keys are stored only as hashes.
- Plain-text or HTML mails, attachments, inline images (`cid:`), Reply-To, threading (`In-Reply-To`).
- **Mail log / "Sent" tab.** All sent mails can be read at any time, like a Sent folder, with search and an account filter. Denied and expired mails stay readable under "All mails". Optional retention period. The log can be turned off: then body and attachments are deleted as soon as a mail is finished, and only metadata is kept.
- Pending mails expire after a timeout: 72 h by default, or a timeout the agent sets per mail.
- **Agent callbacks (optional).** An agent can pass a `callback_url` and gets a signed POST when its mail is sent, denied or fails, and optionally when it times out. See [Getting the outcome](#getting-the-outcome).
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
| `search_contacts(query, limit)` | Address book search. Returns `contact:<id>` / `email:<id>` references and the preferred `language`, no addresses |
| `get_contact(contact_id)` | One contact (addresses hidden) |
| `send_email(to, subject, body, body_format, account, cc, bcc, attachments, text_alternative, reply_to, in_reply_to, timeout_hours, callback_url, callback_events, callback_secret)` | Send or submit a mail for review. Recipients are references or plain addresses. Attachments use `{filename, content_base64 \| content_text, content_type?, content_id?}` |
| `get_email_status(message_id)` | `pending`, `sent`, `denied` (+ the user's note), `failed`, `expired`, `cancelled` |
| `list_emails(status, limit)` | Recent mails of this key |
| `update_email(message_id, to?, cc?, bcc?, subject?, body?, body_format?, text_alternative?, attachments?, reply_to?, timeout_hours?)` | Change a pending draft. Only the given fields change; lists replace the old ones. Creates a new revision and notifies you again |
| `cancel_email(message_id)` | Withdraw a pending mail |

### Getting the outcome

An agent can learn what happened to its mail in two ways:

**1. Polling.** Call `get_email_status(message_id)` or `list_emails(status="pending")`. When a mail was denied, the result includes `note_from_user` if you typed a note.

**2. Callback webhook (optional).** Pass these to `send_email`:

| Parameter | |
|---|---|
| `callback_url` | `http(s)` URL that receives a `POST` with JSON. Put a token in the URL if the receiver needs one. |
| `callback_events` | Which outcomes trigger the callback, from `sent`, `denied`, `failed`, `expired`. Default `["sent","denied","failed"]`. Add `"expired"` to be told when the timeout passed without a decision. |
| `callback_secret` | Optional. The body is then signed: `X-MailMCP-Signature: sha256=<hex HMAC-SHA256(body, secret)>` |
| `timeout_hours` | How long the mail may wait for approval. Default is the server setting (72 h). Capped at "max timeout" in Settings (720 h). |

Payload (the same fields as `get_email_status`, plus `event`; it never contains real addresses of address-book contacts):

```json
{
  "event": "email.denied",
  "timestamp": "2026-12-01T13:00:00+00:00",
  "message_id": "4f0c…",
  "status": "denied",
  "account": "me@work.example",
  "to": ["Jürgen Müller (address book, email:3)"], "cc": [], "bcc": [],
  "subject": "Rent",
  "attachments": ["invoice.pdf"],
  "created_at": "…", "decided_at": "…",
  "note_from_user": "too informal"
}
```

Headers: `X-MailMCP-Event`, `X-MailMCP-Message-Id`, `X-MailMCP-Attempt`, and `X-MailMCP-Signature` if a secret was given.

**Delivery and retries:** any 2xx response counts as delivered. Redirects are not followed. On an error or timeout MailMCP retries after 1 min, 5 min, 30 min, 2 h and 6 h, then gives up. HTTP `410 Gone` stops retries immediately. The admin message page shows the callback status and has a "Retry callback" button. If a mail fails and you later retry it successfully, the agent gets another callback for `sent`.

**Restrictions:** callbacks can be disabled per API key. By default, callback URLs that resolve to private, loopback or link-local addresses are rejected. This keeps agents from making MailMCP send requests into your LAN. Allow them in Settings if your automations run locally.

## Security notes

- The review, approve and deny links each contain their own 256-bit random token. Anyone with a link can act on that mail, so don't forward notifications.
- Opening an approve/deny link with GET never acts by itself. In "one click" mode (Settings), a small script in the browser submits a POST right away. Mail security scanners that prefetch links don't run it, so they can't approve mails by accident. "Confirm" mode always shows a button. A plain `POST` to the link acts immediately (used by ntfy background buttons and webhooks).
- Each draft revision has its own links. Approving from the admin page or review page also checks the revision, so a draft changed by the agent after you opened it is never sent.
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

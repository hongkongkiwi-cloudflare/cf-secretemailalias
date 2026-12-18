# cf-secretemailalias

Self-hosted, multi-user email alias service built for **Cloudflare Workers** in **100% Rust**. It provides a complete web UI and API-compatible backends for **SimpleLogin**, **addy.io**, **Bitwarden**, and **Vaultwarden** clients, with inbound/outbound email handled entirely on Cloudflare (Email Routing, Email Sending, D1, R2, Workers Cron) — no VPS, Postfix, Docker, or external database required.

## Features

- **SimpleLogin browser extension** — point "API URL" at this Worker and sign in with an API key or password (TOTP MFA supported by both the extension and the web UI). Includes numeric (rowid-backed) IDs and mobile-friendly endpoints: register, activate/reactivate, sudo, forgot_password, cookie_token, api_to_cookie, unlink Proton, account deletion.
- **addy.io browser extension** — point "Change Instance" at this Worker; credential login, API keys, aliases CRUD/filters/pagination, labels, recipients, pin/activate, restore/forget, blocklist, bulk alias/blocklist operations, domain CRUD + default recipient + sending checks, auto-create regex, account details.
- **Bitwarden & Vaultwarden** — Username Generator → *Forwarded email alias* works for both services with the same API keys and base URL. Vaultwarden needs no server-side configuration because the Bitwarden web vault generates aliases client-side.
- **Inbound email** via Cloudflare Email Routing catch-all → Worker `email()` handler: MIME parsing, sender-hiding rewrite, tracking-pixel stripping, attachment/inline preservation, multi-recipient forwarding, reverse-alias replies, addy "send from alias" plus-addressing, plus-tag routing, auto-create aliases, blocklist/contact blocking, strict Cloudflare DMARC verification for send-from addresses, retry-safe idempotency.
- **Forwarding modes** — direct raw `message.forward()` (verified destinations, forward-only) or rewritten forwarding via Cloudflare Email Sending, Resend, or Brevo.
- **PGP/MIME** — per-recipient and per-contact OpenPGP public keys; matching forwards, reverse-alias replies, and addy send-from messages are encrypted as RFC 3156 `multipart/encrypted` PGP/MIME through the Cloudflare `send_email` binding (per-alias opt-out).
- **Opt-in mail archive + web inbox** — raw messages stored privately in R2 (`MAIL_R2`), metadata in D1, sanitized reader in a sandboxed frame, attachment/raw `.eml` downloads, per-user retention enforced by a daily cron trigger.
- **Account security** — Argon2id (default) or PBKDF2 password hashing, TOTP two-factor authentication, **WebAuthn/FIDO2 passkeys** (ES256/EdDSA, `/assets/webauthn.js`), optional self-registration email verification (`/verify`) login/MFA/alias-creation rate limits in D1, CSRF tokens, HTTP-only `SameSite=Lax` session cookies, per-response CSP/nosniff/frame headers, CORS for extensions and web vaults, hashed API keys (`addy_io_` + 40 alphanumeric chars — valid for both extensions).
- **Admin UI** — user creation/reset, admin toggles, domain management (including one-click Cloudflare zone/Email Routing onboarding when API credentials are configured), self-registration toggle (`REGISTRATION_OPEN`), instance status.
- **Rust SSR UI** (`maud`) with minimal vanilla JS: dashboard, aliases (edit, contacts/reverse aliases, send-from-alias compose), recipients/PGP, labels, blocklist, domains (Cloudflare onboarding), API keys, activity, inbox (search/archive), settings, account (passkeys/TOTP/password), users, password reset (`/forgot`, `/reset`).

## Compatibility scope

| Client | Custom server setting | Status |
|---|---|---|
| SimpleLogin browser extension | "Set API URL" | Supported (verified against current extension endpoints) |
| addy.io browser extension | "Change Instance" | Supported |
| Bitwarden clients (extension, desktop, web, mobile via SDK) | Forwarded email alias → SimpleLogin/Addy.io self-hosted server URL | Supported and covered by contract checks |
| Vaultwarden web vault | Client-side Bitwarden web vault settings | Supported (no Vaultwarden server changes needed) |
| SimpleLogin mobile apps | API URL setting | Best-effort over the same endpoints; not E2E tested |
| addy.io bulk + domain write endpoints | — | Supported (OpenAPI-matched, covered by smoke tests) |
| SimpleLogin mobile companion endpoints | — | Numeric IDs + mobile endpoints supported; no Android/iOS app E2E |
| AliasVault | Self-hosted API | **Deferred** — requires SRP + zero-knowledge vault sync + E2EE storage, a separate large protocol |

Also not implemented: Cloudflare Email Sending domain onboarding via API (Email Routing zone onboarding + catch-all rule is automated). See [docs/aliasvault-spike.md](docs/aliasvault-spike.md) for AliasVault (separate zero-knowledge protocol) and [docs/webauthn.md](docs/webauthn.md) for passkeys.

## Architecture

```
                    Cloudflare Email Routing (catch-all per zone)
                                      │
                    ┌─────────────────▼──────────────────┐
Browser extensions ─┤              Worker (Rust)           ├─ Cloudflare Email Sending
Bitwarden/Vaultwarden│  fetch() │ email() │ scheduled()   │   send_email binding (raw MIME/PGP)
Browser UI (SSR)    └──────┬─────────┬───────────┬─────────┘        │
                           │         │           │                  ▼
                 ┌─────────▼───┐ ┌───▼────┐ ┌────▼──────┐   Resend / Brevo (optional)
                 │ D1 database │ │ R2     │ │ rate_limits│
                 │ all state   │ │ archive│ │ cleanup    │
                 └─────────────┘ └────────┘ └───────────┘
```

- One Worker serves the HTML UI, both compatibility API shims, inbound email, and the daily cleanup cron.
- D1 holds users, sessions, API keys, domains, aliases, recipients, labels, contacts, activity, archive metadata, and rate-limit windows.
- R2 (`MAIL_R2`) holds optional archived `.eml` objects; static CSS is embedded in the Worker (`/assets/app.css`).
- See [docs/cloudflare-setup.md](docs/cloudflare-setup.md) for Cloudflare account/DNS/Email setup and [docs/compatibility.md](docs/compatibility.md) for the exact protocol contract.

## Repository layout

```
Cargo.toml                  Worker crate (cdylib) + workspace root
crates/core/                Pure domain logic (native tests): models, serializers,
                            signing, TOTP, PGP, alias generation, MIME parse/rewrite, rules
src/
  lib.rs                    #[event(fetch)] / #[event(email)] / #[event(scheduled)]
  config.rs, error.rs, auth.rs, archive.rs
  db/                       D1 repositories (aliases, users, recipients, domains,
                            contacts, labels, activities, dedupe, audit, ratelimit, archive)
  api/                      simplelogin.rs, addy.rs, auth_api.rs, web.rs (SSR routes, CORS)
  email/                    inbound dispatch pipeline + outbound providers (send.rs)
  ui/                       maud HTML templates
static/app.css              UI stylesheet (embedded)
migrations/                 0001_init.sql, 0002_archive.sql, 0003_features.sql
scripts/                    setup.sh, smoke_test.py, simulate-email.sh
docs/                       cloudflare-setup.md, compatibility.md
wrangler.toml               D1, R2, cron, optional send_email, vars
justfile                    Local task runner (fmt/clippy/test/build/dev/smoke/deploy)
```

## Quick start (local)

Prerequisites: Rust (stable, `wasm32-unknown-unknown`), `worker-build` 0.9, Node/npx, Wrangler 4.

```bash
just setup          # installs target/worker-build, .dev.vars, applies local migrations
just dev            # http://127.0.0.1:8787 (local D1 + R2 under .wrangler)
just smoke          # full contract test on a temporary local Worker/D1/R2
```

Open `/setup` to create the first administrator. Add an alias domain and a recipient, create an API key on `/api-keys`, then point clients at `http://127.0.0.1:8787`:

- **SimpleLogin extension**: settings → *Set API URL* → base URL; sign in with API key (or email/password + TOTP).
- **addy.io extension**: login → *Change Instance* → base URL; paste an API key or sign in with username/password.
- **Bitwarden / Vaultwarden**: Generator → Username → *Forwarded email alias*; for both services set *Self-hosted server URL* to the base URL and paste an API key; addy.io additionally uses one of your configured domains.

No trailing slash in instance URLs, and the service must be deployed at a root path (clients append `/api/...`).

## Deploy to Cloudflare

```bash
npx wrangler d1 create secretemailalias          # paste database_id into wrangler.toml
npx wrangler r2 bucket create secretemailalias-mail
npx wrangler d1 migrations apply DB --remote
npx wrangler secret put APP_SECRET                # openssl rand -hex 32
# optional secrets: BOOTSTRAP_TOKEN, RESEND_API_KEY, BREVO_API_KEY
npx wrangler deploy
```

Deployed instance (Savage Apps account): **https://cf-secretemailalias.savage-apps.workers.dev** — production config is in `wrangler.production.toml` (D1 `secretemailalias`, R2 `secretemailalias-mail`, daily cron); `APP_SECRET` is set as a Worker secret. Complete Email Routing/Sending onboarding to enable inbound/outbound mail.

Then complete the dashboard steps in [docs/cloudflare-setup.md](docs/cloudflare-setup.md): onboard the domain for **Email Routing** (catch-all rule → this Worker) and optionally **Email Sending** (for rewritten forwards, replies, PGP/MIME). Use a Worker Custom Domain over HTTPS so browser extensions accept the instance URL.

Key Cloudflare facts baked into the implementation:

- **Email Routing** is per-zone and must be in the same Cloudflare account as the Worker; a single catch-all rule routes every alias to `#[event(email)]` (no per-alias rules / 200-rule limit). Inbound max 25 MiB. `message.forward()` requires verified destination addresses (200/account) and preserves the original message unmodified.
- **Email Sending** (`send_email` binding) allows rewritten `From:` (alias address) + `Reply-To:` reverse alias with SPF/DKIM/DMARC managed on an onboarded domain. On **Workers Free**, sending to non-verified recipients is limited; arbitrary-recipient rewrites/replies and PGP/MIME need **Workers Paid**. Free-plan CPU (10 ms) is also tight for Argon2id/MIME work — set `PASSWORD_HASHER=pbkdf2` or use API-key auth.
- **D1** holds state; **R2** (`MAIL_R2`) stores archive objects; the daily **cron trigger** (`17 4 * * *`) purges expired archives + objects, sessions, stale dedupe rows, and rate-limit windows.
- **Custom domains**: add the domain in `/domains`. When `CLOUDFLARE_API_TOKEN` + `CLOUDFLARE_ACCOUNT_ID` are configured, admins get an **Onboard** button that finds/creates the zone, enables Email Routing DNS, and sets the catch-all rule to this Worker (new zones still need the displayed NS records delegated). Onboard Email Sending and any extra DNS records in the dashboard; for hosted multi-tenant setups users delegate a subdomain's NS records into the deployment account.

## Configuration

Environment variables / secrets (`wrangler.toml` vars or `wrangler secret put`):

| Name | Default | Purpose |
|---|---|---|
| `APP_SECRET` (secret) | insecure dev value | HMAC key for SimpleLogin signed suffixes and MFA tokens — **must set in production** |
| `ALIAS_DOMAIN` (optional) | — | Seeds a shared alias domain on setup/login if none exist |
| `OUTBOUND_PROVIDER` | `auto` | `auto`, `cloudflare`, `resend`, `brevo`, `none` (forward-only) |
| `RESEND_API_KEY` / `BREVO_API_KEY` (optional secrets) | — | Outbound providers when the Cloudflare binding is not used |
| `STRIP_TRACKERS` | `true` | Conservatively remove obvious 1×1/hidden tracking pixels from HTML forwards |
| `COOKIE_SECURE` | `true` | Set `false` only for local HTTP dev |
| `PASSWORD_HASHER` | `argon2id` | `argon2id` or `pbkdf2` (Free-plan CPU friendly) |
| `REGISTRATION_OPEN` | `false` | Allow self-service signup at `/register` (first admin is always created via `/setup`) |
| `BOOTSTRAP_TOKEN` (optional secret) | — | Required to add additional administrators via `/setup` after the first user |
| `DB` | D1 binding | Primary state database |
| `MAIL_R2` | R2 binding | Opt-in archive `.eml` storage |
| `EMAIL` | `send_email` binding (commented by default) | Cloudflare Email Sending transport; required for PGP/MIME |
| `CLOUDFLARE_API_TOKEN` (optional secret) | — | Admin custom-domain onboarding (Zone:Edit, Email Routing Rules:Edit, Account/Zones:Edit) |
| `CLOUDFLARE_ACCOUNT_ID` (optional) | — | Cloudflare account for custom-domain onboarding |
| `WORKER_NAME` | `cf-secretemailalias` | Worker script name used for the Email Routing catch-all action |

## Forwarding, PGP, and archive behavior

- **Rewrite mode** (any provider except `none`): forwards preserve text/HTML/attachments/inline images, strip tracking pixels when enabled, set `From` to the alias with sender-hiding display (`sender at domain`, configurable `sender_format`), and set `Reply-To` to a per-sender reverse alias (`reply+<token>@alias-domain`). Replies to that address are relayed to the original contact with the alias as `From`. If the primary provider fails, the Worker attempts a raw `message.forward()` fallback.
- **Forward-only mode** (`OUTBOUND_PROVIDER=none`): uses raw `message.forward()` to verified destinations; reverse-alias creation is advertised as unavailable (`can_create_reverse_alias=false`).
- **PGP/MIME**: when a recipient (or contact on `/aliases/:id`) has a validated OpenPGP public key and the alias does not disable PGP, forwarded mail and reverse-alias/addressed send-from replies to that contact are serialized as RFC 3156 `multipart/encrypted` with the MIME body encrypted to that key. This path requires the Cloudflare `send_email` binding; other providers cannot send raw PGP/MIME and the message is not sent rather than leaked.
- **Archive/inbox**: off by default; enable per user in Settings/Inbox with a retention window (7–730 days). Raw inbound messages and outbound rewritten replies are stored in R2 with metadata in D1, viewable in `/inbox`, attachments/downloadable `.eml`, with HTML rendered in a sandboxed iframe under a strict CSP (`default-src 'none'; img-src data:; ...`). Deleting the user's messages removes R2 objects; expiry is purged by cron.

## Security notes

- API tokens and session tokens are stored hashed (SHA-256); passwords use Argon2id (or PBKDF2). API keys are shown once.
- Login attempts (8 / 15 min), MFA attempts (10 / 15 min), and alias creation (60 / hour, shared across SimpleLogin/addy APIs) are rate-limited in D1.
- Inbound send-from/reverse-alias relay paths verify the envelope sender is one of the user's configured recipients; addy send-from additionally requires a Cloudflare DMARC pass from the first `Authentication-Results` field (`mx.cloudflare.net`). Unknown/inactive recipients are rejected with `5xx`; transient D1/provider errors propagate as `4xx` retries.
- Web responses carry CSP, `X-Frame-Options: DENY`, `nosniff`, and `Referrer-Policy`; form POSTs require a per-session CSRF token.
- Archive HTML is untrusted content: never rendered inline in the UI, only in sandboxed frames with scripts and remote resources blocked.

## Development, tooling, and CI

```bash
just check          # fmt-check, clippy -D warnings, tests, wasm32 check
just fmt            # cargo fmt --all
just build          # worker-build --release
just dev            # local wrangler dev
just smoke          # full API/UI/inbound/archive/MFA/PGP smoke test (169 checks)
just fetch-extensions   # fetch + build SimpleLogin 3.0.7 and addy.io v3.2.2 extensions
just e2e            # Playwright E2E with the real browser extensions (12 checks)
just simulate-email alias@example.test
just migrate-local / just migrate-remote
just deploy         # wrangler deploy
```

- `.github/workflows/ci.yml` — format, clippy, tests, wasm check, local D1 migrations, worker-build, the Python smoke test, and the Playwright real-extension E2E on every push/PR.
- `.github/workflows/deploy.yml` — gated by repository variable `DEPLOY_ENABLED=true`; uses `vars.D1_DATABASE_ID` (fills the placeholder in `wrangler.toml`), ensures the R2 bucket exists, applies remote D1 migrations, deploys. Secrets: `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`.
- `.github/workflows/audit.yml` + `.github/dependabot.yml` — RustSec audit and weekly Cargo/GitHub Actions updates.
- `scripts/smoke_test.py` starts a temporary `wrangler dev` with fresh D1/R2 persistence and asserts SimpleLogin (including mobile endpoints + numeric IDs), addy.io (including bulk + domain CRUD), Bitwarden SDK contracts, CORS, UI flows, PGP keys/contacts, inbound→forward→archive→inbox reading, auto-create regex, and TOTP MFA.
- `tests/e2e/` drives the real SimpleLogin and addy.io browser extensions in Chromium with Playwright: custom server URL, login, custom/random alias creation, and server-side verification (requires `just fetch-extensions`; extensions and node_modules are gitignored under `.e2e/` and `tests/e2e/node_modules/`).
- `scripts/simulate-email.sh` posts a sample `.eml` to the local email handler (`/cdn-cgi/handler/email`).
- `.dev.vars.example` provides local defaults (`COOKIE_SECURE=false`, dev secret).

## Known limitations

- Workers Free CPU (10 ms) is insufficient for Argon2id/large MIME work; use Workers Paid or `PASSWORD_HASHER=pbkdf2`.
- `message.forward()` cannot rewrite headers; sender hiding, `Reply-To`, tracking stripping, and PGP require an outbound provider (Cloudflare binding recommended).
- Cloudflare Email Routing/Sending domains are account-scoped; new custom domains require NS delegation into the deployment account, and Email Sending onboarding is manual in the dashboard.
- Cloudflare API onboarding is covered by unit/UI smoke only through its unconfigured state; live API calls need a real token/account.
- Auto-create-on-first-mail requires the domain's `auto_create` flag; unknown recipients otherwise reject.
- AliasVault and WebAuthn/FIDO are out of scope; SimpleLogin mobile apps share the tested API surface but were not run in an emulator.
- Message bodies are stored only when archive is explicitly enabled.

See [docs/compatibility.md](docs/compatibility.md) for per-endpoint contracts and [docs/cloudflare-setup.md](docs/cloudflare-setup.md) for the Cloudflare runbook.

# Cloudflare setup

This guide covers the Cloudflare dashboard/account pieces that cannot be configured purely from `wrangler.toml`.

## 0. Prerequisites

- A domain (or subdomain) zone in the **same Cloudflare account** as the Worker.
- Workers **Paid** plan recommended/required for: arbitrary-recipient rewriting, replies to external contacts, PGP/MIME raw sending, and comfortable CPU for Argon2id/MIME processing. Free plan works for forward-only (`OUTBOUND_PROVIDER=none` / verified destinations) and API-key auth.
- Wrangler 4 authenticated (`wrangler login` or `CLOUDFLARE_API_TOKEN` + `CLOUDFLARE_ACCOUNT_ID`).
- Rust with `wasm32-unknown-unknown` and `worker-build 0.9` (`just setup` installs locally).

## 1. D1, R2, secrets, deploy

```bash
npx wrangler d1 create secretemailalias          # paste database_id into wrangler.toml
npx wrangler r2 bucket create secretemailalias-mail
npx wrangler d1 migrations apply DB --remote     # applies 0001_init, 0002_archive, 0003_features
npx wrangler secret put APP_SECRET               # openssl rand -hex 32
# optional:
# npx wrangler secret put BOOTSTRAP_TOKEN        # adds extra admins via /setup after first user
# npx wrangler secret put RESEND_API_KEY
# npx wrangler secret put BREVO_API_KEY
npx wrangler deploy
```

Bindings/vars in `wrangler.toml`:

- `DB` D1 database (`migrations_dir = "migrations"`).
- `MAIL_R2` R2 bucket for archive objects (archive UI warns if unavailable).
- `triggers.crons = ["17 4 * * *"]` daily cleanup: expired archives (+ R2 objects), sessions, dedupe rows, rate-limit windows.
- Optional `[[send_email]] name = "EMAIL"` — uncomment after onboarding a sending domain.
- Vars: `OUTBOUND_PROVIDER`, `STRIP_TRACKERS`, `COOKIE_SECURE`, `PASSWORD_HASHER`, `REGISTRATION_OPEN`, optional `ALIAS_DOMAIN`.

Use a **Custom Domain** (HTTPS) for the Worker (`wrangler deploy` + Workers → Settings → Domains & Routes) because browser extensions reject `http://` except localhost. Serve at the root path: clients append `/api/...`.

### GitHub Actions deploy

1. Create repo variables: `DEPLOY_ENABLED=true`, `D1_DATABASE_ID=<uuid>`.
2. Create repo secrets: `CLOUDFLARE_API_TOKEN` (Workers Scripts + D1 + R2 + Email Routing/Sending permissions as needed), `CLOUDFLARE_ACCOUNT_ID`.
3. `.github/workflows/deploy.yml` builds with `worker-build`, substitutes the D1 id placeholder, ensures the R2 bucket exists, runs `d1 migrations apply --remote`, then deploys.

## 2. Domains and Email Routing (inbound)

For each alias domain (e.g. `alias.example.com`), the domain must be a zone in the same Cloudflare account:

1. Enable **Email Routing** for the zone (Cloudflare adds/manages MX, SPF, DKIM on the root domain; remove conflicting MX records if prompted).
2. **Email Routing → Routing rules → Catch-all address**:
   - Action: **Send to a Worker**
   - Destination: `cf-secretemailalias`
   - Enable the rule.
   One catch-all rule handles every alias on that domain (avoids the 200-rules-per-domain limit).
3. In the web UI `/domains`, add the domain (shared or owned), keep **Catch-all** enabled, and optionally enable **Auto-create aliases on first mail**.
4. Optional: set `ALIAS_DOMAIN` in `wrangler.toml` to seed a shared domain automatically on first setup/login.

Inbound constraints (handled by the Worker): max 25 MiB, 200 verified destination addresses per account. Cloudflare prepends `Authentication-Results`; the Worker trusts only the first field when `authserv-id` is `mx.cloudflare.net` and checks for an explicit `dmarc=pass` for addy "send-from" relay.

## 3. Destination addresses (recipients)

For `message.forward()` (forward-only mode) and Cloudflare Email Sending on the **Free** plan, each destination inbox must be verified:

1. **Email Routing → Destination addresses** → add the real inbox (e.g. `you@gmail.com`).
2. Open the verification email and verify the address.
3. Add the same address in the web UI `/recipients` (mark it as default as needed, and add a PGP key there if you want PGP/MIME encryption).

The `Verified` flag in the UI is bookkeeping; Cloudflare's verification above is what `message.forward()` enforces.

## 4. Outbound sending (choose one)

### Option A: Cloudflare Email Sending (recommended; required for PGP/MIME)

1. Uncomment in `wrangler.toml`:

   ```toml
   [[send_email]]
   name = "EMAIL"
   ```

2. Dashboard: **Compute → Email Service → Email Sending** (or Email Sending) → onboard each sender domain; Cloudflare manages DNS records:
   - MX on `cf-bounce.<domain>`
   - SPF TXT on `cf-bounce.<domain>`
   - DKIM TXT on `cf-bounce._domainkey.<domain>`
   - DMARC TXT on `_dmarc.<domain>` (`p=reject` if none exists — relax if other services send for the domain)
3. Deploy. Set `OUTBOUND_PROVIDER=auto` (or `cloudflare`).
4. Billing: on Free, the binding can send only to verified destination addresses (fine for rewritten forwards to your own inbox). Replies to arbitrary contacts and PGP/MIME raw sending need **Workers Paid**.
5. Mark the domain **sending verified** in `/domains` (bookkeeping only).

`send_email` bindings have no wildcard `allowed_sender_addresses`, so the Worker enforces sender = active alias address on a configured domain and refuses arbitrary relay.

### Option B: Resend

1. Verify each alias domain at Resend (SPF/DKIM).
2. `wrangler secret put RESEND_API_KEY`; set `OUTBOUND_PROVIDER = "resend"`.
3. Text/HTML/attachments forwarding and replies work; PGP/MIME is not supported through Resend (use Cloudflare Email Sending).

### Option C: Brevo

1. Verify each alias domain at Brevo.
2. `wrangler secret put BREVO_API_KEY`; set `OUTBOUND_PROVIDER = "brevo"`.
3. Same PGP caveat as Resend.

### Option D: Forward-only

Set `OUTBOUND_PROVIDER = "none"`. Inbound mail is forwarded unmodified via Email Routing to verified destinations. Rewrites, Reply-To/reverse-alias replies, PGP/MIME, and sender hiding are disabled; SimpleLogin reports `can_create_reverse_alias: false`.

`auto` picks the Cloudflare binding if present, else Resend, else Brevo, else none. Rewritten forwards fall back to raw `message.forward()` on provider failure (except PGP messages, which are never downgraded to unencrypted).

## 5. Custom domains

1. Add the domain in `/domains` (owned or shared). Aliases can then use it; SimpleLogin custom-domain metadata (`/api/custom_domains`, `/api/custom_domains/:id/trash`, mailbox assignment, display name) and addy.io domain CRUD/default-recipient/check-sending endpoints work for owned domains.
2. Enable Email Routing for the zone and set the catch-all rule to this Worker — manually, or via the admin **Onboard** button described in section 1 when `CLOUDFLARE_API_TOKEN` + `CLOUDFLARE_ACCOUNT_ID` are configured.
3. Onboard the domain for Email Sending manually if you need rewritten forwarding/replies/PGP. Set per-domain options (catch-all, auto-create, auto-create regex, default recipient, sending verified, ownership/sharing) in `/domains`.
4. For new zones created by the API, delegate the zone's NS records at the registrar/parent zone to the Cloudflare name servers shown by the onboarding result, then run onboarding again once active. For hosted multi-tenant setups, users can delegate a subdomain (NS records → nameservers of a zone created in the deployment account).

## 6. Local development

```bash
just setup                                    # installs wasm target/worker-build, .dev.vars, local migrations
just dev                                      # http://127.0.0.1:8787 (COOKIE_SECURE forced false; local D1/R2)
just smoke                                    # 169-check Python smoke test on a temporary local Worker
just fetch-extensions && just e2e              # real SimpleLogin + addy.io extensions via Playwright
bash scripts/simulate-email.sh alias@alias.test
curl http://127.0.0.1:8787/cdn-cgi/local/scheduled   # trigger cron handler locally
```

`just e2e` downloads/builds the pinned extensions (SimpleLogin 3.0.7, addy.io v3.2.2) into the gitignored `.e2e/` directory, installs Playwright's Chromium, starts a fresh local Worker on port 8798, and drives both extension popups end-to-end. In CI, `npx playwright install chromium` runs before `python3 tests/e2e/run.py`.

Local email handler: `POST /cdn-cgi/handler/email?from=...&to=...` (or `/cdn-cgi/local/email`) with raw RFC 822 body. With `OUTBOUND_PROVIDER=none`, local forwarding logs and writes the outgoing `.eml`; archive captures still occur when enabled.

Notes:

- Local D1 state lives under `.wrangler/state` unless `--persist-to <dir>` is used (the smoke script uses a fresh temp directory + migrations).
- Applying migrations locally: `npx wrangler d1 migrations apply DB --local` (or `just migrate-local`).
- On localhost, `.dev.vars.example` sets `COOKIE_SECURE=false`.

## 7. Operations & troubleshooting

- **Alias rejected / "No such recipient"**: alias disabled/deleted or domain unknown (and `auto_create` off). Check `/aliases` and `/activity`.
- **Forward fails**: destination is not verified under Email Routing Destination addresses; or sending domain not onboarded / provider key missing. Check `wrangler tail`.
- **Replies fail**: Free plan cannot send to arbitrary external recipients; use Workers Paid or Resend/Brevo.
- **PGP mail not delivered**: PGP/MIME requires the Cloudflare `send_email` binding and `OUTBOUND_PROVIDER=cloudflare`; other providers intentionally skip rather than send unencrypted.
- **Extension login fails**: instance URL must have no trailing slash, use HTTPS (or localhost for dev), and return CORS preflight `204` with `Access-Control-Allow-*` headers.
- **No domains/recipients in extension**: add them in `/domains` and `/recipients`; sync in the addy.io extension settings.
- **Archive inbox empty**: archive is opt-in per user (Settings/Inbox); verify `MAIL_R2` is bound (healthz shows `r2_available`).
- **Cron cleanup**: `wrangler tail` shows `archive cleanup: purged N message(s)`; cron runs daily at 04:17 UTC; local trigger via `/cdn-cgi/local/scheduled`.
- **2FA locked out**: an admin can clear the account's `totp_secret`/`totp_enabled` in D1 (or user can disable in `/account` with current password).

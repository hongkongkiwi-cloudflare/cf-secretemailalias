# Client protocol compatibility

This document records the exact client behavior implemented for the supported clients, including quirks verified from current extension/SDK sources.

## SimpleLogin browser extension

- **Instance URL**: settings → "Set API URL" stores the origin; the extension calls `<origin>/api/...`. No trailing slash.
- **Auth**: raw header `Authentication: <api_key>` (also accepts `Bearer`). Invalid key → `401`; extension clears the stored key.
- **CORS**: `OPTIONS` preflight handled before auth; `Access-Control-Allow-Origin: *`; allows `Authentication, Authorization, Content-Type, X-Requested-With, X-Requested-From, Accept`; methods GET/POST/PUT/PATCH/DELETE/OPTIONS.
- **Rate limit**: custom/random alias creation is limited to 60/hour per user (shared with addy API) → `429`.

### Endpoints

| Method | Path | Notes |
|---|---|---|
| POST | `/api/auth/login` | Body `{email,password,device}` (branches from addy's `{username,...,device_name}`). Returns `{api_key,name,email,mfa_enabled,mfa_key}`; when TOTP is enabled, `mfa_enabled:true`, `mfa_key` is a signed 5-minute token and `api_key` is empty. |
| POST | `/api/auth/mfa` | Body `{mfa_token, mfa_key, device}` (or addy's `{otp, mfa_key, device_name, expiration}`). Verifies TOTP and returns `{api_key,name,email}`; 401 invalid code, 422 invalid/expired MFA session, 429 rate limit. |
| GET | `/api/user_info` | `{name,email,is_premium:true,in_trial:false,can_create_reverse_alias}`. |
| PATCH/PUT/POST | `/api/user_info` | Update display name. |
| GET | `/api/v4/alias/options?hostname=` | Current extension expects **array-of-tuples** `suffixes: [["@domain","<signed>"], ...]` plus `can_create`, `prefix_suggestion`, optional `recommendation`. |
| GET | `/api/v5/alias/options?hostname=` | Object shape `suffixes:[{suffix,signed_suffix,is_custom,is_premium}]`. |
| GET | `/api/v1/alias/options` | Legacy v4 tuple shape. |
| POST/GET | `/api/v2/aliases?page_id=` | `POST` body `{query}`; returns `{aliases:[...]}` 20/page; supports `pinned`/`enabled`/`disabled`. |
| POST | `/api/v2/alias/custom/new`, `/api/v3/alias/custom/new` | Body `{alias_prefix, signed_suffix, mailbox_ids?, note?, name?}` → `201` alias; duplicate `409`; expired signed suffix `412`; throttled `429`. |
| POST | `/api/alias/random/new?hostname=&mode=` | Random/deterministic generator; `201` full alias object including top-level **`alias`** email string (used by Bitwarden SDK). |
| GET | `/api/aliases/:id` | Hydrated alias object. |
| PUT/PATCH | `/api/aliases/:id` | `{note,name,disable_pgp,pinned,mailbox_ids}`; 200 with updated alias. |
| DELETE | `/api/aliases/:id` | Soft-delete → **200 JSON** `{deleted:true}` (extension parses JSON on success). |
| POST | `/api/aliases/:id/toggle` | → `{enabled}`. |
| GET | `/api/aliases/:id/activities?page_id=` | `{activities:[...]}`. |
| GET/POST | `/api/aliases/:id/contacts` | POST `{contact}` → `201` new / `200` existing with `{reverse_alias, contact, existed}`; `403` if outbound is disabled (`OUTBOUND_PROVIDER=none`). |
| DELETE | `/api/contacts/:id` | `{deleted:true}`. |
| POST | `/api/contacts/:id/toggle` | `{block_forward}`. |
| GET/POST/PUT/DELETE | `/api/mailboxes`, `/api/v2/mailboxes`, `/api/mailboxes/:id` | CRUD; default mailbox cannot be deleted. |
| GET/PATCH | `/api/setting` | `alias_generator`, `notification`, `random_alias_default_domain`, `sender_format`, `random_alias_suffix`. |
| GET | `/api/v2/setting/domains` | `[{domain,is_custom}]`. |
| GET | `/api/custom_domains` | `{custom_domains:[...]}` wrapper; owned domains with numeric `id`, `mailboxes` (numeric ids), `nb_alias`. |
| PATCH/PUT | `/api/custom_domains/:id` | Updates `catch_all`, `random_prefix_generation`, display `name`, `mailbox_ids`; returns wrapper + flat fields. |
| GET | `/api/custom_domains/:id/trash` | `{aliases:[{alias,deletion_timestamp}]}` for deleted aliases on that domain. |
| POST | `/api/register` | SimpleLogin mobile registration (creates account → API key). |
| POST | `/api/sudo` | Re-authenticates with current password for mobile sensitive actions. |
| POST | `/api/forgot_password` | Returns `ok` (no mail delivery in this service). |
| POST | `/api/activate`, `/api/reactivate` | Mobile activation endpoints (premium self-hosted → `msg`). |
| POST | `/api/unlink_proton_account` | No-op `ok`. |
| GET | `/api/cookie_token`, POST `/api/api_to_cookie` | Exchanges/mints web session cookie for mobile web flows. |
| DELETE | `/api/user` | Deletes the account and revokes its keys. |
| GET | `/api/stats` | `{nb_alias,nb_block,nb_forward,nb_reply}`. |
| GET | `/api/logout` | Revokes the presented API key; returns `{ok:true,logged_out:true}`. |
| POST | `/api/api_key` | Creates another key → `{api_key}`. |
| GET | `/api/notifications` | Empty list. |
| GET | `/auth/register`, `/login`, `/dashboard/api_key`, `/dashboard/setup_done`, `/dashboard/pricing` | Web pages/redirects for links opened by the extension. |

Alias DTO fields: `id,email,alias,name,enabled,creation_date,creation_timestamp,note,nb_block,nb_forward,nb_reply,support_pgp,disable_pgp,mailbox,mailboxes,latest_activity,pinned`. `support_pgp` is true when any attached recipient has a PGP key. SimpleLogin record IDs are numeric (stable `num_id` backed by SQLite rowid); addy.io keeps UUID strings.

## addy.io browser extension

- **Instance URL**: login screen → *Change Instance* (HTTP only allowed by the extension for localhost, otherwise HTTPS).
- **Auth**: `Authorization: Bearer <token>`; headers include `X-Requested-With: XMLHttpRequest` and `X-Requested-From: browser-extension` (ignored).
- **Token format**: `addy_io_` + 40 base62 chars (48 total), satisfying `/^(addy_io_)?[a-zA-Z0-9]+$/` and 40–60 length checks. Token validation happens via `GET /api/v1/domain-options` → `401` invalid.
- **Rate limit**: alias creation 60/hour per user → `429`.

### Endpoints

| Method | Path | Notes |
|---|---|---|
| POST | `/api/auth/login` | `{username,password,device_name,expiration}` → `{api_key,expires_at}`; with TOTP enabled → `422 {mfa_key,message}`. |
| POST | `/api/auth/mfa` | `{mfa_key,otp,device_name,expiration}` → `{api_key,expires_at}`. |
| POST | `/api/auth/logout` | Revokes key → `204`. |
| GET | `/api/v1/domain-options` | `{data:[names],sharedDomains,defaultAliasDomain,defaultAliasFormat}`; also used as token check. |
| GET | `/api/v1/account-details` | `custom_alias_random_characters:false`, `custom_alias_random_length:0`, counts/defaults, `subscription:"pro"`, `subscription_type:"self_hosted"`. |
| GET | `/api/v1/aliases` | `filter[deleted]=with|without|only`, `filter[active]`, `filter[pinned]`, `filter[search]`, `sort`, `page[number]`, `page[size]`, `with=labels`; returns `{data,links,meta}`. |
| POST | `/api/v1/aliases` | `{domain,description?,format?,local_part?,recipient_ids?,label_ids?}` → `201 {data}`; **`format` optional** (defaults to account `alias_generator`; Bitwarden sends only `{domain,description}`); disallowed domain → **403**; validation → `422 {errors}`; throttled `429`. Alias includes computed `email`. |
| GET/PATCH/DELETE | `/api/v1/aliases/:id` | GET `{data}`; PATCH `{description,from_name,label_ids?}`; DELETE → 204 soft-delete. |
| PATCH | `/api/v1/aliases/:id/restore` | → 200 `{data}`. |
| DELETE | `/api/v1/aliases/:id/forget` | Hard-delete → 204. |
| POST | `/api/v1/active-aliases` | `{id}` → 200 `{data}`; `DELETE /api/v1/active-aliases/:id` → 204. |
| POST | `/api/v1/pinned-aliases` | `{id}` → 200 `{data}`; `DELETE /api/v1/pinned-aliases/:id` → 204. |
| POST/DELETE | `/api/v1/attached-recipients-only` (`/:id`) | Toggle flag. |
| POST | `/api/v1/alias-recipients` | `{alias_id,recipient_ids}` → `{data: alias}`. |
| POST | `/api/v1/alias-labels` | `{alias_id,label_ids}` → `{data: alias with labels}`. |
| GET/POST/PATCH/DELETE | `/api/v1/labels` (`/:id`) | Label sync/CRUD. |
| GET/POST | `/api/v1/recipients` | `filter[verified]=true&alias_count=false` → `{data:[{id,email,...,pgp fields}]}`. |
| GET | `/api/v1/domains` | Domain list. |
| GET/POST/DELETE | `/api/v1/blocklist` (`/:id`) | Email/domain blocklist. |
| GET | `/api/v1/app-version` | `{version,major,minor,patch}`. |
| GET | `/api/v1/api-token-details` | `{name,created_at,expires_at}`. |
| GET/POST | `/api/v1/account-notifications` | Empty list. |
| POST | `/api/v1/aliases/{get,activate,deactivate,pin,unpin,delete,restore,forget}/bulk` | Bulk alias actions (`{ids:[...]}` → `{data:{ids,message}}`; empty ids → 422). |
| POST | `/api/v1/aliases/recipients/bulk` | `{ids,recipient_ids}` → bulk recipient assignment. |
| POST | `/api/v1/aliases/labels/bulk` | `{ids,label_ids}` → bulk label assignment. |
| POST | `/api/v1/blocklist/{store,delete}/bulk` | Bulk blocklist store/delete. |
| GET/POST | `/api/v1/domains` | List/create owned domains (`{domain,description?,from_name?,auto_create_regex?}`; duplicates rejected). |
| GET/PATCH/DELETE | `/api/v1/domains/:id` | Domain details/metadata update/delete. |
| PATCH/PUT | `/api/v1/domains/:id/default-recipient` | Assign default recipient. |
| POST | `/api/v1/domains/:id/check-sending` | Marks/returns `domain_sending_verified_at`. |

Alias DTO fields: `id,user_id,local_part,extension:null,domain,email,active,pinned,description,from_name,attached_recipients_only,emails_forwarded,emails_blocked,emails_replied,emails_sent,recipients,labels,last_*,created_at,updated_at,deleted_at`; dates `YYYY-MM-DD HH:MM:SS`.

## Bitwarden & Vaultwarden

No extra endpoints: Bitwarden's forwarders consume the two APIs above. Contract tests live in `scripts/smoke_test.py` (and serializer unit tests in `crates/core`).

| Client | Service | Call | Required response |
|---|---|---|---|
| Bitwarden Rust SDK `username_forwarders::simplelogin` (and clients) | SimpleLogin | `POST {base}/api/alias/random/new?hostname=<website>`; `Authentication: <key>`; JSON `{note}` (e.g. `Website: example.com. Generated by Bitwarden.`) | `201` JSON containing top-level `alias: "<full address>"`; invalid key `401` |
| Bitwarden Rust SDK `username_forwarders::addyio` | addy.io | `POST {base}/api/v1/aliases`; `Authorization: Bearer <token>`; `X-Requested-With: XMLHttpRequest`; JSON `{domain, description}` (**no `format`**) | `201` JSON `{data: {..., email: "<full address>"}}`; bad token `401`; disallowed domain `403` (e.g. `gmail.com`) |
| Bitwarden web vault / browser extension / desktop | both | Same calls via browser fetch | CORS wildcard + allowed headers; TLS; base URL without trailing slash |
| Vaultwarden | both | Same Bitwarden web vault client-side code | Nothing required server-side in Vaultwarden; point the Bitwarden web vault's forwarded-email settings at this Worker |

Setup in Bitwarden/Vaultwarden: **Generator → Username → Forwarded email alias**. For SimpleLogin and Addy.io, enable self-hosted URL, set it to the Worker origin (e.g. `https://alias.example.com`), paste an API key from `/api-keys`, and (for addy.io) choose a domain listed in `/domains`. The `addy_io_` API key format satisfies both clients.

## Email protocol

- **Inbound**: Cloudflare Email Routing catch-all → `#[event(email)]` (`ForwardableEmailMessage`).
  - Exact alias match → rewrite From/Reply-To and forward to alias recipients (or default recipient). Plus-addressing `alias+tag@domain` falls back to `alias@domain`.
  - Reverse alias `reply+<token>@domain` → contact token lookup; envelope sender must be one of the alias owner's recipients.
  - addy "send-from" address `<alias-local>+<dest-local>=<dest-domain>@alias-domain` → sends from alias to decoded target; requires Cloudflare `dmarc=pass` from the **first** `Authentication-Results` field with authserv-id `mx.cloudflare.net`; sender must be one of the owner's recipients.
  - Unknown recipient: auto-create when domain `auto_create` is enabled; otherwise `setReject("No such recipient")`.
  - Disabled/deleted alias: rejected as unknown.
  - Blocklist (email/domain) or contact `block_forward`: accept-and-drop, record `block` activity + counter.
  - Dedupe key `sha256(envelope recipient | Message-ID)` guards retries; transient D1/provider errors propagate so Cloudflare replies `4xx` and retries. Replies/send-from failures propagate instead of permanent rejects.
- **Forwarding modes**: `OUTBOUND_PROVIDER=none` → raw `message.forward()` to verified destinations (unmodified). Otherwise rewritten MIME:
  - From = alias with obfuscated sender display (`sender at domain`, configurable `sender_format`); Reply-To = reverse alias; drops original Received/Authentication-Results/DKIM/To/Cc headers; preserves text/HTML, attachments, inline CIDs; optional conservative tracking-pixel stripping.
  - **PGP/MIME**: if the recipient has a validated public key and the alias does not disable PGP, the MIME entity is encrypted and wrapped in `multipart/encrypted; protocol="application/pgp-encrypted"` with 7-bit armored parts. Requires the Cloudflare `send_email` binding (raw MIME); other providers skip the destination rather than send plaintext.
- **Replies/send-from**: `From` = alias, `To` = contact/target, `Re:` subject, `In-Reply-To` incoming Message-ID, body/attachments preserved. When a contact has a validated PGP key and the alias allows PGP, the reply/send-from is sent as PGP/MIME (requires the Cloudflare `send_email` binding; otherwise rejected rather than leaked). Counters: reverse-alias reply → `nb_reply`/`reply`; addy send-from → `nb_sent`/`send`. `message.reply()` is not used (it only auto-replies in the same SMTP session).
- **Auto-create**: unknown recipients are auto-created when the domain's `auto_create` flag is set, and matched against `auto_create_regex` when configured (default recipient used).
- **Archive/inbox** (opt-in per user): R2 `archive/<user>/<id>.eml` + D1 `archived_messages`; expiration `now + retention_days`; daily cron purge; inbox HTML served in a sandboxed iframe under `default-src 'none'; img-src data:` CSP.

## TOTP MFA

- Enable in web UI `/account` → *Set up authenticator app* (base32 secret + `otpauth://` URI, confirm with a 6-digit code); disable with a valid code or current password.
- Both SimpleLogin (`/api/auth/mfa` `{mfa_token,mfa_key,device}`) and addy.io (`{otp,mfa_key,device_name,expiration}`) extension login flows are supported; `mfa_key` is HMAC-signed with 5-minute expiry (`APP_SECRET`).
- Web login form accepts an optional authenticator code; when enabled it is required.

## WebAuthn / passkeys

Web UI only (`/login` passkey button, `/account` passkey registration); see [webauthn.md](webauthn.md). Extensions/mobile clients continue to use API keys.

## Cloudflare API onboarding

Admin-only (not a client protocol): `/domains/:id/onboard` calls the Cloudflare API to find/create the zone, enable Email Routing DNS, and set the zone catch-all to `WORKER_NAME`. Requires `CLOUDFLARE_API_TOKEN` + `CLOUDFLARE_ACCOUNT_ID`; hidden when unconfigured.

## Deferred: AliasVault

AliasVault's extension connects to a self-hosted API, but its protocol is a full zero-knowledge system: SRP-6a login, Argon2id key derivation, encrypted vault manifests/data buckets/blobs, sync/merge, sharing grants, and RSA-encrypted email storage. It is not a small alias REST contract; implementing it would be a separate project. Not supported here.

#!/usr/bin/env python3
"""End-to-end smoke test for cf-secretemailalias.

Starts a temporary local `wrangler dev` (fresh D1 + R2 persistence), runs migrations,
then exercises the web UI, SimpleLogin API, addy.io API and the Bitwarden SDK contracts.
Requires: python3, curl-free stdlib HTTP, npx + wrangler, worker-build.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import struct
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PORT = int(os.environ.get("SMOKE_PORT", "8799"))
BASE = f"http://127.0.0.1:{PORT}"
EMAIL = "admin@example.test"
PASSWORD = "smoke-pass-123"
DOMAIN = "alias.test"

_checks = 0


def check(cond: bool, label: str) -> None:
    global _checks
    _checks += 1
    if not cond:
        raise AssertionError(f"FAIL: {label}")
    print(f"  ok  {label}")



def totp_code(secret: str) -> str:
    pad = "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(secret.upper() + pad)
    counter = int(time.time()) // 30
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = (
        ((digest[offset] & 0x7F) << 24)
        | (digest[offset + 1] << 16)
        | (digest[offset + 2] << 8)
        | digest[offset + 3]
    ) % 1_000_000
    return f"{value:06d}"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


_OPENER = urllib.request.build_opener(NoRedirect)


class Resp:
    def __init__(self, status: int, headers, body: bytes):
        self.status = status
        self.headers = headers
        self.body = body

    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def json(self):
        return json.loads(self.text())


def post_raw(path: str, body: bytes, headers: dict[str, str] | None = None) -> Resp:
    hdrs = dict(headers or {})
    hdrs.setdefault("Content-Type", "application/octet-stream")
    req = urllib.request.Request(BASE + path, data=body, headers=hdrs, method="POST")
    try:
        with _OPENER.open(req, timeout=30) as resp:
            return Resp(resp.status, resp.headers, resp.read())
    except urllib.error.HTTPError as err:
        return Resp(err.code, err.headers, err.read())


def request(
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    json_body=None,
    form: dict[str, str] | list[tuple[str, str]] | None = None,
    cookie: str | None = None,
) -> Resp:
    hdrs = dict(headers or {})
    data = None
    if json_body is not None:
        data = json.dumps(json_body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    elif form is not None:
        data = urllib.parse.urlencode(form).encode()
        hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
    if cookie:
        hdrs["Cookie"] = cookie
    req = urllib.request.Request(BASE + path, data=data, headers=hdrs, method=method)
    try:
        with _OPENER.open(req, timeout=30) as resp:
            return Resp(resp.status, resp.headers, resp.read())
    except urllib.error.HTTPError as err:
        return Resp(err.code, err.headers, err.read())


def session_cookie(resp: Resp) -> str | None:
    for value in resp.headers.get_all("Set-Cookie") or []:
        if value.startswith("alias_session="):
            return value.split(";", 1)[0]
    return None


def csrf_from(html: str) -> str:
    for pattern in (
        r'name="_csrf"\s+value="([^"]+)"',
        r'value="([^"]+)"\s+name="_csrf"',
    ):
        m = re.search(pattern, html)
        if m:
            return m.group(1)
    raise AssertionError("no CSRF token found in HTML")


def api_headers(token: str, style: str = "sl") -> dict[str, str]:
    if style == "sl":
        return {"Authentication": token}
    return {"Authorization": f"Bearer {token}"}


def run_migrations(persist: str) -> None:
    env = dict(os.environ, WRANGLER_SEND_METRICS="false", CI="1")
    subprocess.run(
        ["npx", "wrangler", "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist],
        cwd=ROOT,
        env=env,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def start_server(persist: str, log_path: Path) -> subprocess.Popen:
    env = dict(os.environ, WRANGLER_SEND_METRICS="false", CI="1")
    args = [
        "npx",
        "wrangler",
        "dev",
        "--local",
        "--persist-to",
        persist,
        "--port",
        str(PORT),
        "--show-interactive-dev-session=false",
        "--var",
        "COOKIE_SECURE:false",
        "--var",
        f"ALIAS_DOMAIN:{DOMAIN}",
        "--var",
        "OUTBOUND_PROVIDER:none",
        "--var",
        "REGISTRATION_OPEN:true",
    ]
    log = open(log_path, "wb")
    proc = subprocess.Popen(
        args,
        cwd=ROOT,
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    deadline = time.time() + 240
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        try:
            r = request("GET", "/healthz")
            if r.status == 200:
                return proc
        except Exception:
            pass
        time.sleep(0.5)
    proc.terminate()
    raise RuntimeError(f"wrangler dev did not become ready; see {log_path}")


def wait_for(proc: subprocess.Popen, persist: str, log_path: Path) -> None:
    pass


def run_checks() -> None:
    # --- health ---
    r = request("GET", "/healthz")
    check(r.status == 200, "GET /healthz returns 200")
    h = r.json()
    check(h.get("status") == "ok", "healthz status ok")
    check(h.get("r2_available") is True, "healthz reports R2 binding available")
    check(h.get("registration_open") is True, "healthz reports registration flag")

    # --- UI setup ---
    login_page = request("GET", "/login")
    check(login_page.status == 303 and login_page.headers.get("Location") == "/setup", "fresh instance redirects /login to /setup")
    setup_page = request("GET", "/setup")
    check(setup_page.status == 200 and "Initial setup" in setup_page.text(), "setup page renders")

    r = request(
        "POST",
        "/setup",
        form={"email": EMAIL, "username": "admin", "name": "Admin", "password": PASSWORD},
    )
    check(r.status == 303 and r.headers.get("Location") == "/", "setup creates first admin and redirects")
    cookie = session_cookie(r)
    check(cookie is not None, "setup sets session cookie")

    dash = request("GET", "/", cookie=cookie)
    check(dash.status == 200 and "Dashboard" in dash.text(), "dashboard renders after login")
    check("default-src 'self'" in (dash.headers.get("Content-Security-Policy") or ""), "HTML responses carry strict CSP")
    check(dash.headers.get("X-Content-Type-Options") == "nosniff", "HTML responses carry nosniff")
    csrf = csrf_from(dash.text())

    # --- custom domain created via UI (owned by admin) ---
    r = request(
        "POST",
        "/domains/create",
        cookie=cookie,
        form=[("_csrf", csrf), ("name", "custom.test"), ("catch_all", "on")],
    )
    check(r.status == 303, "custom domain created via UI")

    # --- create two API keys via UI ---
    def new_key(label: str) -> str:
        r = request(
            "POST",
            "/api-keys/create",
            form=[("_csrf", csrf), ("name", label)],
            cookie=cookie,
        )
        check(r.status == 200, f"API key {label} created")
        m = re.search(r'<pre class="token">([^<]+)</pre>', r.text())
        assert m, f"raw key not found for {label}"
        return m.group(1).strip()

    sl_key = new_key("SimpleLogin smoke")
    addy_key = new_key("addy.io smoke")
    check(re.fullmatch(r"addy_io_[A-Za-z0-9]{40}", sl_key) is not None, "API key satisfies addy.io regex/length (48 chars)")
    check(len(sl_key) in range(40, 61), "API key length 40-60 for addy.io extension validation")

    # --- CORS preflight ---
    r = request(
        "OPTIONS",
        "/api/alias/random/new",
        headers={
            "Origin": "chrome-extension://abcdef",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authentication,content-type",
        },
    )
    check(r.status == 204, "CORS preflight SimpleLogin returns 204")
    check(r.headers.get("Access-Control-Allow-Origin") == "*", "CORS allows any extension origin")
    allow_headers = (r.headers.get("Access-Control-Allow-Headers") or "").lower()
    check("authentication" in allow_headers and "content-type" in allow_headers, "CORS allows Authentication/content-type")
    r = request(
        "OPTIONS",
        "/api/v1/aliases",
        headers={
            "Origin": "moz-extension://abcdef",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization,content-type,x-requested-with",
        },
    )
    check(r.status == 204 and "authorization" in (r.headers.get("Access-Control-Allow-Headers") or "").lower(), "CORS preflight addy/Bitwarden allows Authorization")

    # --- SimpleLogin extension flow ---
    sl = api_headers(sl_key, "sl")
    r = request("GET", "/api/user_info", headers=sl)
    check(r.status == 200 and r.json().get("email") == EMAIL, "SimpleLogin /api/user_info")
    r = request("GET", "/api/v4/alias/options?hostname=example.com", headers=sl)
    check(r.status == 200, "SimpleLogin /api/v4/alias/options")
    opts = r.json()
    check(isinstance(opts.get("suffixes"), list) and opts["suffixes"], "alias options returns suffix tuples")
    first_suffix = opts["suffixes"][0]
    check(isinstance(first_suffix, list) and len(first_suffix) == 2, "suffix entry is [display, signed]")
    check(str(first_suffix[0]).startswith("@"), "suffix display is @domain")
    signed_suffix = first_suffix[1]

    r = request(
        "POST",
        "/api/v2/alias/custom/new?hostname=example.com",
        headers=sl,
        json_body={"alias_prefix": "shop", "signed_suffix": signed_suffix, "note": "store"},
    )
    check(r.status == 201, "SimpleLogin custom alias creation returns 201")
    sl_alias = r.json()
    check(sl_alias.get("alias") == f"shop@{DOMAIN}", "created alias response includes top-level alias field")
    check(sl_alias.get("email") == f"shop@{DOMAIN}", "created alias response includes email field")
    check(isinstance(sl_alias.get("mailboxes"), list) and sl_alias["mailboxes"], "alias includes mailboxes")
    sl_id = sl_alias["id"]
    mailbox_id = sl_alias["mailboxes"][0]["id"]

    r = request(
        "POST",
        "/api/alias/random/new?hostname=bitwarden.test",
        headers=sl,
        json_body={"note": "Website: bitwarden.test. Generated by Bitwarden."},
    )
    check(r.status == 201, "SimpleLogin random alias creation returns 201 (extension + Bitwarden SDK)")
    random_alias = r.json()
    check(isinstance(random_alias.get("alias"), str) and random_alias["alias"].endswith(f"@{DOMAIN}"), "Bitwarden SDK contract: POST /api/alias/random/new returns {alias}")
    random_id = random_alias["id"]

    r = request("POST", "/api/v2/aliases?page_id=0", headers=sl, json_body={"query": ""})
    check(r.status == 200 and isinstance(r.json().get("aliases"), list), "SimpleLogin alias list returns {aliases}")
    ids = [a.get("id") for a in r.json()["aliases"]]
    check(sl_id in ids and random_id in ids, "SimpleLogin list includes created aliases")

    r = request("POST", f"/api/aliases/{sl_id}/toggle", headers=sl, json_body={})
    check(r.status == 200 and r.json().get("enabled") is False, "SimpleLogin alias toggle disables")
    r = request("POST", f"/api/aliases/{sl_id}/toggle", headers=sl, json_body={})
    check(r.status == 200 and r.json().get("enabled") is True, "SimpleLogin alias toggle re-enables")

    r = request(
        "PUT",
        f"/api/aliases/{sl_id}",
        headers=sl,
        json_body={"note": "updated note", "name": "Shop", "disable_pgp": False, "mailbox_ids": [mailbox_id]},
    )
    check(r.status == 200 and r.json().get("note") == "updated note", "SimpleLogin PUT alias updates fields")

    r = request("GET", "/api/mailboxes", headers=sl)
    check(r.status == 200 and r.json().get("mailboxes"), "SimpleLogin /api/mailboxes")

    r = request("GET", "/api/custom_domains", headers=sl)
    domain_list = r.json().get("custom_domains") if isinstance(r.json(), dict) else None
    check(r.status == 200 and isinstance(domain_list, list), "SimpleLogin custom domains list returns {custom_domains}")
    custom = next((d for d in domain_list or [] if d.get("domain_name") == "custom.test"), None)
    check(custom is not None and custom.get("domain_name") == "custom.test", "owned custom domain appears for SimpleLogin UI")
    check(isinstance(custom.get("id"), int) and isinstance(custom.get("nb_alias"), int), "SimpleLogin domain uses numeric id + nb_alias (mobile model)")
    check(bool(custom.get("mailboxes")) and isinstance(custom["mailboxes"][0].get("id"), int), "SimpleLogin domain mailboxes use numeric ids")
    r = request("GET", f"/api/custom_domains/{custom['id']}/trash", headers=sl)
    check(r.status == 200 and isinstance(r.json().get("aliases"), list), "SimpleLogin custom domain trash/meta endpoint")
    r = request("PATCH", f"/api/custom_domains/{custom['id']}", headers=sl, json_body={"name": "Custom label", "mailbox_ids": [mailbox_id]})
    cpatch = r.json()
    check(
        r.status == 200
        and isinstance(cpatch.get("custom_domain"), dict)
        and cpatch.get("name") == "Custom label"
        and cpatch["custom_domain"].get("name") == "Custom label",
        "SimpleLogin PATCH custom domain returns custom_domain wrapper + flat fields",
    )
    check(isinstance(sl_alias.get("id"), int) and isinstance(mailbox_id, int), "SimpleLogin alias/mailbox ids are numeric (mobile model)")
    check(isinstance(random_id, int), "SimpleLogin random alias id is numeric")

    # --- SimpleLogin mobile app contract ---
    r = request("GET", "/api/v5/alias/options", headers=sl)
    v5 = r.json()
    check(
        r.status == 200 and isinstance(v5.get("suffixes"), list) and isinstance(v5["suffixes"][0], dict)
        and "signed_suffix" in v5["suffixes"][0],
        "SimpleLogin mobile /api/v5/alias/options object suffixes",
    )
    r = request("PATCH", "/api/sudo", headers=sl, json_body={"password": "wrong-password"})
    check(r.status == 401, "SimpleLogin mobile /api/sudo rejects wrong password")
    r = request("PATCH", "/api/sudo", headers=sl, json_body={"password": PASSWORD})
    check(r.status == 200 and r.json().get("ok") is True, "SimpleLogin mobile /api/sudo accepts current password")
    r = request("POST", "/api/auth/forgot_password", json_body={"email": EMAIL})
    check(r.status == 200 and r.json().get("ok") is True, "SimpleLogin mobile forgot_password returns ok")
    r = request("POST", "/api/auth/reactivate", json_body={"email": EMAIL})
    check(r.status == 200 and bool(r.json().get("msg")), "SimpleLogin mobile reactivate returns msg")
    r = request("POST", "/api/auth/activate", json_body={"email": EMAIL, "code": "unused"})
    check(r.status == 200 and bool(r.json().get("msg")), "SimpleLogin mobile activate returns msg")
    r = request("DELETE", "/api/setting/unlink_proton_account", headers=sl)
    check(r.status == 200 and r.json().get("ok") is True, "SimpleLogin mobile unlink_proton_account returns ok")
    r = request("GET", "/api/user/cookie_token", headers=sl)
    cookie_token = r.json().get("token") if r.status == 200 else None
    check(r.status == 200 and isinstance(cookie_token, str) and len(cookie_token) > 10, "SimpleLogin mobile cookie_token issued")
    r = request("GET", f"/auth/api_to_cookie?token={urllib.parse.quote(cookie_token or '')}&next=%2F")
    check(r.status == 303 and session_cookie(r) is not None, "SimpleLogin mobile api_to_cookie starts web session")
    mobile_cookie = session_cookie(r)
    r = request("GET", "/", cookie=mobile_cookie)
    check(r.status == 200 and "Dashboard" in r.text(), "api_to_cookie session reaches dashboard")

    # Mobile registration + account deletion (registration is open in smoke config)
    r = request("POST", "/api/auth/register", json_body={"email": "mobile-user@example.test", "password": "mobile-pass-123"})
    check(r.status == 200 and bool(r.json().get("msg")), "SimpleLogin mobile register creates account")
    r = request("POST", "/api/auth/login", json_body={"email": "mobile-user@example.test", "password": "mobile-pass-123", "device": "Android"})
    check(r.status == 200 and bool(r.json().get("api_key")), "SimpleLogin mobile registered user can log in")
    mobile_key = r.json().get("api_key", "")
    r = request("DELETE", "/api/user", headers=api_headers(mobile_key, "sl"))
    check(r.status == 200 and r.json().get("ok") is True, "SimpleLogin mobile DELETE /api/user deletes account")
    r = request("GET", "/api/user_info", headers=api_headers(mobile_key, "sl"))
    check(r.status == 401, "SimpleLogin mobile deleted account key is revoked")

    r = request("DELETE", f"/api/aliases/{random_id}", headers=sl)
    check(r.status == 200, "SimpleLogin DELETE alias returns 200 with JSON body (not 204)")
    check(isinstance(r.json(), dict), "SimpleLogin DELETE returns JSON object")

    r = request("GET", "/api/logout", headers=sl)
    check(r.status == 200 and r.json().get("ok") is True, "SimpleLogin GET /api/logout")
    r = request("GET", "/api/user_info", headers=sl)
    check(r.status == 401, "SimpleLogin logout revokes the API key")

    # --- addy.io extension + Bitwarden flow ---
    ad = api_headers(addy_key, "addy")
    r = request("GET", "/api/v1/domain-options", headers=ad)
    check(r.status == 200 and DOMAIN in r.json().get("data", []), "addy /api/v1/domain-options lists configured domain")
    r = request("GET", "/api/v1/account-details", headers=ad)
    details = r.json().get("data", {})
    check(r.status == 200 and details.get("custom_alias_random_characters") is False, "addy account-details random suffix flags")
    r = request("GET", "/api/v1/recipients?filter[verified]=true&alias_count=false", headers=ad)
    check(r.status == 200, "addy recipients endpoint")
    recipients = r.json().get("data", [])
    check(any(x.get("email") == EMAIL for x in recipients), "default recipient exists for Bitwarden/addy alias creation")
    rid = recipients[0]["id"]

    r = request("POST", "/api/v1/labels", headers=ad, json_body={"name": "shopping", "colour": "#ff0000"})
    check(r.status == 201, "addy label create")
    lid = r.json()["data"]["id"]
    r = request("GET", "/api/v1/labels", headers=ad)
    check(r.status == 200 and any(l.get("id") == lid for l in r.json().get("data", [])), "addy label list")

    # Bitwarden SDK (username_forwarders::addyio): no format, expects 201 + data.email
    r = request(
        "POST",
        "/api/v1/aliases",
        headers={**ad, "X-Requested-With": "XMLHttpRequest"},
        json_body={"domain": DOMAIN, "description": "Website: example.com. Generated by Bitwarden."},
    )
    check(r.status == 201, "Bitwarden addy contract: create alias returns 201")
    bw_alias = r.json()["data"]
    check(re.fullmatch(r"[0-9a-z.-]+@" + re.escape(DOMAIN), bw_alias.get("email", "")) is not None, "Bitwarden addy contract: data.email is full alias")
    check(bool(bw_alias.get("id")) and bw_alias.get("active") is True, "Bitwarden addy contract: data includes id and active")
    bw_id = bw_alias["id"]

    # Bitwarden SDK expects 403 for a domain that is not ours
    r = request(
        "POST",
        "/api/v1/aliases",
        headers={**ad, "X-Requested-With": "XMLHttpRequest"},
        json_body={"domain": "gmail.com", "description": "Website: example.com. Generated by Bitwarden."},
    )
    check(r.status == 403, "Bitwarden addy contract: disallowed domain returns 403")

    r = request(
        "POST",
        "/api/v1/aliases",
        headers=ad,
        json_body={
            "domain": DOMAIN,
            "format": "custom",
            "local_part": "hello",
            "description": "custom alias",
            "recipient_ids": [rid],
            "label_ids": [lid],
        },
    )
    check(r.status == 201, "addy custom alias create returns 201")
    ad_alias = r.json()["data"]
    check(ad_alias.get("email") == f"hello@{DOMAIN}" and ad_alias.get("local_part") == "hello", "addy alias data has email + local_part")
    check(any(l.get("id") == lid for l in ad_alias.get("labels", [])), "addy alias includes labels")
    ad_id = ad_alias["id"]

    r = request(
        "GET",
        "/api/v1/aliases?filter[deleted]=without&filter[active]=true&filter[search]=hello&sort=-created_at&page[number]=1&page[size]=10&with=labels",
        headers=ad,
    )
    check(r.status == 200 and r.json().get("meta", {}).get("total") == 1, "addy alias list filters/search/pagination")
    check(r.json()["data"][0]["id"] == ad_id, "addy list returns matching alias")

    r = request("PATCH", f"/api/v1/aliases/{ad_id}", headers=ad, json_body={"description": "updated"})
    check(r.status == 200 and r.json()["data"].get("description") == "updated", "addy PATCH alias description")

    r = request("POST", "/api/v1/pinned-aliases", headers=ad, json_body={"id": ad_id})
    check(r.status == 200 and r.json()["data"].get("pinned") is True, "addy pin alias")
    r = request("DELETE", f"/api/v1/pinned-aliases/{ad_id}", headers=ad)
    check(r.status == 204, "addy unpin alias returns 204")

    r = request("DELETE", f"/api/v1/active-aliases/{ad_id}", headers=ad)
    check(r.status == 204, "addy deactivate alias returns 204")
    r = request("POST", "/api/v1/active-aliases", headers=ad, json_body={"id": ad_id})
    check(r.status == 200 and r.json()["data"].get("active") is True, "addy reactivate alias")

    r = request("POST", "/api/v1/alias-labels", headers=ad, json_body={"alias_id": ad_id, "label_ids": [lid]})
    check(r.status == 200 and any(l.get("id") == lid for l in r.json()["data"].get("labels", [])), "addy alias-labels")

    r = request("DELETE", f"/api/v1/aliases/{ad_id}", headers=ad)
    check(r.status == 204, "addy soft delete returns 204")
    r = request("PATCH", f"/api/v1/aliases/{ad_id}/restore", headers=ad)
    check(r.status == 200 and r.json()["data"].get("deleted_at") is None, "addy restore alias")
    r = request("DELETE", f"/api/v1/aliases/{ad_id}/forget", headers=ad)
    check(r.status == 204, "addy forget alias returns 204")

    # --- addy.io bulk endpoints + domain write endpoints ---
    r = request("POST", "/api/v1/aliases", headers=ad, json_body={"domain": DOMAIN, "format": "custom", "local_part": "bulkone"})
    bulk1 = r.json()["data"]["id"]
    r = request("POST", "/api/v1/aliases", headers=ad, json_body={"domain": DOMAIN, "format": "custom", "local_part": "bulktwo"})
    bulk2 = r.json()["data"]["id"]
    r = request("POST", "/api/v1/aliases/get/bulk", headers=ad, json_body={"ids": [bulk1, bulk2]})
    check(r.status == 200 and len(r.json().get("data", [])) == 2, "addy bulk get aliases")
    r = request("POST", "/api/v1/aliases/deactivate/bulk", headers=ad, json_body={"ids": [bulk1, bulk2]})
    check(r.status == 200 and len(r.json()["data"]["ids"]) == 2 and "deactivated" in r.json()["data"]["message"], "addy bulk deactivate aliases")
    r = request("POST", "/api/v1/aliases/get/bulk", headers=ad, json_body={"ids": [bulk1]})
    check(r.status == 200 and r.json()["data"][0]["active"] is False, "addy bulk deactivate persisted")
    r = request("POST", "/api/v1/aliases/activate/bulk", headers=ad, json_body={"ids": [bulk1, bulk2]})
    check(r.status == 200 and len(r.json()["data"]["ids"]) == 2, "addy bulk activate aliases")
    r = request("POST", "/api/v1/aliases/pin/bulk", headers=ad, json_body={"ids": [bulk1, bulk2]})
    check(r.status == 200 and len(r.json()["data"]["ids"]) == 2, "addy bulk pin aliases")
    r = request("POST", "/api/v1/aliases/get/bulk", headers=ad, json_body={"ids": [bulk1]})
    check(r.status == 200 and r.json()["data"][0]["pinned"] is True, "addy bulk pin persisted")
    r = request("POST", "/api/v1/aliases/unpin/bulk", headers=ad, json_body={"ids": [bulk1, bulk2]})
    check(r.status == 200 and len(r.json()["data"]["ids"]) == 2, "addy bulk unpin aliases")
    r = request("POST", "/api/v1/aliases/recipients/bulk", headers=ad, json_body={"ids": [bulk1, bulk2], "recipient_ids": [rid]})
    check(r.status == 200 and len(r.json()["data"]["ids"]) == 2 and "recipients updated" in r.json()["data"]["message"], "addy bulk alias recipients")
    r = request("POST", "/api/v1/aliases/labels/bulk", headers=ad, json_body={"ids": [bulk1, bulk2], "label_ids": [lid]})
    check(r.status == 200 and len(r.json().get("ids", [])) == 2 and "labels updated" in r.json().get("message", ""), "addy bulk alias labels")
    r = request("POST", "/api/v1/aliases/delete/bulk", headers=ad, json_body={"ids": [bulk1, bulk2]})
    check(r.status == 200 and len(r.json()["data"]["ids"]) == 2 and "deleted" in r.json()["data"]["message"], "addy bulk soft-delete aliases")
    r = request("POST", "/api/v1/aliases/restore/bulk", headers=ad, json_body={"ids": [bulk1, bulk2]})
    check(r.status == 200 and len(r.json()["data"]["ids"]) == 2 and "restored" in r.json()["data"]["message"], "addy bulk restore aliases")
    r = request("POST", "/api/v1/aliases/forget/bulk", headers=ad, json_body={"ids": [bulk1, bulk2]})
    check(r.status == 200 and len(r.json()["data"]["ids"]) == 2 and "forgotten" in r.json()["data"]["message"], "addy bulk forget aliases")
    r = request("POST", "/api/v1/aliases/activate/bulk", headers=ad, json_body={"ids": []})
    check(r.status == 422, "addy bulk aliases rejects empty ids")

    r = request("POST", "/api/v1/blocklist/store/bulk", headers=ad, json_body={"type": "domain", "values": ["bulk-block.test", "bulk-block.test"]})
    check(r.status == 201 and len(r.json().get("data", [])) == 1 and r.json().get("skipped") == 1, "addy bulk blocklist store")
    block_id = r.json()["data"][0]["id"]
    r = request("POST", "/api/v1/blocklist/delete/bulk", headers=ad, json_body={"ids": [block_id, "missing-id"]})
    check(r.status == 200 and r.json().get("ids") == [block_id] and "removed" in r.json().get("message", ""), "addy bulk blocklist delete")

    r = request("POST", "/api/v1/domains", headers=ad, json_body={"domain": "bulk-domain.test"})
    check(r.status == 201 and r.json()["data"]["domain"] == "bulk-domain.test", "addy create domain")
    bulk_domain_id = r.json()["data"]["id"]
    r = request("GET", f"/api/v1/domains/{bulk_domain_id}", headers=ad)
    check(r.status == 200 and r.json()["data"]["id"] == bulk_domain_id, "addy get domain")
    r = request(
        "PATCH",
        f"/api/v1/domains/{bulk_domain_id}",
        headers=ad,
        json_body={"description": "Bulk domain", "from_name": "Bulk Sender", "auto_create_regex": "^promo"},
    )
    djson = r.json().get("data", {})
    check(r.status == 200 and djson.get("description") == "Bulk domain" and djson.get("from_name") == "Bulk Sender" and djson.get("auto_create_regex") == "^promo", "addy update domain metadata")
    r = request("PATCH", f"/api/v1/domains/{bulk_domain_id}/default-recipient", headers=ad, json_body={"default_recipient": rid})
    check(r.status == 200 and (r.json().get("data", {}).get("default_recipient") or {}).get("id") == rid, "addy domain default recipient")
    r = request("POST", f"/api/v1/domains/{bulk_domain_id}/check-sending", headers=ad)
    check(r.status == 200 and r.json().get("success") is True and r.json()["data"].get("domain_sending_verified_at"), "addy domain check-sending")
    r = request("GET", "/api/v1/domains", headers=ad)
    check(r.status == 200 and any(d.get("id") == bulk_domain_id for d in r.json().get("data", [])), "addy domains list includes created domain")
    r = request("POST", "/api/v1/domains", headers=ad, json_body={"domain": "bulk-domain.test"})
    check(r.status == 422, "addy duplicate domain rejected")
    regex_eml = (
        "From: Promo <promo@shop.test>\r\n"
        "To: promo123@bulk-domain.test\r\n"
        "Subject: Regex auto-create\r\n"
        "Message-ID: <smoke-regex-auto-1@shop.test>\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n\r\n"
        "Regex auto-created alias test.\r\n"
    ).encode()
    r = post_raw("/cdn-cgi/handler/email?from=promo@shop.test&to=promo123@bulk-domain.test", regex_eml)
    check(r.status == 200, "inbound to regex-matched unknown alias accepted")
    r = request("GET", "/api/v1/aliases?filter[search]=promo123", headers=ad)
    check(r.status == 200 and any(a.get("email") == "promo123@bulk-domain.test" for a in r.json().get("data", [])), "domain auto_create_regex auto-created alias")
    r = request("DELETE", f"/api/v1/domains/{bulk_domain_id}", headers=ad)
    check(r.status == 204, "addy delete domain returns 204")
    r = request("GET", f"/api/v1/domains/{bulk_domain_id}", headers=ad)
    check(r.status == 404, "addy deleted domain is gone")

    # addy.io extension credential login/logout flow
    r = request("POST", "/api/auth/login", json_body={"username": "admin", "password": PASSWORD, "device_name": "Smoke Browser"})
    check(r.status == 200 and bool(r.json().get("api_key")), "addy login returns api_key")
    temp_key = r.json()["api_key"]
    r = request("GET", "/api/v1/domain-options", headers=api_headers(temp_key, "addy"))
    check(r.status == 200, "addy login-issued key works")
    r = request("POST", "/api/auth/logout", headers=api_headers(temp_key, "addy"))
    check(r.status == 204, "addy POST /api/auth/logout returns 204")
    r = request("GET", "/api/v1/domain-options", headers=api_headers(temp_key, "addy"))
    check(r.status == 401, "addy logout revokes login-issued key")

    r = request("GET", "/api/v1/domain-options", headers=api_headers("not-a-real-token", "addy"))
    check(r.status == 401, "addy invalid token returns 401 (Bitwarden InvalidApiKey)")

    # --- recipient PGP key management (UI) ---
    pub_key = (ROOT / "crates/core/tests/fixtures/alice@autocrypt.example.pub.asc").read_text()
    r = request(
        "POST",
        f"/recipients/{rid}/pgp",
        cookie=cookie,
        form=[("_csrf", csrf), ("pgp_public_key", pub_key)],
    )
    check(r.status == 303, "PGP key saved for recipient")
    r = request("GET", "/recipients", cookie=cookie)
    check(r.status == 200 and "key set" in r.text(), "recipient page shows PGP key configured")
    r = request(
        "POST",
        f"/recipients/{rid}/pgp",
        cookie=cookie,
        form=[("_csrf", csrf), ("pgp_public_key", "not a pgp key")],
    )
    check(r.status == 200 and "Invalid PGP public key" in r.text(), "invalid PGP key rejected with error")
    r = request(
        "POST",
        f"/recipients/{rid}/pgp",
        cookie=cookie,
        form=[("_csrf", csrf), ("remove", "1")],
    )
    check(r.status == 303, "PGP key removed")

    # SimpleLogin bad key
    r = request("GET", "/api/user_info", headers=api_headers("not-a-real-token", "sl"))
    check(r.status == 401, "SimpleLogin invalid token returns 401")

    # --- UI: registration, inbox/archive settings, extension links ---
    r = request("GET", "/auth/register")
    check(r.status == 200 and "Create account" in r.text(), "/auth/register shows sign-up when registration open")
    r = request(
        "POST",
        "/register",
        form={"email": "user2@example.test", "name": "User Two", "password": "another-pass-123"},
    )
    check(r.status == 303, "self-registration creates account")
    cookie2 = session_cookie(r)
    check(cookie2 is not None, "registration sets session cookie")
    r = request("GET", "/", cookie=cookie2)
    check(r.status == 200 and "Dashboard" in r.text(), "new user dashboard")

    r = request("GET", "/dashboard/api_key", cookie=cookie)
    check(r.status == 303 and r.headers.get("Location") == "/api-keys", "SimpleLogin extension link /dashboard/api_key redirects")
    r = request("GET", "/dashboard/setup_done", cookie=cookie)
    check(r.status == 303 and r.headers.get("Location") == "/", "SimpleLogin extension link /dashboard/setup_done redirects")
    r = request("GET", "/dashboard/pricing", cookie=cookie)
    check(r.status == 200, "SimpleLogin extension link /dashboard/pricing renders")

    inbox = request("GET", "/inbox", cookie=cookie)
    check(inbox.status == 200 and "Archive settings" in inbox.text(), "inbox page renders with archive settings")
    inbox_csrf = csrf_from(inbox.text())
    r = request(
        "POST",
        "/settings",
        cookie=cookie,
        form={
            "_csrf": inbox_csrf,
            "archive_form": "1",
            "archive_enabled": "on",
            "archive_retention_days": "30",
        },
    )
    check(r.status == 303, "archive setting saves")
    inbox = request("GET", "/inbox", cookie=cookie)
    check("No archived messages yet" in inbox.text(), "enabled inbox shows empty archived list")

    # --- inbound email -> forward -> archive -> inbox reader ---
    r = request(
        "POST",
        "/api/v1/aliases",
        headers={**ad, "X-Requested-With": "XMLHttpRequest"},
        json_body={"domain": DOMAIN, "description": "inbound probe"},
    )
    check(r.status == 201, "create alias for inbound probe")
    inbound_alias = r.json()["data"]["email"]
    eml = (
        "From: Shop Support <support@shop.test>\r\n"
        f"To: {inbound_alias}\r\n"
        "Subject: Inbound probe message\r\n"
        "Authentication-Results: mx.cloudflare.net; spf=pass; dkim=pass; dmarc=pass\r\n"
        "Message-ID: <smoke-inbound-1@shop.test>\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n\r\n"
        "Hello inbound archived world.\r\n"
    ).encode()
    r = post_raw(
        f"/cdn-cgi/handler/email?from=support@shop.test&to={inbound_alias}",
        eml,
    )
    check(r.status == 200, "local email handler accepts inbound message")
    inbox = request("GET", "/inbox", cookie=cookie)
    check(inbox.status == 200 and "Inbound probe message" in inbox.text(), "inbound mail archived and listed in inbox")
    m = re.search(r'href="/inbox/([a-f0-9-]{36})"', inbox.text())
    check(m is not None, "inbox links to archived message")
    msg_id = m.group(1)
    detail = request("GET", f"/inbox/{msg_id}", cookie=cookie)
    check(detail.status == 200 and "Hello inbound archived world." in detail.text(), "inbox detail renders plain text body")
    html_view = request("GET", f"/inbox/{msg_id}/html", cookie=cookie)
    check(html_view.status == 200 and "default-src 'none'" in (html_view.headers.get("Content-Security-Policy") or ""), "archived HTML served with restrictive CSP")
    raw_view = request("GET", f"/inbox/{msg_id}/raw", cookie=cookie)
    check(raw_view.status == 200 and raw_view.body.startswith(b"From: Shop Support"), "archived raw .eml download available")
    r = request("POST", f"/inbox/{msg_id}/delete", cookie=cookie, form=[("_csrf", csrf)])
    check(r.status == 303, "archived message delete")
    inbox = request("GET", "/inbox", cookie=cookie)
    check("No archived messages yet" in inbox.text(), "inbox empty after deleting message")

    # --- contact PGP key management for replies/send-from (UI) ---
    r = request("GET", f"/api/v1/aliases?filter[search]={inbound_alias}", headers=ad)
    inbound_rec = next((a for a in r.json().get("data", []) if a.get("email") == inbound_alias), None)
    check(inbound_rec is not None, "inbound probe alias found for contact PGP test")
    r = request("GET", f"/aliases/{inbound_rec['id']}", cookie=cookie)
    cm = re.search(r'href="/contacts/([a-f0-9-]{36})/pgp"', r.text())
    check(cm is not None and "support@shop.test" in r.text(), "alias detail links to contact PGP page")
    contact_id = cm.group(1)
    r = request("GET", f"/contacts/{contact_id}/pgp", cookie=cookie)
    check(r.status == 200 and "No PGP key configured for this contact" in r.text(), "contact PGP page renders")
    r = request("POST", f"/contacts/{contact_id}/pgp", cookie=cookie, form=[("_csrf", csrf), ("pgp_public_key", "not a key")])
    check(r.status == 200 and "Invalid PGP public key" in r.text(), "contact invalid PGP key rejected")
    r = request("POST", f"/contacts/{contact_id}/pgp", cookie=cookie, form=[("_csrf", csrf), ("pgp_public_key", pub_key)])
    check(r.status == 303, "contact PGP key saved")
    r = request("GET", f"/contacts/{contact_id}/pgp", cookie=cookie)
    check(r.status == 200 and "Current fingerprint:" in r.text(), "contact PGP fingerprint displayed")
    r = request("GET", f"/aliases/{inbound_rec['id']}", cookie=cookie)
    check(r.status == 200 and "Manage" in r.text(), "alias detail shows contact PGP configured")
    r = request("POST", f"/contacts/{contact_id}/pgp", cookie=cookie, form=[("_csrf", csrf), ("remove", "1")])
    check(r.status == 303, "contact PGP key removed")
    r = request("GET", f"/contacts/{contact_id}/pgp", cookie=cookie)
    check(r.status == 200 and "No PGP key configured for this contact" in r.text(), "contact PGP key removal persisted")

    # --- SimpleLogin extension credential login flow ---
    r = request("POST", "/api/auth/login", json_body={"email": EMAIL, "password": PASSWORD, "device": "Smoke SL"})
    check(r.status == 200 and bool(r.json().get("api_key")), "SimpleLogin login returns api_key")
    check(r.json().get("email") == EMAIL and r.json().get("mfa_enabled") is False, "SimpleLogin login response shape")
    sl_login_key = r.json()["api_key"]
    r = request("GET", "/api/user_info", headers=api_headers(sl_login_key, "sl"))
    check(r.status == 200 and r.json().get("can_create_reverse_alias") is False, "user_info matches forward-only provider (reverse alias disabled)")
    r = request("GET", "/api/logout", headers=api_headers(sl_login_key, "sl"))
    check(r.status == 200, "SimpleLogin logout after credential login")
    r = request("GET", "/api/user_info", headers=api_headers(sl_login_key, "sl"))
    check(r.status == 401, "SimpleLogin logout revokes credential-login key")

    # --- TOTP MFA: setup, confirm, enforce on web + SimpleLogin extension login, disable ---
    r = request("POST", "/account/mfa/setup", cookie=cookie, form=[("_csrf", csrf)])
    check(r.status == 200 and "Set up two-factor authentication" in r.text(), "MFA setup page renders")
    tokens = re.findall(r'<pre class="token">([^<]+)</pre>', r.text())
    check(len(tokens) >= 2, "MFA setup shows secret and otpauth URI")
    secret = tokens[0].strip()
    check(len(secret) >= 16 and tokens[1].strip().startswith("otpauth://totp/"), "MFA secret + otpauth URI valid")
    code = totp_code(secret)

    r = request(
        "POST",
        "/account/mfa/enable",
        cookie=cookie,
        form=[("_csrf", csrf), ("code", code)],
    )
    check(r.status == 303, "MFA enabled with valid TOTP code")
    r = request("GET", "/account", cookie=cookie)
    check(r.status == 200 and "Disable two-factor authentication" in r.text(), "account page reports MFA enabled")

    r = request("POST", "/api/auth/login", json_body={"email": EMAIL, "password": PASSWORD, "device": "MFA test"})
    check(r.status == 200 and r.json().get("mfa_enabled") is True and bool(r.json().get("mfa_key")), "SimpleLogin login requests MFA when enabled")
    mfa_key = r.json()["mfa_key"]
    r = request(
        "POST",
        "/api/auth/mfa",
        json_body={"mfa_key": mfa_key, "mfa_token": totp_code(secret), "device": "MFA test"},
    )
    check(r.status == 200 and bool(r.json().get("api_key")), "SimpleLogin /api/auth/mfa issues API key after TOTP")
    mfa_api_key = r.json()["api_key"]
    r = request("GET", "/api/user_info", headers=api_headers(mfa_api_key, "sl"))
    check(r.status == 200, "MFA-issued API key authenticates")
    r = request("GET", "/api/logout", headers=api_headers(mfa_api_key, "sl"))
    check(r.status == 200, "MFA-issued key can log out")

    r = request("POST", "/login", form=[("login", EMAIL), ("password", PASSWORD)])
    check(r.status == 200 and "Invalid or missing authenticator code" in r.text(), "web login requires TOTP when enabled")
    r = request("POST", "/login", form=[("login", EMAIL), ("password", PASSWORD), ("otp", totp_code(secret))])
    check(r.status == 303 and session_cookie(r) is not None, "web login succeeds with password + TOTP")
    web_mfa_cookie = session_cookie(r)
    dash_mfa = request("GET", "/", cookie=web_mfa_cookie)
    csrf2 = csrf_from(dash_mfa.text())

    r = request(
        "POST",
        "/account/mfa/disable",
        cookie=web_mfa_cookie,
        form=[("_csrf", csrf2), ("current_password", PASSWORD)],
    )
    check(r.status == 303, "MFA disabled with current password")
    r = request("POST", "/login", form=[("login", EMAIL), ("password", PASSWORD)])
    check(r.status == 303 and session_cookie(r) is not None, "web login works without OTP after disabling MFA")


def main() -> int:
    persist = tempfile.mkdtemp(prefix="cf-alias-smoke-")
    log_path = Path(tempfile.gettempdir()) / f"cf-alias-smoke-{os.getpid()}.log"
    proc = None
    try:
        print(f"• preparing fresh local persistence at {persist}")
        run_migrations(persist)
        print(f"• starting wrangler dev on {BASE} (log: {log_path})")
        proc = start_server(persist, log_path)
        print("• running contract checks")
        run_checks()
        print(f"\nPASS: {_checks} checks passed")
        return 0
    finally:
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
        shutil.rmtree(persist, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

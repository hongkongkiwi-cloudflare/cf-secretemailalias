#!/usr/bin/env python3
"""Playwright E2E: loads the real SimpleLogin and addy.io browser extensions in
Chromium against a temporary local Worker (fresh D1 + R2), then drives their
popups to set a custom server URL, log in, and create aliases.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import smoke_test as st  # noqa: E402

E2E_DIR = ROOT / "tests" / "e2e"
EXT_DIR = ROOT / ".e2e" / "extensions"


def ensure_extensions() -> None:
    if (EXT_DIR / "simplelogin" / "manifest.json").is_file() and (
        EXT_DIR / "addy" / "manifest.json"
    ).is_file():
        return
    subprocess.run(["bash", str(E2E_DIR / "fetch_extensions.sh")], cwd=ROOT, check=True)


def ensure_node_deps() -> None:
    if (E2E_DIR / "node_modules" / "playwright").is_dir():
        return
    subprocess.run(
        ["npm", "install", "--no-audit", "--no-fund"],
        cwd=E2E_DIR,
        check=True,
    )


def main() -> int:
    ensure_extensions()
    ensure_node_deps()
    st.PORT = int(os.environ.get("E2E_PORT", "8798"))
    st.BASE = f"http://127.0.0.1:{st.PORT}"
    persist = tempfile.mkdtemp(prefix="cf-alias-e2e-srv-")
    log_path = Path(tempfile.gettempdir()) / f"cf-alias-e2e-{os.getpid()}.log"
    proc = None
    try:
        print(f"• preparing fresh local persistence at {persist}")
        st.run_migrations(persist)
        print(f"• starting wrangler dev on {st.BASE} (log: {log_path})")
        proc = st.start_server(persist, log_path)

        r = st.request(
            "POST",
            "/setup",
            form={
                "email": st.EMAIL,
                "username": "admin",
                "name": "Admin",
                "password": st.PASSWORD,
            },
        )
        assert r.status == 303, "setup failed"
        cookie = st.session_cookie(r)
        dash = st.request("GET", "/", cookie=cookie)
        csrf = st.csrf_from(dash.text())
        r = st.request(
            "POST",
            "/domains/create",
            cookie=cookie,
            form=[("_csrf", csrf), ("name", st.DOMAIN), ("catch_all", "on")],
        )
        assert r.status == 303, "domain create failed"
        r = st.request(
            "POST",
            "/api-keys/create",
            cookie=cookie,
            form=[("_csrf", csrf), ("name", "Playwright E2E")],
        )
        m = re.search(r'<pre class="token">([^<]+)</pre>', r.text())
        assert m, "API key not found"
        api_key = m.group(1).strip()

        env = dict(
            os.environ,
            BASE=st.BASE,
            EMAIL=st.EMAIL,
            ADDY_USER="admin",
            PASSWORD=st.PASSWORD,
            DOMAIN=st.DOMAIN,
            APIKEY=api_key,
            SL_EXT=str(EXT_DIR / "simplelogin"),
            ADDY_EXT=str(EXT_DIR / "addy"),
        )
        print("• running Playwright against real SimpleLogin + addy.io extensions")
        rc = subprocess.call(["node", "run-extensions.mjs"], cwd=E2E_DIR, env=env)
        if rc != 0:
            print(f"FAIL: Playwright E2E exited {rc}; server log: {log_path}")
            return rc
        print("\nPASS: extension E2E checks passed")
        return 0
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        shutil.rmtree(persist, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

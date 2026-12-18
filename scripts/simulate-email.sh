#!/usr/bin/env bash
# Simulate an inbound Cloudflare Email Routing delivery against a local `wrangler dev`.
# Usage: scripts/simulate-email.sh <to@alias-domain> [from@example.com] [base-url]
set -euo pipefail
TO="${1:?usage: simulate-email.sh <to@alias-domain> [from] [base-url]}"
FROM="${2:-sender@example.com}"
BASE="${3:-http://127.0.0.1:8787}"
TMP="$(mktemp -t inbound-XXXXXX.eml)"
trap 'rm -f "$TMP"' EXIT
cat > "$TMP" <<EML
From: "Sender Name" <${FROM}>
To: ${TO}
Subject: Test message for ${TO}
Date: Tue, 17 Dec 2026 20:00:00 +0000
Message-ID: <$(date +%s)-$$@example.com>
Authentication-Results: mx.cloudflare.net; spf=pass; dkim=pass; dmarc=pass
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="alt"

--alt
Content-Type: text/plain; charset=utf-8

Hello from the local email simulator.
--alt
Content-Type: text/html; charset=utf-8

<p>Hello from the local email simulator.</p>
--alt--
EML

echo "POST ${BASE}/cdn-cgi/handler/email?from=${FROM}&to=${TO} (fallback: /cdn-cgi/local/email)"
if ! curl -fsS -X POST "${BASE}/cdn-cgi/handler/email?from=${FROM}&to=${TO}" \
  -H 'Content-Type: application/octet-stream' --data-binary "@${TMP}"; then
  echo "Primary local email endpoint failed; trying /cdn-cgi/local/email" >&2
  curl -fsS -X POST "${BASE}/cdn-cgi/local/email?from=${FROM}&to=${TO}" \
    -H 'Content-Type: application/octet-stream' --data-binary "@${TMP}"
fi

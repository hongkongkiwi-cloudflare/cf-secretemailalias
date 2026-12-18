#!/usr/bin/env bash
# First-time local setup: toolchain, local D1/R2, migrations, .dev.vars template.
set -euo pipefail
cd "$(dirname "$0")/.."

rustup target add wasm32-unknown-unknown
command -v worker-build >/dev/null || cargo install worker-build --locked

if [ ! -f .dev.vars ]; then
  cp .dev.vars.example .dev.vars
  echo "Created .dev.vars from .dev.vars.example (local only; secrets are gitignored)."
fi

WRANGLER_SEND_METRICS=false npx wrangler d1 migrations apply DB --local

echo
echo "Local setup complete."
echo "Next:"
echo "  1. just dev            # start the Worker on http://127.0.0.1:8787"
echo "  2. open /setup         # create the first administrator"
echo "  3. just smoke          # optional: full API/UI contract smoke test"
echo
echo "For a real deployment:"
echo "  npx wrangler d1 create secretemailalias"
echo "  npx wrangler r2 bucket create secretemailalias-mail"
echo "  # paste database_id into wrangler.toml"
echo "  npx wrangler d1 migrations apply DB --remote"
echo "  npx wrangler secret put APP_SECRET"
echo "  npx wrangler deploy"

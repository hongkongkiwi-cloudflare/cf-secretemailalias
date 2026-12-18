set shell := ["bash", "-uc"]
set dotenv-load := false

# Default: full local check suite.
default: check

# Format check, clippy, tests, wasm check.
check: fmt-check clippy test wasm-check

# Format everything.
fmt:
    cargo fmt --all

# Verify formatting without writing.
fmt-check:
    cargo fmt --all -- --check

# Lint all targets; warnings are errors.
clippy:
    cargo clippy --all-targets -- -D warnings

# Native unit tests across the workspace.
test:
    cargo test --workspace --locked

# Type-check for Cloudflare Workers (wasm32).
wasm-check:
    cargo check --target wasm32-unknown-unknown --locked

# Build the Worker bundle with worker-build.
build:
    worker-build --release

# First-time local setup: toolchain, .dev.vars, local migrations.
setup:
    bash scripts/setup.sh

# Run locally on http://127.0.0.1:8787 (fresh local D1/R2 persistence in .wrangler).
dev:
    WRANGLER_SEND_METRICS=false npx wrangler dev -c "${WRANGLER_CONFIG:-wrangler.toml}" --local --port "${PORT:-8787}" --var COOKIE_SECURE:false

# Apply D1 migrations to the local dev database.
migrate-local:
    WRANGLER_SEND_METRICS=false npx wrangler d1 migrations apply DB --local

# Apply D1 migrations to the remote database (needs Cloudflare auth).
migrate-remote:
    WRANGLER_SEND_METRICS=false npx wrangler d1 migrations apply DB --remote

# End-to-end smoke test on a temporary local Worker/D1/R2.
smoke:
    python3 scripts/smoke_test.py

# Fetch/build real SimpleLogin + addy.io extensions for Playwright E2E.
fetch-extensions:
    bash tests/e2e/fetch_extensions.sh

# Playwright E2E with the real browser extensions against a temporary local Worker.
e2e:
    python3 tests/e2e/run.py

# Simulate an inbound Email Routing message against local dev.
simulate-email to from="sender@example.com":
    bash scripts/simulate-email.sh "{{to}}" "{{from}}"

# Trigger a local cron invocation.
dev-cron:
    curl -fsS "http://127.0.0.1:8787/cdn-cgi/local/scheduled"

# Deploy the Worker (needs wrangler login or CLOUDFLARE_API_TOKEN/ACCOUNT_ID).
deploy: build
    WRANGLER_SEND_METRICS=false npx wrangler deploy -c "${WRANGLER_CONFIG:-wrangler.toml}"

# Dependency vulnerability audit when cargo-audit is installed.
audit:
    @if command -v cargo-audit >/dev/null 2>&1; then cargo audit; else echo "cargo-audit not installed; run: cargo install cargo-audit"; fi

# Build rustdoc.
doc:
    cargo doc --no-deps --locked

# Remove build artifacts and local persistence.
clean:
    cargo clean
    rm -rf build .wrangler

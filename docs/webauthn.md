# WebAuthn / passkeys

The web UI supports passkey login and registration (ES256/P-256 and EdDSA/Ed25519, `none`
attestation):

- `/account` → **Passkeys** registers a passkey (`navigator.credentials.create`); credentials are
  verified in `crates/core/src/webauthn.rs` (rpIdHash, challenge, origin, COSE key parsing, user
  presence, sign-count monotonicity; attestation trust is not asserted).
- `/login` → **Sign in with a passkey** uses discoverable credentials
  (`navigator.credentials.get`) and sets the normal session cookie.
- RP ID is the request hostname; origin is the request origin. Use HTTPS (or localhost) so browsers
  allow WebAuthn. Behind a Worker custom domain the request origin is the public HTTPS origin.
- Passkeys only apply to the web UI; SimpleLogin/addy.io browser extensions and Bitwarden/Vaultwarden
  keep using API keys (the SimpleLogin extension itself reports WebAuthn/FIDO unsupported).
- Shared links use a small self-hosted script (`/assets/webauthn.js`); CSP allows `script-src 'self'`
  and no inline scripts. TOTP/passwords remain enabled as fallbacks.

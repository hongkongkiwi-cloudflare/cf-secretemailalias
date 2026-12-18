# AliasVault protocol spike

AliasVault is **not implemented** in cf-secretemailalias. This note records why and what a
separate implementation would involve.

## Why it is not a small API shim

Unlike SimpleLogin/addy.io (which are REST alias managers over plaintext metadata), AliasVault
is a zero-knowledge password/alias vault:

- **Authentication**: SRP-6a (client/server big-integer exchange) instead of password/token auth;
  the server stores verifiers, never plaintext passwords.
- **Client-side key derivation**: Argon2id derivation of vault keys from the master password,
  plus key wrapping/rotation.
- **Encrypted storage**: encrypted vault manifests, data buckets/blobs and sync/merge conflict
  resolution; the server cannot read vault contents.
- **Sharing**: encrypted sharing grants between users.
- **Encrypted mail**: RSA-encrypted email storage/handling in addition to alias addresses.

That is a different trust model and data model from this service (which stores alias metadata in
D1 in plaintext for API/extension compatibility, with opt-in plaintext R2 archives and
recipient/contact PGP encryption only on the mail wire).

## If implemented as a separate service

1. New Worker + D1/R2 schema (`vaults`, `vault_blobs`, `srp_verifiers`, `shares`) with no
   plaintext fields.
2. Server-side SRP-6a group arithmetic (Rust big-int / `num-bigint` on wasm32) and challenge
   handling with rate limits.
3. Wire-compatible client protocol reverse-engineered from AliasVault's extension/app, backed by
   protocol fixtures and an E2E harness using their real extension.
4. Separate admin UI/encryption model; do not reuse the current alias D1 tables.
5. Compatibility test matrix against pinned AliasVault client versions.

## Recommendation

Treat AliasVault as its own repo/service (e.g. `cf-aliasvault`) or a dedicated milestone with a
protocol spec and fixtures captured from the upstream client before writing code. Implementing it
blind inside this Worker would bloat the Worker, break the current simple trust model, and risk a
false sense of E2EE compatibility.

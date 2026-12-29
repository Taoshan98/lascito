# Security Policy & Threat Model

## Reporting a Vulnerability

Please do not open public GitHub issues for security vulnerabilities. Report them privately to the maintainer before public disclosure.

## Cryptographic & Operational Guarantees

### Post-Quantum Readiness (Day 1)
Lascito is designed for long-lived archives where *"Harvest Now, Decrypt Later"* matters:
- **Symmetric AEAD:** `XChaCha20-Poly1305` (256-bit keys, 192-bit nonces built from 16B random prefix + 8B little-endian chunk index).
- **KDF & Hashing:** `HKDF-SHA256`, `SHA-256`, and `Argon2id` (`m=65536 KiB, t=3, p=1`, 256-bit output).
- **Asymmetric Recipient Invites (Tier 3b):** Hybrid Post-Quantum KEM **X-Wing (`ML-KEM-768 + X25519`)** via `@noble/post-quantum/hybrid.js` (`ml_kem768_x25519`), encapsulated per item for multi-session owner writes.
- **Passkeys / WebAuthn:** Pure-Rust `passkey-auth` with `pqc` feature enabled and encrypted credential storage at rest.
- **Crypto-Agility:** Every `KeyEnvelope` and every binary blob (`LSCT`) carries an explicit version byte/field (`v: 1`).

### Threat Model by Recovery Tier
Every recipient has an independent random 256-bit `recipient_DEK`. Compromising one recipient never exposes another ("Zero Blast Radius"):

| Tier | Mode | Key Custody | Server Sees Plaintext? | Intended Use |
| :--- | :--- | :--- | :---: | :--- |
| Tier 1 | `silent_link` | Wrapped by Server Master Key (`0600` file, never in SQLite); optional soft PIN | Yes (at rest encrypted with Master Key) | Non-technical family members with zero prior setup |
| Tier 2 | `split_channel` | `HKDF-SHA256(part_A \|\| part_B)`; `part_A` rides in URL `#fragment` (never logged), `part_B` held out-of-band | No at rest (transient only if owner unlocks via `X-Part-B`) | Higher isolation requiring two independent channels |
| Tier 3a | `e2ee_passphrase` | Browser-only `Argon2id` WASM + `XChaCha20-Poly1305` | No | Zero-Knowledge with a shared secret phrase |
| Tier 3b | `e2ee_invite_xwing` | Recipient browser holds X-Wing private key; per-item ephemeral KEM encapsulation | No | Zero-Knowledge + Post-Quantum asymmetric invite |
| Tier 4 | `shamir_threshold` | Client-side `GF(256)` Shamir `K`-of-`N` (`2 <= K <= N <= 10`, SHA-256 checksummed shares) | No | Multi-custodian release (e.g. family + trusted advisor) |

### Key & Token Handling
- Each envelope item derives a unique key via `HKDF-SHA256(recipient_DEK, salt=nonce_prefix, info="lascito:v1:item:" || recipient_id || ":" || item_id)`.
- Every chunk is authenticated with AAD binding version, `recipient_id`, `item_id`, `chunk_index`, and `is_final`.
- Master Key is stored exclusively in a file (`LASCITO_MASTER_KEY_FILE`, enforced `chmod 0600` on Unix) and **never** placed in SQLite or exported inside the Offline Emergency USB Kit.
- All session tokens, portal/guardian/invite/check-in tokens, heartbeat Bearer tokens, and recovery codes are stored in SQLite **only as `SHA-256` hex hashes**.
- External service secrets (SMTP password, Telegram token, notification channel configs, S3 credentials, OIDC client secret, TOTP secret, Passkey JSON) are encrypted at rest with `XChaCha20-Poly1305` using the Master Key and per-field domain-separated AAD.

### Simulation Isolation
Dry-run simulation uses dedicated tables (`simulation_runs`, `simulation_messages`) and a Rust type-level boundary (`DeliveryTarget::SimulationOnly(String)` vs `DeliveryTarget::Live(String)`). Simulation mode never reads or emails real recipient or guardian addresses.

### Authentication & Access Control
- Owner login uses a progressive 2-step flow (username or case-insensitive email + Argon2id password, then single-use 5-minute challenge token for TOTP).
- OIDC / SSO enforces Authorization Code + PKCE (`S256`), `state`, `nonce`, JWKS signature validation (`RS256`/`ES256`/`EdDSA`), zero auto-registration, and strict `(iss, sub)` pinning. Local fallback auth always remains active so IdP outages cannot lock out the owner.
- Mutating admin endpoints require an `HttpOnly` session cookie plus constant-time `X-CSRF-Token` validation and sliding-window rate limiting.
- Once all recipients are delivered, the switch enters `DELIVERED_LOCKED` (read-only). Emergency unlock requires an authenticated owner session, valid 2FA TOTP code, and an unused offline Recovery Code.

### Supply Chain & Container Hardening
- Multi-arch images (`linux/amd64`, `linux/arm64`) are built natively on GitHub Actions runners from an Alpine static musl binary (`0` `unsafe` blocks in `src/`, zero OpenSSL via `rustls`).
- Every release publishes **SLSA build provenance attestations** (`actions/attest-build-provenance`, verifiable with `gh attestation verify`), embedded **SBOMs**, and automated **Trivy** (`CRITICAL,HIGH`) SARIF scans uploaded to GitHub Security.
- Recommended runtime posture: non-root `uid 1000`, `read_only: true`, `cap_drop: ALL`, `no-new-privileges:true`, `tmpfs: /tmp`, and always-on `HttpOnly` / `SameSite=Lax` / `Secure` cookies behind HTTPS.

### Operational Caveats
- Keep `LASCITO_MASTER_KEY_FILE` backed up offline separately from `/data/vault.db` and encrypted S3 snapshots. If both leak together, Tier 1 vaults are exposed; if the Master Key is lost, Tier 1/2 vaults and S3 SQLite snapshots cannot be decrypted.
- As with all browser-based E2EE applications, Tier 3/4 confidentiality against a live host compromise assumes the served binary and embedded SPA have not been tampered with. The Offline Emergency USB Kit (`decrypt.html`) removes server trust at recovery time.
- The debug-only `dev-seed` CLI command is strictly gated behind `#[cfg(debug_assertions)]` and is never compiled into `--release` or container builds.

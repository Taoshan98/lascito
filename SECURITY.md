# Security Policy & Threat Model

## Reporting a Vulnerability

Please do not open public GitHub issues for security vulnerabilities. Report them privately to the maintainer before public disclosure.

## Cryptographic & Operational Guarantees

### Post-Quantum Readiness (Day 1)
Lascito is designed for long-lived archives where *"Harvest Now, Decrypt Later"* matters:
- **Symmetric AEAD:** `XChaCha20-Poly1305` (256-bit keys, 192-bit nonces built from 16B random prefix + 8B little-endian chunk index).
- **KDF & Hashing:** `HKDF-SHA256`, `SHA-256`, and `Argon2id` (`m=65536 KiB, t=3, p=1`, 256-bit output).
- **Asymmetric Recipient Invites (Tier 3):** Hybrid Post-Quantum KEM **X-Wing (`ML-KEM-768 + X25519`)** via `@noble/post-quantum/hybrid.js` (`ml_kem768_x25519`).
- **Crypto-Agility:** Every `KeyEnvelope` and every binary blob (`LSCT`) carries an explicit version byte/field (`v: 1`).

### Key Isolation ("Zero Blast Radius")
- Each recipient has an independent random 256-bit `recipient_DEK`.
- Each envelope item derives a unique key via `HKDF-SHA256(recipient_DEK, salt=nonce_prefix, info="lascito:v1:item:" || recipient_id || ":" || item_id)`.
- Every chunk is authenticated with AAD binding version, `recipient_id`, `item_id`, `chunk_index`, and `is_final`.
- Master Key is stored exclusively in a file (`LASCITO_MASTER_KEY_FILE`, enforced `chmod 0600` on Unix) and **never** placed in SQLite.
- All session tokens, portal/guardian/invite/check-in tokens, heartbeat Bearer tokens, and recovery codes are stored in SQLite **only as `SHA-256` hex hashes**.

### Simulation Isolation
Dry-run simulation uses a dedicated table (`simulation_runs`, `simulation_messages`) and a Rust type-level boundary (`DeliveryTarget::SimulationOnly(String)` vs `DeliveryTarget::Live(String)`). Simulation mode never reads or emails real recipient or guardian addresses.

### Operational Hardening
- Run behind an HTTPS reverse proxy (Nginx Proxy Manager, Caddy, Traefik) with `LASCITO_SECURE_COOKIES=true`.
- Keep the Master Key file backed up separately from `/data/vault.db` (if both leak together, Tier 1 vaults are exposed; if the Master Key is lost, Tier 1/2 vaults cannot be decrypted).
- Note on Tier 3/4 Zero-Knowledge: as with all web-based E2EE apps, protection against a live root attacker assumes the served static binary/SPA has not been tampered with. Reproducible builds and signed container images are planned for v1.0 release hardening.
- Once all recipients are delivered, the switch enters `DELIVERED_LOCKED` (read-only). Emergency unlock requires an authenticated owner session, valid 2FA TOTP code, and an unused offline Recovery Code.

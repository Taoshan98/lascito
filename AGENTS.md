# AGENTS.md — Developer & AI Agent Guide for **Lascito**

Read this file completely before modifying code. It documents the architecture, invariants, test commands, and deployment guidelines for **Lascito** (`Taoshan98/lascito`).

## 1. Mission & Stack
- **What:** 100% self-hosted, open-source (MIT) Digital Legacy Vault & Dead Man's Switch, localized in **8 languages** (`it`, `en`, `es`, `zh`, `de`, `fr`, `pt`, `ja`), Post-Quantum ready from day one.
- **Runtime:** Single monolithic Rust binary (`Axum 0.8` + `Tokio` + `SQLx` SQLite WAL + `rust-embed`) serving an embedded **Svelte 5 + TypeScript + Tailwind CSS v4** static SPA.
- **Container target:** `ghcr.io/taoshan98/lascito` (`linux/amd64` + `linux/arm64`, non-root `uid 1000`, `read_only: true`, `cap_drop: ALL`, `mem_limit: 256m`, `cpus: "1.0"`).

## 2. Repository Map
- `Cargo.toml` / `Cargo.lock` — Rust backend dependencies (all TLS via `rustls`, zero OpenSSL).
- `migrations/` — Versioned SQLite WAL schema (`0001_init.sql`, `0002_v1_1_0.sql`, `0003_v1_2_0.sql`), applied via `sqlx::migrate!` on a dedicated `foreign_keys = OFF` connection followed by `PRAGMA foreign_key_check`.
- `src/main.rs` — Entry point, CLI subcommands (`restore`, debug-only `dev-seed`), graceful shutdown, router, scheduler, and Telegram long-poller startup.
- `src/config.rs` — Env config + Master Key loader/generator (`chmod 0600` Unix enforcement).
- `src/db.rs` — SQLite WAL pool + PRAGMAs + FK-safe migrations.
- `src/error.rs` — `AppError` JSON responses (never leaks internal details or secrets).
- `src/i18n.rs` — Centralized 8-locale validation and BCP-47 helpers.
- `src/restore.rs` — Built-in `lascito restore` disaster-recovery CLI (S3/R2/B2 mirror and local `.lsct` snapshot).
- `src/crypto/`
  - `mod.rs` — `SecretKey` (`ZeroizeOnDrop`), RNG, `sha256_hex`, `ct_eq`, HKDF `derive_item_key`, DB field AEAD.
  - `envelope.rs` — Versioned `KeyEnvelope` enum (Tiers 1–4) + wrap/unwrap helpers.
  - `stream.rs` — **`LSCT` v1** 64 KiB chunked `XChaCha20-Poly1305` streaming & authenticated HTTP `Range` decryptor.
- `src/storage/`
  - `mod.rs` — `BlobStore` async trait + `LocalEncryptedFsStore` (atomic write, constant-RAM streaming, path-traversal safe).
  - `s3.rs` — Pure-Rust AWS SigV4 S3-compatible mirror (AWS S3, Cloudflare R2, Backblaze B2, MinIO) with multipart upload and encrypted SQLite `VACUUM INTO` snapshots.
- `src/auth/`
  - `mod.rs` — Argon2id password auth, 2FA TOTP (`totp-rs`), Recovery Codes, `HttpOnly` sessions, CSRF tokens, in-memory sliding-window rate limiter.
  - `passkeys.rs` — Pure-Rust WebAuthn / Passkeys (`passkey-auth` with `pqc` feature).
  - `oidc.rs` — Pure-Rust OIDC / SSO (Authorization Code + PKCE `S256`, JWKS verification, strict single-owner pinning).
- `src/state_machine/mod.rs` — Deterministic UTC Dead Man's Switch state machine, Vacation Mode snooze, and `Clock` trait (`SystemClock` / `MockClock`).
- `src/notify/`
  - `mod.rs` — `DeliveryTarget` isolation enum, `email_outbox` with backoff, `lettre` SMTP + health monitor, Telegram long-polling with `answerCallbackQuery` & `/status` / `/checkin`.
  - `channels.rs` — Pure-Rust multi-channel drivers (`ntfy` with RFC 2047 UTF-8 headers & 1-tap `Actions`, `gotify`, `discord`, `slack`, `pushover`, HMAC `webhook`, `apprise_api`).
  - `templates.rs` — 8-language HTML/text email templates and offline kit `README.txt` generator.
- `src/scheduler.rs` — Periodic Tokio loop (state machine tick, outbox drain, SMTP health check, scheduled S3 DB snapshots, periodic guardian pings) and dedicated Telegram long-poller task.
- `src/api/` — Axum REST handlers (`auth`, `switch`, `recipients`, `heartbeats`, `guardians`, `portal`, `notifications`, `storage`, `vault`, `simulation`, `system`, `mod`).
- `tests/api_integration.rs` — End-to-end HTTP integration tests against temporary SQLite & blob dir.
- `frontend/` — Svelte 5 + Vite + Tailwind v4 + TypeScript SPA embedded into the binary via `rust-embed`.
  - `frontend/src/lib/crypto.ts` — **Exact byte-for-byte TS mirror** of `LSCT` v1 + Tier 2 Split-Channel + Tier 3 Argon2id WASM + **Post-Quantum Hybrid `X-Wing` (`ML-KEM-768 + X25519`)**.
  - `frontend/src/lib/shamir.ts` — Pure-TS `GF(256)` Shamir Secret Sharing (`2 <= K <= N <= 10`, SHA-256 checksummed shares).
  - `frontend/src/lib/i18n/` — Modular 8-locale strict TypeScript dictionaries.
  - `frontend/src/lib/templates/` — 6 guided envelope templates across all 8 languages.
  - `frontend/src/lib/sanitize.ts` — Markdown (`marked` GFM + callouts) + native Sanitizer API (`setHTML`) with lazy `dompurify` fallback.
  - `frontend/src/lib/webauthn.ts` — Browser WebAuthn helpers (including conditional mediation).
  - `frontend/src/decrypt-kit/` — Standalone zero-CDN offline `decrypt.html` builder (`dist/_kit/decrypt.html`).
  - `frontend/src/views/` — Admin & public views including `LetterEditorView.svelte` (dedicated full-page writing view) and modular `views/settings/` tabs (`TimingTab`, `NotificationsTab`, `GuardiansTab`, `StorageTab`, `SecurityTab`, `ProfileTab`, `ActivityTab`, `AboutTab`).

## 3. Non-Negotiable Security & Crypto Invariants
1. **Cross-Language `LSCT` v1 Wire Format:** Any change to `src/crypto/stream.rs` or `frontend/src/lib/crypto.ts` MUST preserve exact byte-for-byte parity verified by the fixed test vector in both Rust tests and `frontend/src/lib/crypto.test.ts`.
2. **Post-Quantum Readiness:** Never downgrade `e2ee_invite_xwing` (`ML-KEM-768 + X25519`) to plain X25519, never use <256-bit symmetric keys, and keep explicit version tags on all `KeyEnvelope` and blob headers.
3. **Zero Blast Radius:** Never share a DEK across recipients or reuse an item key across items.
4. **Hard Simulation Isolation:** Simulation code MUST construct `DeliveryTarget::SimulationOnly(owner.simulation_email)` and MUST NEVER read or email real recipient/guardian addresses.
5. **No Plaintext Secrets in DB or Logs:** Master Key stays only in `LASCITO_MASTER_KEY_FILE` (`0600`). Session/portal/guardian/invite/check-in/heartbeat tokens & recovery codes are stored in SQLite **only as `SHA-256` hex hashes**. Never log passwords, tokens, passphrases, DEKs, or TOTP secrets.
6. **No Mutating `GET` Requests:** Quick check-in links (`/checkin/:token`), Guardian pause/confirm (`/g/:token`), and unlock actions must require explicit `POST` requests with confirmation UI.
7. **`DELIVERED_LOCKED` Read-Only Guard:** Reject all config/recipient/item/media/check-in mutations once state is `DELIVERED_LOCKED`, except emergency unlock (valid owner session + TOTP + unused Recovery Code).
8. **SQLite Queries & Migrations:** Use runtime `sqlx::query` / `sqlx::query_as` with bound parameters — never interpolate user input into SQL. Table rebuilds touching parent tables with `ON DELETE CASCADE` children must run under `foreign_keys(false)` and pass `PRAGMA foreign_key_check`.

## 4. Browser Support & Frontend Policy
- **Color scheme:** `<meta name="color-scheme" content="light dark">` in `index.html`, anti-FOUC theme initializer in `public/theme-init.js`, and semantic light/dark tokens in `app.css`.
- **Modals/Lightboxes:** Always use native `<dialog>` with `showModal()` (no `role="dialog"`, no `aria-modal`, no manual focus trap, no `overflow: hidden` on `body`). Include `dialog:modal { overscroll-behavior: contain; }` and `dialog::backdrop { overflow: hidden; overscroll-behavior: contain; }`.
- **Sanitization:** Render Markdown via `marked` + native Sanitizer API (`'setHTML' in Element.prototype`) with lazy dynamic `import('dompurify')` fallback (`ALLOW_ARIA_ATTR: false`, `ALLOW_DATA_ATTR: false`, `KEEP_CONTENT: false`, `'#text'` in `ALLOWED_TAGS`).
- **Forms:** Visible `<label for>`, `autocomplete`, single `<input type="text" inputmode="numeric" autocomplete="one-time-code">` for TOTP, password visibility toggle `<button type="button" aria-pressed>`, `:user-invalid` styling, `min-height: 48px` tap targets.

## 5. Verification Commands
Run these before committing changes:
```bash
# Frontend tests, typecheck & production build (must run before cargo build so rust-embed picks up dist/)
cd frontend && npm test && npm run check && npm run build && cd ..

# Rust format, lint & unit/integration tests
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## 6. Production Deployment Guidelines
- **Container hardening:** Run non-root (`user: "1000:1000"`), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `tmpfs: [/tmp]`, `mem_limit: 256m`, `cpus: "1.0"`.
- **Key separation:** Persist `/data` (`vault.db` + `blobs/`) separately from `LASCITO_MASTER_KEY_FILE` (`chmod 0600`, mounted `:ro` into the container) and exclude the Master Key directory from routine DB backup jobs so both are never leaked together.
- **Reverse Proxy ACLs:** Place the admin UI and admin `/api/v1/*` routes behind HTTPS + LAN/VPN/auth access control, while allowing unauthenticated internet access strictly to public token routes: `/p/*`, `/g/*`, `/invite/*`, `/checkin/*`, `/assets/*`, `/favicon*`, `/healthz`, `/api/v1/portal/*`, `/api/v1/guardian/*`, `/api/v1/invite/*`, `/api/v1/checkin/*`, and `/api/v1/heartbeat`.
- **Observability:** Keep `LASCITO_METRICS_TOKEN` unset unless scraping `/metrics` over a private network with Bearer authentication.

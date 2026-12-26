# AGENTS.md — Developer & AI Agent Guide for **Lascito**

Read this file completely before modifying code. It documents the architecture, invariants, test commands, and deployment rules for **Lascito** (`Taoshan98/lascito`).

## 1. Mission & Stack
- **What:** 100% self-hosted, open-source (MIT) Digital Legacy Vault & Dead Man's Switch, bilingual **IT + EN** (`it` / `en`), Post-Quantum ready from day one.
- **Runtime:** Single monolithic Rust binary (`Axum 0.8` + `Tokio` + `SQLx` SQLite WAL + `rust-embed`) serving an embedded **Svelte 5 + TypeScript + Tailwind CSS v4** static SPA.
- **Container target:** `ghcr.io/taoshan98/lascito` (`linux/amd64` + `linux/arm64`, non-root `uid 1000`, `mem_limit: 256m`, `cpus: "1.0"`).

## 2. Repository Map
- `Cargo.toml` / `Cargo.lock` — Rust backend dependencies (all TLS via `rustls`, no OpenSSL).
- `migrations/0001_init.sql` — SQLite WAL schema (versioned via `sqlx::migrate!`).
- `src/main.rs` — Entry point, graceful shutdown, router & scheduler startup.
- `src/config.rs` — Env config + Master Key loader/generator (`chmod 0600` Unix enforcement).
- `src/db.rs` — SQLite WAL pool + PRAGMAs + migrations.
- `src/error.rs` — `AppError` JSON responses (never leaks internal details/secrets).
- `src/crypto/`
  - `mod.rs` — `SecretKey` (`ZeroizeOnDrop`), RNG, `sha256_hex`, `ct_eq`, HKDF `derive_item_key`, DB field AEAD.
  - `envelope.rs` — Versioned `KeyEnvelope` enum (Tier 1–4) + wrap/unwrap helpers.
  - `stream.rs` — **`LSCT` v1** 64 KiB chunked `XChaCha20-Poly1305` streaming & authenticated HTTP `Range` decryptor.
- `src/storage/mod.rs` — `BlobStore` async trait + `LocalEncryptedFsStore` (atomic write, path-traversal safe).
- `src/auth/mod.rs` — Argon2id password auth, 2FA TOTP (`totp-rs`), Recovery Codes, `HttpOnly` sessions, CSRF tokens, in-memory sliding-window rate limiter.
- `src/state_machine/mod.rs` — Deterministic UTC Dead Man's Switch state machine + `Clock` trait (`SystemClock` / `MockClock`).
- `src/notify/mod.rs` — `DeliveryTarget` isolation enum, `email_outbox` with backoff, `lettre` SMTP + health monitor, `TelegramClient`.
- `src/scheduler.rs` — Periodic Tokio loop (state machine tick, outbox drain, Telegram polling, SMTP health check).
- `src/api/` — Axum REST handlers (`auth`, `switch`, `recipients`, `heartbeats`, `guardians`, `portal`, `notifications`, `simulation`, `mod`).
- `tests/api_integration.rs` — End-to-end HTTP integration tests against temporary SQLite & blob dir.
- `frontend/` — Svelte 5 + Vite + Tailwind v4 + TypeScript SPA embedded into the binary via `rust-embed`.
  - `frontend/src/lib/crypto.ts` — **Exact byte-for-byte TS mirror** of `LSCT` v1 + Tier 2 Split-Channel + Tier 3 Argon2id WASM + **Post-Quantum Hybrid `X-Wing` (`ML-KEM-768 + X25519`)**.
  - `frontend/src/lib/crypto.test.ts` — Vitest suite asserting cross-language parity with Rust's fixed `LSCT` test vector + X-Wing roundtrip.
  - `frontend/src/lib/sanitize.ts` — Markdown (`marked`) + native Sanitizer API (`setHTML`) with lazy `dompurify` fallback.
  - `frontend/src/lib/i18n.ts` — Complete `it` / `en` dictionary and `<html lang>` sync.
  - `frontend/src/lib/api.ts` — Typed fetch wrapper (attaches `X-CSRF-Token` on mutating admin requests).
  - `frontend/src/views/` — Admin & public views (Setup, Login, Dashboard, Recipients, RecipientEditor, Heartbeats, Settings, Simulation, RecipientPortal, Guardian, Invite, QuickCheckin).
- `docs/` — `ARCHITECTURE.md`, `CRYPTO_SPEC.md`, `ROADMAP.md`, `HANDOFF_PROMPT.md`.

## 3. Non-Negotiable Security & Crypto Invariants
1. **Cross-Language `LSCT` v1 Wire Format:** Any change to `src/crypto/stream.rs` or `frontend/src/lib/crypto.ts` MUST preserve exact byte-for-byte parity verified by the fixed test vector in both Rust tests and `frontend/src/lib/crypto.test.ts`. See `docs/CRYPTO_SPEC.md`.
2. **Post-Quantum Readiness:** Never downgrade `e2ee_invite_xwing` (`ML-KEM-768 + X25519`) to plain X25519, never use <256-bit symmetric keys, and keep explicit version tags on all `KeyEnvelope` and blob headers.
3. **Zero Blast Radius:** Never share a DEK across recipients or reuse an item key across items.
4. **Hard Simulation Isolation:** Simulation code MUST construct `DeliveryTarget::SimulationOnly(owner.simulation_email)` and MUST NEVER read or email real recipient/guardian addresses.
5. **No Plaintext Secrets in DB or Logs:** Master Key stays only in `LASCITO_MASTER_KEY_FILE` (`0600`). Session/portal/guardian/invite/check-in/heartbeat tokens & recovery codes are stored in SQLite **only as `SHA-256` hex hashes**. Never log passwords, tokens, passphrases, DEKs, or TOTP secrets.
6. **No Mutating `GET` Requests:** Quick check-in links (`/checkin/:token`), Guardian pause (`/g/:token`), and unlock actions must require explicit `POST` requests with confirmation UI.
7. **`DELIVERED_LOCKED` Read-Only Guard:** Reject all config/recipient/item/media/check-in mutations once state is `DELIVERED_LOCKED`, except emergency unlock (valid owner session + TOTP + unused Recovery Code).
8. **SQLite Queries:** Use runtime `sqlx::query` / `sqlx::query_as` (no offline compile-time `query!` macros required) with bound parameters — never interpolate user input into SQL.

## 4. Browser Support & Frontend Policy (Modern Web Guidance)
- **Color scheme:** `<meta name="color-scheme" content="light dark">` in `index.html` and `:root { color-scheme: light dark; }` in `app.css`.
- **Modals/Lightboxes:** Always use native `<dialog>` with `showModal()` (no `role="dialog"`, no `aria-modal`, no manual focus trap, no `overflow: hidden` on `body`). Include `dialog:modal { overscroll-behavior: contain; }` and `dialog::backdrop { overflow: hidden; overscroll-behavior: contain; }`.
- **Sanitization:** Render Markdown via `marked` + native Sanitizer API (`'setHTML' in Element.prototype`) with lazy dynamic `import('dompurify')` fallback matching native behavior (`ALLOW_ARIA_ATTR: false`, `ALLOW_DATA_ATTR: false`, `KEEP_CONTENT: false`, `'#text'` in `ALLOWED_TAGS`).
- **Forms:** Visible `<label for>`, `autocomplete`, single `<input type="text" inputmode="numeric" autocomplete="one-time-code">` for TOTP (never `type="number"` or split boxes), password visibility toggle `<button type="button" aria-pressed>`, `:user-invalid` styling (not raw `:invalid`), `min-height: 48px` tap targets.

## 5. Verification Commands
Run these before committing changes:
```bash
# Frontend tests & production build (must run before cargo build so rust-embed picks up dist/)
cd frontend && npm test && npm run build && cd ..

# Rust format, lint & unit/integration tests
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## 6. Deployment Rules for `tao-station` (Milestone M5)
- Host: `taoshan@192.168.10.50` (SSH key-only, UFW enabled).
- Compose stack limits: `mem_limit: 256m`, `cpus: "1.0"`, non-root user, persistent `/data` volume + separate Master Key file (`0600`).
- **Never** leave `.bak` files inside `/home/taoshan/tao-station/stacks/` (use `backups/`).
- **Never** recreate or touch `homeassistant` or unrelated stacks (`earnapp`, `Inari`, etc.).
- **Reverse Proxy (NPM):** Protect Admin UI/API routes with the existing LAN+Tailscale Access List (`#1`), while keeping public token-protected routes accessible from the internet: `/p/*`, `/g/*`, `/invite/*`, `/checkin/*`, `/api/v1/portal/*`, `/api/v1/guardian/*`, `/api/v1/invite/*`, `/api/v1/checkin/*`, `/api/v1/heartbeat`, and static SPA assets.
- Include `/data` in Borg backups (and instruct the owner to keep an offline copy of `master.key` separately).

## 7. Updating Docs
Whenever completing a milestone, changing the wire format, or adding endpoints, update `docs/ROADMAP.md`, `docs/CRYPTO_SPEC.md`, and `docs/ARCHITECTURE.md` in the same commit.

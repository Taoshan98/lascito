# Lascito

[![CI](https://github.com/Taoshan98/lascito/actions/workflows/ci.yml/badge.svg)](https://github.com/Taoshan98/lascito/actions/workflows/ci.yml)
[![Release](https://github.com/Taoshan98/lascito/actions/workflows/release.yml/badge.svg)](https://github.com/Taoshan98/lascito/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Self-hosted, open-source Digital Legacy Vault & Dead Man's Switch — Post-Quantum ready from day one.**

*Lascito* (Italian for "what you leave behind") is a monolithic single-binary **Rust (`Axum` + `SQLite` WAL)** web application with an embedded **Svelte 5 + Tailwind CSS v4** frontend. It runs in a single Docker container (`linux/amd64` + `linux/arm64`, `~3 MB` idle RAM) with zero external database or queue dependencies, fully localized in **8 languages** (`it`, `en`, `es`, `zh`, `de`, `fr`, `pt`, `ja`) with independent language preferences per owner, recipient, and trusted contact.

---

## Key Features

- **Per-Recipient Cryptographic Isolation ("Zero Blast Radius"):** Every recipient gets an independent 256-bit `recipient_DEK` and a selectable recovery tier — compromising one recipient never exposes another:
  - **Tier 1 — Discreto (`silent_link`):** Server Master Key (`chmod 0600` file, never in SQLite) wraps the key. Zero prior setup for non-technical family members; optional soft PIN and optional direct-email delivery for letters/notes.
  - **Tier 2 — Doppio Canale (`split_channel`):** Key derived from `HKDF-SHA256(part_A || part_B)`. `part_A` rides in the email link `#fragment` (never sent in HTTP logs); `part_B` goes over a second channel (Telegram, second email, Guardian, or printed card).
  - **Tier 3 — Zero-Knowledge E2EE (`e2ee_passphrase` / `e2ee_invite_xwing`):** Browser-only encryption (`Argon2id` WASM + `XChaCha20-Poly1305`) or **Post-Quantum Hybrid `X-Wing` (`ML-KEM-768 + X25519`)** per-item key encapsulation generated via a recipient invite link. The server never sees plaintext or the DEK.
  - **Tier 4 — Threshold Multi-Custodian (`shamir_threshold`):** Client-side `GF(256)` Shamir `K`-of-`N` secret sharing (`2 <= K <= N <= 10`) with SHA-256 checksummed share cards and printable cut-out layout.
- **Post-Quantum Ready (Day 1):** 256-bit symmetric encryption (`XChaCha20-Poly1305`), `HKDF-SHA256`, `Argon2id`, 256-bit random tokens (`SHA-256` hashed in DB), hybrid **X-Wing (`ML-KEM-768 + X25519`)** for asymmetric recipient invites, and versioned `LSCT` v1 blobs & `KeyEnvelope` JSON for crypto-agility.
- **Composable Hybrid Envelopes:** Mix `letter` (GitHub-style Markdown editor with tables, task lists, code blocks, callouts, and 6 localized guided templates), `managed_media` (64 KiB chunk-encrypted photos/PDFs/HD videos with constant-RAM streaming uploads, XHR progress & cancel, in-browser Audio/Video recording, authenticated HTTP `Range` seeking, and streaming `.zip` download), and `external_ref` (instructions/links/copyable credentials for NAS, `ownCloud`, USB, or safe).
- **8-Language Localization:** Full UI, email templates, Telegram prompts, and notifications in Italiano, English, Español, 中文, Deutsch, Français, Português, and 日本語, with browser auto-detection and per-recipient/per-guardian language settings.
- **Universal Multi-Channel Notifications + Apprise API:** Built-in **SMTP** (with outbox backoff & periodic health monitor) and **Telegram** (dedicated long-polling for instant 1-tap check-in buttons + `/checkin`, `/status`, `/start` commands), plus pure-Rust native drivers for **ntfy** (with RFC 2047 UTF-8 titles and 1-tap `Actions` check-in header), **Gotify**, **Discord**, **Slack**, **Pushover**, **Webhook** (optional HMAC-SHA256 `X-Lascito-Signature`), and **Apprise API** — all testable before saving or enabling.
- **Encrypted Off-Site Mirror, CLI Restore & Offline Emergency USB Kit:**
  - Pure-Rust **S3-compatible** mirror (`AWS S3`, `Cloudflare R2`, `Backblaze B2`, `MinIO`) using AWS SigV4 with multipart upload and optional daily `LSCT` v1 encrypted SQLite snapshots (`VACUUM INTO`).
  - Built-in **`lascito restore`** disaster-recovery CLI to restore and integrity-check `vault.db` + all encrypted blobs (SHA-256 verified) directly from S3/R2/B2 or a local `.lsct` snapshot.
  - One-click **Offline Emergency USB Kit** streaming export (`.zip` with `README.txt`, `manifest.json`, encrypted `blobs/*.lsct`, and standalone zero-CDN `decrypt.html` supporting Tiers 1–4 and GFM/callouts offline — `master.key` is never exported).
- **Anti-False-Positive Dead Man's Switch:** Deterministic UTC state machine (`DRAFT → ARMED → REMINDER_N → GRACE → GUARDIAN_PINGED → PAUSED_BY_GUARDIAN → DELIVERING → DELIVERED_LOCKED`), **Vacation Mode** snooze (`+7/+15/+30d` or custom `1–60d`), opt-in **Periodic Guardian Check-in** (`90/180/365d`), Guardian pause (`15/30d` with max pause cap), per-recipient staggered delivery delays, and a **Heartbeat Clients Registry** enforcing an anti-zombie cap on passive automations.
- **Modern Auth, UI & Observability:** Progressive **2-step OTP login**, **Passkeys / WebAuthn** (pure-Rust `passkey-auth` with `ml-dsa` PQC opt-in), **OIDC / SSO** (Authentik, Authelia, Pocket ID, Keycloak with PKCE `S256` & strict single-owner pinning), redesigned floating-sidebar UI with light/dark/system theme & toast feedback, optional Bearer-protected Prometheus **`/metrics`** (`LASCITO_METRICS_TOKEN`), **Dry-Run Simulation Mode**, **`DELIVERED_LOCKED`** guard, CSRF protection, rate limiting, and append-only audit log.

---

## Quick Start (Local Development)

### Single Binary (from source)

```bash
# 1. Build frontend & run tests
cd frontend
npm ci
npm test
npm run build
cd ..

# 2. Build & run Rust server (serves embedded SPA on :8080)
cargo test
LASCITO_DATA_DIR=./data LASCITO_MASTER_KEY_FILE=./data/master.key LASCITO_SECURE_COOKIES=false cargo run --release
```

Open http://localhost:8080 and complete the first-time owner setup.

### Docker Compose (GHCR multi-arch image)

Pre-built `linux/amd64` and `linux/arm64` images are published to GitHub Container Registry (`ghcr.io/taoshan98/lascito`) with build provenance attestations:

```bash
docker pull ghcr.io/taoshan98/lascito:1
gh attestation verify oci://ghcr.io/taoshan98/lascito:1 --owner Taoshan98
```

Or build locally with Compose:

```bash
cp .env.example .env
# Edit LASCITO_PUBLIC_URL and LASCITO_SECURE_COOKIES=true behind HTTPS
docker compose up -d --build
```

### Disaster Recovery (`lascito restore`)

Restore an encrypted database snapshot and mirrored blobs directly from S3/R2/B2/MinIO (pass credentials via environment variables to keep shell history clean):

```bash
S3_ACCESS_KEY=... S3_SECRET_KEY=... lascito restore \
  --master-key /path/to/master.key \
  --data-dir /path/to/data \
  --s3-endpoint https://s3.example.com \
  --s3-region us-east-1 \
  --s3-bucket my-vault-backup \
  --s3-path-style
```

Or decrypt a single local snapshot file:

```bash
lascito restore \
  --master-key /path/to/master.key \
  --snapshot-file vault-20261229-000000.lsct \
  --out-db ./vault.db
```

---

## Documentation

- [`AGENTS.md`](AGENTS.md) — Guide for developers & AI coding agents continuing work in a fresh context
- [`SECURITY.md`](SECURITY.md) — Security policy, threat model, and backup guidance

---

## License

MIT License — © 2026 Nunzio Marfè.

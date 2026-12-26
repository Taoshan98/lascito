# Lascito

[![CI](https://github.com/Taoshan98/lascito/actions/workflows/ci.yml/badge.svg)](https://github.com/Taoshan98/lascito/actions/workflows/ci.yml)
[![Release](https://github.com/Taoshan98/lascito/actions/workflows/release.yml/badge.svg)](https://github.com/Taoshan98/lascito/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Self-hosted, open-source Digital Legacy Vault & Dead Man's Switch — Post-Quantum ready from day one.**

*Lascito* (Italian for "what you leave behind") is a monolithic single-binary **Rust (`Axum` + `SQLite` WAL)** web application with an embedded **Svelte 5 + Tailwind CSS v4** frontend. It runs in a single Docker container (`linux/amd64` + `linux/arm64`, `~25–35 MB` RAM) with zero external database or queue dependencies, fully bilingual (**IT + EN**).

---

## Key Features

- **Per-Recipient Cryptographic Isolation ("Zero Blast Radius"):** Every recipient gets an independent 256-bit `recipient_DEK` and a selectable recovery tier — compromising one recipient never exposes another:
  - **Tier 1 — Discreto (`silent_link`):** Server Master Key (`chmod 0600` file, never in SQLite) wraps the key. Zero prior setup for non-technical family members; optional soft PIN.
  - **Tier 2 — Doppio Canale (`split_channel`):** Key derived from `HKDF-SHA256(part_A || part_B)`. `part_A` rides in the email link `#fragment` (never sent in HTTP logs); `part_B` goes over a second channel (Telegram, second email, Guardian, or printed card).
  - **Tier 3 — Zero-Knowledge E2EE (`e2ee_passphrase` / `e2ee_invite_xwing`):** Browser-only encryption (`Argon2id` WASM + `XChaCha20-Poly1305`) or **Post-Quantum Hybrid `X-Wing` (`ML-KEM-768 + X25519`)** key encapsulation generated via a recipient invite link. The server never sees plaintext or the DEK.
  - **Tier 4 — Threshold Multi-Custodian (`shamir_threshold`, schema ready in v1.0, UI in v1.1):** Client-side `GF(256)` Shamir `K`-of-`N` secret sharing.
- **Post-Quantum Ready (Day 1):** 256-bit symmetric encryption (`XChaCha20-Poly1305`), `HKDF-SHA256`, `Argon2id`, 256-bit random tokens (`SHA-256` hashed in DB), hybrid **X-Wing (`ML-KEM-768 + X25519`)** for asymmetric recipient invites, and versioned `LSCT` v1 blobs & `KeyEnvelope` JSON for crypto-agility.
- **Composable Hybrid Envelopes:** Mix `letter` (sanitized Markdown), `managed_media` (64 KiB chunk-encrypted photos/PDFs/HD videos with authenticated HTTP `Range` seeking and streaming `.zip` download), and `external_ref` (instructions/links/copyable credentials for NAS, `ownCloud`, USB, or safe).
- **Anti-False-Positive Dead Man's Switch:** Deterministic UTC state machine (`DRAFT → ARMED → REMINDER_N → GRACE → GUARDIAN_PINGED → PAUSED_BY_GUARDIAN → DELIVERING → DELIVERED_LOCKED`), Telegram 1-tap check-in, Guardian pause (`15/30d` with max pause cap), per-recipient staggered delivery delays, and a **Heartbeat Clients Registry** that enforces an anti-zombie cap on passive automations (e.g., Home Assistant).
- **Built-in Reliability & Safety:** Isolated **Dry-Run Simulation Mode** (code-enforced delivery to `owner.simulation_email` only), persistent SMTP outbox with exponential backoff, periodic **SMTP Health Monitor** with Telegram alerts, **Post-Delivery Read-Only Lock (`DELIVERED_LOCKED`)**, **Argon2id + 2FA TOTP** admin auth, CSRF protection, rate limiting, and append-only audit log.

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

For production hardening, Nginx Proxy Manager split Admin/Public routes, and separated Borg/offline backups, see [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md).

---

## Documentation

- [`AGENTS.md`](AGENTS.md) — Guide for developers & AI coding agents continuing work in a fresh context
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — System architecture, state machine, DB schema, and REST API
- [`docs/CRYPTO_SPEC.md`](docs/CRYPTO_SPEC.md) — Exact `LSCT` v1 binary wire format, `KeyEnvelope` schemas, and Post-Quantum X-Wing spec
- [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) — Production Docker Compose, Nginx/NPM split access, provenance verification, and backup/restore guide
- [`docs/ROADMAP.md`](docs/ROADMAP.md) — Milestones M0–M5 and v1.1+ backlog
- [`docs/HANDOFF_PROMPT.md`](docs/HANDOFF_PROMPT.md) — Ready-to-paste prompt for starting a fresh-context continuation session
- [`SECURITY.md`](SECURITY.md) — Security policy, threat model, and backup guidance

---

## License

MIT License — © 2026 Nunzio Marfè.

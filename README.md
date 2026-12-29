<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg" />
    <img src="assets/logo-light.svg" alt="Lascito logo" width="72" height="72" />
  </picture>

  <h1>Lascito</h1>

  <p>
    <a href="https://github.com/Taoshan98/lascito/actions/workflows/ci.yml"><img src="https://github.com/Taoshan98/lascito/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="https://github.com/Taoshan98/lascito/releases"><img src="https://github.com/Taoshan98/lascito/actions/workflows/release.yml/badge.svg" alt="Release" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-586534.svg" alt="License: MIT" /></a>
  </p>

  <p>Self-hosted Digital Legacy Vault and Dead Man's Switch in a single Rust binary.</p>
</div>

Self-hosted Digital Legacy Vault and Dead Man's Switch built as a single static Rust binary (`Axum 0.8`, `SQLite` WAL, `rust-embed`) with an embedded Svelte 5 + Tailwind CSS v4 interface.

Lascito lets an owner prepare isolated envelopes containing letters, media attachments, and reference instructions for individual recipients, protected by per-recipient cryptography (including hybrid Post-Quantum `X-Wing` and `GF(256)` Shamir threshold sharing), and release them automatically only after missed check-ins, configurable grace periods, and optional trusted-contact pauses.

- **Single container, zero external dependencies:** no PostgreSQL, Redis, Python, or OpenSSL required (`rustls` only).
- **Footprint:** ~28 MiB multi-arch Alpine image (`linux/amd64`, `linux/arm64`), ~3 MiB idle RAM, `read_only: true`, `cap_drop: ALL`.
- **Survives server loss:** encrypted S3/R2/B2 mirror, built-in `lascito restore` CLI, and a standalone zero-network Offline Emergency USB Kit (`decrypt.html`).
- **8 languages:** `it`, `en`, `es`, `zh`, `de`, `fr`, `pt`, `ja`, with independent language preferences per owner, recipient, and trusted contact.

---

## Interface Preview

| Overview (Light) | Overview (Dark) |
| :---: | :---: |
| ![Overview light mode](assets/screenshots/dashboard-light.png) | ![Overview dark mode](assets/screenshots/dashboard-dark.png) |

| Recipients | Dedicated Letter Editor |
| :---: | :---: |
| ![Recipients view](assets/screenshots/recipients.png) | ![Full-page Markdown letter editor](assets/screenshots/letter-editor.png) |

| Settings | Sign In |
| :---: | :---: |
| ![Settings view](assets/screenshots/settings.png) | ![Sign in screen](assets/screenshots/login.png) |

*Screenshots captured from the built-in debug-only `dev-seed` dataset containing synthetic data.*

---

## Architecture & Cryptographic Model

### Per-Recipient Isolation ("Zero Blast Radius")

Every recipient is assigned an independent random 256-bit `recipient_DEK` and one of five recovery tiers. Compromising one recipient never exposes another, allowing non-technical family members and zero-knowledge recipients to coexist on the same instance.

| Tier | Identifier | Key Wrapping / Custody | Server Visibility | Intended Use |
| :--- | :--- | :--- | :--- | :--- |
| Tier 1 | `silent_link` | Wrapped with server Master Key via `HKDF-SHA256` + `XChaCha20-Poly1305`; optional soft PIN and optional direct-email text delivery | Encrypted at rest with Master Key | Non-technical recipients requiring zero prior setup |
| Tier 2 | `split_channel` | `HKDF-SHA256(part_A \|\| part_B)`; `part_A` rides in the email link `#fragment` (never sent in HTTP logs), `part_B` is delivered out-of-band | No plaintext at rest (transient only if owner supplies `X-Part-B`) | Higher isolation requiring two independent channels |
| Tier 3a | `e2ee_passphrase` | Browser-only `Argon2id` WASM (`m=65536 KiB, t=3, p=1`) + `XChaCha20-Poly1305` | Zero-Knowledge | Shared passphrase known only to owner and recipient |
| Tier 3b | `e2ee_invite_xwing` | Recipient generates a hybrid Post-Quantum **X-Wing (`ML-KEM-768 + X25519`)** key pair via invite link; server stores only the public key and per-item ephemeral KEM encapsulations | Zero-Knowledge | Long-term asymmetric E2EE without pre-shared passwords |
| Tier 4 | `shamir_threshold` | Client-side `GF(256)` Shamir `K`-of-`N` (`2 <= K <= N <= 10`) with SHA-256 checksummed printable share cards (`LSCT-S1-...`) | Zero-Knowledge | Multi-custodian release (e.g., family members + advisor) |

### Binary Blob Format (`LSCT` v1)

All managed media attachments and S3 SQLite snapshots are encrypted using the versioned `LSCT` v1 format (byte-for-byte identical between `src/crypto/stream.rs` and `frontend/src/lib/crypto.ts`, verified by fixed cross-language test vectors):

- **Header (33 bytes):** magic (`LSCT`), version byte (`1`), 16-byte random `nonce_prefix`, little-endian `chunk_size` (`65536` bytes), little-endian `plaintext_size`.
- **Per-item key derivation:** `HKDF-SHA256(recipient_DEK, salt=nonce_prefix, info="lascito:v1:item:<recipient_id>:<item_id>")`.
- **Chunk AEAD:** `XChaCha20-Poly1305` with 24-byte nonce (`nonce_prefix || u64_le(chunk_index)`) and AAD binding version, `recipient_id`, `item_id`, `chunk_index`, and `is_final`.
- **Constant-RAM streaming:** large uploads (default cap `2048 MiB`), authenticated HTTP `Range` (`206 Partial Content`) video seeking, and streaming `.zip` downloads operate chunk-by-chunk without buffering entire files in memory.

### Post-Quantum Readiness

- 256-bit symmetric encryption (`XChaCha20-Poly1305`), `HKDF-SHA256`, `SHA-256`, and `Argon2id`.
- Hybrid Post-Quantum KEM **X-Wing (`ML-KEM-768 + X25519`)** for Tier 3b invites (`@noble/post-quantum/hybrid.js`).
- Pure-Rust WebAuthn / Passkeys (`passkey-auth` with `pqc` feature enabled).
- Version tags on every `KeyEnvelope` JSON object and `LSCT` header for future algorithm agility.

### Offline Survivability (Single-Point-of-Failure Mitigation)

A common limitation of self-hosted Dead Man's Switches is host loss. Lascito addresses this with three complementary layers:

1. **Encrypted S3-compatible mirror** (AWS S3, Cloudflare R2, Backblaze B2, MinIO) replicating already-encrypted `LSCT` v1 blobs and optional daily `VACUUM INTO` SQLite snapshots.
2. **Built-in `lascito restore` CLI** to fetch, decrypt, integrity-check, and restore both `vault.db` and all mirrored blobs (verifying `sha256_cipher`) onto fresh hardware.
3. **Offline Emergency USB Kit** streaming export (`lascito-emergency-kit-YYYYMMDD.zip`) containing `README.txt`, `manifest.json` (with Tier 1 DEKs re-wrapped via Argon2id using a dedicated export passphrase), encrypted `blobs/*.lsct`, and a standalone zero-CDN `decrypt.html` (`~236 KiB`) that decrypts Tiers 1–4 locally in any modern browser. The server `master.key` is never exported into the kit.

---

## Dead Man's Switch Lifecycle & Safeguards

```text
DRAFT -> ARMED -> REMINDER_N -> GRACE -> GUARDIAN_PINGED -> DELIVERING -> DELIVERED_LOCKED
                         ^        |             |
                         |        |             v
                         +--------+     PAUSED_BY_GUARDIAN (15/30d, capped)
                       (check-in)
```

- **Deterministic UTC state machine:** all deadlines, reminders, grace periods, and staggered per-recipient delivery delays are computed in UTC.
- **Active vs Passive Heartbeats:**
  - `active_human` clients (owner web check-in, Telegram 1-tap button, email quick check-in confirmation, manual Bearer call) fully reset the schedule.
  - `passive_automation` clients (e.g., Home Assistant or cron) extend the next transition only up to `max_passive_ext_days` (anti-zombie cap), preventing stuck automations from suppressing alerts indefinitely.
- **Vacation Mode (Snooze):** extends the active timer by `1–60` days (`+7`, `+15`, `+30`, or custom) with an optional reason, and can be ended early at any time.
- **Trusted Contacts (Guardians):** receive an isolated one-screen link (`/g/<token>`) to pause delivery (`15` or `30` days, up to `guardian_max_pauses`). An opt-in periodic confirmation ping (`90`, `180`, or `365` days) verifies contact addresses remain valid.
- **Isolated Dry-Run Simulation:** enforced at the Rust type level (`DeliveryTarget::SimulationOnly` vs `DeliveryTarget::Live`). Simulation runs never read or send mail to real recipient or guardian addresses and emit preview links for recipient and guardian portals.
- **Post-Delivery Read-Only Lock (`DELIVERED_LOCKED`):** once envelopes are queued for delivery, all mutations are rejected until an authenticated owner completes emergency unlock with a valid 2FA TOTP code and an unused single-use Recovery Code.

---

## Features & Usage Guide

### Composable Envelopes

Each recipient has an independent envelope composed of ordered items:

- **Letters (`letter`):** dedicated full-page writing view (`/recipients/:id/letter/new` and `/recipients/:id/letter/:itemId`) with a GitHub-style Markdown toolbar (headings, bold/italic/strikethrough, inline/block code, links, blockquotes, lists, task lists, tables, horizontal rules, and callouts), `Write` / `Preview` / `Split` modes, unsaved-changes guard, and 6 localized guided templates (bank accounts, devices/password manager, subscriptions, documents/insurance, home-lab/server, personal letter).
- **Managed Media (`managed_media`):** multi-file drag-and-drop upload with sequential queue, live XHR upload progress and cancel control, plus in-browser Audio/Video recording fed directly through the same `LSCT` v1 streaming encryption pipeline.
- **External References (`external_ref`):** structured pointers (URL, notes, copyable secret) for external NAS archives, cloud shares, USB drives, or physical safes.

### Notifications & Multi-Channel Alerts

All notification providers support manual connection/delivery tests before enabling or saving:

- **Email (SMTP):** persistent SQLite outbox with exponential backoff (`5m`, `30m`, `2h`, `6h`, `24h`), HTML and plain-text templates in 8 languages, and periodic SMTP health checks with failure alerting.
- **Telegram:** dedicated long-polling task (`timeout=25`) with instant `answerCallbackQuery` feedback, inline 1-tap check-in buttons, and owner-only commands (`/start`, `/status`, `/checkin`, `/ok`).
- **Native pure-Rust channels:** `ntfy` (RFC 2047 UTF-8 `Title` encoding and 1-tap `Actions` check-in header), `Gotify`, `Discord`, `Slack`, `Pushover`, and generic JSON `Webhook` (optional `Authorization` header and `X-Lascito-Signature: sha256=...` HMAC).
- **Apprise API connector:** forwards payloads to an external self-hosted Apprise API endpoint (`POST /notify`) without bundling Python inside the Lascito container.

### Off-Site S3 Mirror (Cloudflare R2 / AWS S3 / Backblaze B2 / MinIO)

Configure under **Settings -> Backup** using pure-Rust AWS Signature V4 (`reqwest` + `rustls`):

- Set **Endpoint** to the base S3 host only (for Cloudflare R2: `https://<ACCOUNT_ID>.r2.cloudflarestorage.com` or `.eu.r2.cloudflarestorage.com`, without the bucket name appended).
- Set **Region** to `auto` for Cloudflare R2 (or the bucket region for AWS/B2/MinIO).
- Enable **Force Path-Style** for Cloudflare R2 and MinIO.
- Enable **Sync blobs** and optionally **Sync DB snapshots** (daily encrypted `VACUUM INTO` snapshot written to `<prefix>/snapshots/vault-YYYYMMDD-HHMMSS.lsct`).
- Recommended bucket lifecycle rules on R2/S3: keep public access disabled, expire only `<prefix>/snapshots/` after e.g. 60 days (never expire `blobs/`), and abort incomplete multipart uploads after 1 day.

### Authentication & Security Controls

- **Owner login:** progressive 2-step flow accepting either username or case-insensitive email plus Argon2id password, followed by a single-use 5-minute challenge token for TOTP (6 digits) when 2FA is enabled.
- **Passkeys / WebAuthn:** passwordless authentication (with conditional UI support where available) configured under **Settings -> Security**. Relying Party ID and Origin are derived from `LASCITO_PUBLIC_URL` (overrideable via env vars).
- **OIDC / SSO:** compatible with Authentik, Authelia, Pocket ID, Keycloak, and other standard providers. Uses Authorization Code + PKCE (`S256`), `state`, `nonce`, and JWKS signature verification (`RS256`, `ES256`, `EdDSA`). Zero auto-registration; binds strictly to `(iss, sub)` after optional first-time verified-email match. Local login remains active as a fallback.
- **Token hashing & CSRF:** session, portal, guardian, invite, check-in, heartbeat, and recovery tokens are stored only as `SHA-256` hex hashes. Admin mutations require `HttpOnly` session cookies and constant-time `X-CSRF-Token` validation.

### Heartbeat Automation Example

Create a `passive_automation` client under **Devices** and call `/api/v1/heartbeat` periodically from Home Assistant, cron, or a monitoring job:

```bash
curl -fsS -X POST "https://vault.example.com/api/v1/heartbeat" \
  -H "Authorization: Bearer <HEARTBEAT_TOKEN>"
```

### Observability & Updates

- **Prometheus `/metrics`:** disabled (`404`) unless `LASCITO_METRICS_TOKEN` is set; requires `Authorization: Bearer <token>`. Exports `lascito_switch_state`, `lascito_days_until_transition`, `lascito_last_checkin_timestamp_seconds`, `lascito_recipients_total`, `lascito_guardians_total`, `lascito_smtp_healthy`, `lascito_s3_last_sync_timestamp_seconds`, `lascito_outbox_pending_total`, and `lascito_snoozed`.
- **Update check (zero telemetry):** no background outbound version checks run automatically. **Settings -> About** queries GitHub Releases only on explicit manual click.

---

## Deployment & Configuration

### Docker Compose (GHCR multi-arch image)

Verify build provenance before deploying:

```bash
docker pull ghcr.io/taoshan98/lascito:1
gh attestation verify oci://ghcr.io/taoshan98/lascito:1 --owner Taoshan98
```

Minimal production `compose.yml` with separated read-only Master Key mount:

```yaml
services:
  lascito:
    image: ghcr.io/taoshan98/lascito:1
    container_name: lascito
    restart: unless-stopped
    user: "1000:1000"
    mem_limit: 256m
    cpus: "1.0"
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    read_only: true
    tmpfs:
      - /tmp
    ports:
      - "127.0.0.1:8080:8080"
    environment:
      LASCITO_BIND: "0.0.0.0:8080"
      LASCITO_DATA_DIR: "/data"
      LASCITO_MASTER_KEY_FILE: "/secrets/master.key"
      LASCITO_PUBLIC_URL: "https://vault.example.com"
      LASCITO_SECURE_COOKIES: "true"
      LASCITO_MAX_UPLOAD_MB: "2048"
      RUST_LOG: "lascito=info,tower_http=warn"
    volumes:
      - ./data:/data
      - ./secrets/master.key:/secrets/master.key:ro
```

For quick local HTTP testing, copy `.env.example` or use the repository's `docker-compose.yml` (which defaults `LASCITO_SECURE_COOKIES` to `false` until placed behind HTTPS). Ensure `./secrets/master.key` exists as a 32-byte file owned by `uid 1000` with mode `0600`, or let Lascito generate it inside `/data` on first boot and move it to `./secrets/` before configuring routine backups.

### Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `LASCITO_BIND` | `0.0.0.0:8080` | TCP bind address and port |
| `LASCITO_DATA_DIR` | `./data` | Directory holding `vault.db` (WAL) and `blobs/` |
| `LASCITO_MASTER_KEY_FILE` | `<data_dir>/master.key` | Path to 32-byte Master Key file (auto-created with `0600` if absent; tightened to `0600` on Unix) |
| `LASCITO_PUBLIC_URL` | `http://localhost:8080` | Public base URL embedded in emails, portal links, invites, OIDC redirect URI, and quick check-in links |
| `LASCITO_SECURE_COOKIES` | `false` | Set to `true` behind HTTPS reverse proxies |
| `LASCITO_SCHEDULER_SECS` | `30` | Background scheduler tick interval in seconds (min `1`) |
| `LASCITO_SMTP_HEALTH_SECS` | `86400` | Periodic SMTP health check interval in seconds (min `60`) |
| `LASCITO_MAX_UPLOAD_MB` | `2048` | Maximum streaming upload size in MiB (min `1`) |
| `LASCITO_WEBAUTHN_RP_ID` | Derived from `LASCITO_PUBLIC_URL` | Optional override for WebAuthn Relying Party ID |
| `LASCITO_WEBAUTHN_RP_ORIGIN` | Derived from `LASCITO_PUBLIC_URL` | Optional override for WebAuthn Relying Party Origin |
| `LASCITO_METRICS_TOKEN` | Unset (disabled) | Enables Bearer-protected Prometheus endpoint at `/metrics` |
| `LASCITO_GITHUB_RELEASES_API_URL` | GitHub latest release API | Optional override for the on-demand update checker |
| `RUST_LOG` | `lascito=info,tower_http=warn` | Tracing log filter |

### Reverse Proxy Routing

When deploying behind Nginx Proxy Manager, Caddy, or Traefik, restrict the admin UI and admin API routes to your LAN, VPN, or identity proxy while leaving public token-protected routes reachable externally so recipients, guardians, and invite links work over the internet:

| Exposure | Paths |
| :--- | :--- |
| **Restricted (LAN / VPN / ACL)** | `/` (admin UI), `/recipients*`, `/heartbeats`, `/simulation`, `/settings`, `/metrics`, and all admin `/api/v1/*` routes |
| **Public (HTTPS, token-protected)** | `/p/*`, `/g/*`, `/invite/*`, `/checkin/*`, `/assets/*`, `/favicon*`, `/healthz`, `/api/v1/portal/*`, `/api/v1/guardian/*`, `/api/v1/invite/*`, `/api/v1/checkin/*`, `/api/v1/heartbeat` |

For large media uploads and video seeking, disable request/response buffering and align body size limits (e.g., `client_max_body_size 2048M; proxy_buffering off; proxy_request_buffering off;`).

### Disaster Recovery (`lascito restore`)

Restore the latest encrypted SQLite snapshot and all mirrored blobs from an S3-compatible bucket (pass credentials via environment variables to avoid leaking them in shell history):

```bash
S3_ACCESS_KEY=... S3_SECRET_KEY=... lascito restore \
  --master-key /path/to/master.key \
  --data-dir /path/to/data \
  --s3-endpoint https://<ACCOUNT_ID>.r2.cloudflarestorage.com \
  --s3-region auto \
  --s3-bucket my-vault-backup \
  --s3-path-style
```

Optional flags: `--s3-prefix <prefix>`, `--snapshot <object_key>`, and `--force` (required to overwrite an existing `vault.db`).

To decrypt a single local snapshot file:

```bash
lascito restore \
  --master-key /path/to/master.key \
  --snapshot-file vault-20261229-000000.lsct \
  --out-db ./vault.db
```

### Building from Source & Running Tests

Requires Node.js 22+ and a current stable Rust toolchain. Build the frontend first so `rust-embed` bundles `frontend/dist/` (including `dist/_kit/decrypt.html`):

```bash
cd frontend
npm ci
npm test
npm run check
npm run build
cd ..

cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release --locked
```

---

## Security & License

- See [`SECURITY.md`](SECURITY.md) for the full threat model, cryptographic guarantees, supply-chain attestations, and vulnerability reporting instructions.
- Released under the [MIT License](LICENSE) — Copyright 2026 Nunzio Marfe.

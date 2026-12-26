# Stage 1: Build Svelte 5 static frontend on the host platform (arch-independent SPA)
FROM --platform=$BUILDPLATFORM node:22-alpine AS frontend-builder
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# Stage 2: Build Rust release binary (static musl linkage on Alpine)
FROM rust:1-alpine AS backend-builder
RUN apk add --no-cache build-base cmake perl linux-headers musl-dev pkgconfig
WORKDIR /build

# Cache compiled dependencies independently of application source changes
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src \
    && printf 'pub fn _dummy() {}\n' > src/lib.rs \
    && printf 'fn main() {}\n' > src/main.rs \
    && cargo build --release --locked --bin lascito \
    && rm -rf src target/release/.fingerprint/lascito-* target/release/deps/liblascito* target/release/deps/lascito* target/release/lascito*

COPY migrations ./migrations
COPY src ./src
COPY --from=frontend-builder /build/frontend/dist ./frontend/dist
RUN touch src/lib.rs src/main.rs \
    && cargo build --release --locked --bin lascito \
    && strip /build/target/release/lascito

# Stage 3: Minimal non-root runtime image compatible with read_only + cap_drop: ALL
FROM alpine:3.21
LABEL org.opencontainers.image.title="Lascito" \
      org.opencontainers.image.description="Self-hosted, Post-Quantum ready Digital Legacy Vault & Dead Man's Switch" \
      org.opencontainers.image.source="https://github.com/Taoshan98/lascito" \
      org.opencontainers.image.licenses="MIT"

RUN apk add --no-cache ca-certificates tzdata libgcc \
    && addgroup -g 1000 lascito \
    && adduser -D -u 1000 -G lascito lascito \
    && mkdir -p /app /data/blobs \
    && chown -R lascito:lascito /data

COPY --from=backend-builder /build/target/release/lascito /usr/local/bin/lascito
USER lascito
WORKDIR /app

ENV LASCITO_BIND=0.0.0.0:8080 \
    LASCITO_DATA_DIR=/data \
    LASCITO_MASTER_KEY_FILE=/data/master.key \
    LASCITO_SECURE_COOKIES=true \
    LASCITO_MAX_UPLOAD_MB=2048 \
    RUST_LOG=lascito=info,tower_http=warn

VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/lascito"]

# Stage 1: Build Svelte 5 static frontend
FROM node:22-alpine AS frontend-builder
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# Stage 2: Build static-linked Rust binary
FROM rust:1-alpine AS backend-builder
RUN apk add --no-cache musl-dev pkgconfig
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY migrations ./migrations
COPY src ./src
COPY --from=frontend-builder /build/frontend/dist ./frontend/dist
RUN cargo build --release --locked

# Stage 3: Minimal non-root runtime image
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata wget \
    && addgroup -g 1000 lascito \
    && adduser -D -u 1000 -G lascito lascito \
    && mkdir -p /data/blobs \
    && chown -R lascito:lascito /data

COPY --from=backend-builder /build/target/release/lascito /usr/local/bin/lascito
USER lascito
WORKDIR /app

ENV LASCITO_BIND=0.0.0.0:8080 \
    LASCITO_DATA_DIR=/data \
    LASCITO_MASTER_KEY_FILE=/data/master.key \
    LASCITO_SECURE_COOKIES=true \
    RUST_LOG=lascito=info,tower_http=warn

VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/lascito"]

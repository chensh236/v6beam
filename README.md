# v6beam

`v6beam` is a lightweight, single-binary peer-to-peer encrypted file transfer tool built for direct dual-stack IPv6/IPv4 high-port links (default `[::]:51443`). It supports switchable **Pipelined Multi-stream TCP + TLS 1.3** and **QUIC (UDP + TLS 1.3)** transports, dual-layer encryption (Ed25519 mTLS + per-chunk AES-256-GCM / ChaCha20-Poly1305 AEAD), deterministic port hopping, optional QUIC SPA stealth filtering, warm connection-pool batching, native remote directory listing/sync, and symmetric resumable push.

## Features

- **Dual-Stack IPv6/IPv4 with Auto-Failover**:
  - Binds `[::]:51443` (dual-stack) without touching SSH or system daemons.
  - `--fallback-addr` automatically fails over from a primary IPv6 endpoint to a direct IPv4 fallback (or secondary address) on dial/probe failure.
- **Dual Switchable Engines**:
  - `--transport tcp-tls`: Pool of parallel persistent TLS 1.3 connections with full-duplex chunk pipelining (`--pipeline 4`), TLS session resumption, `TCP_NODELAY`, large socket buffers, and Linux `bbr` congestion control when available.
  - `--transport quic`: Multiplexed QUIC streams over UDP with large flow-control windows and optional zero-overhead Single Packet Authorization (`--stealth`).
- **Dual-Layer Security**:
  - **Transport Layer**: Mandatory TLS 1.3 mutual authentication (mTLS) using Ed25519 certificates with a pinned CA.
  - **Payload Layer**: Per-session HKDF-SHA256 key derivation from a 32-byte pre-shared key (`payload.psk`), with selectable `--cipher aes-gcm` or `--cipher chacha20`, unique per-chunk nonces, and AAD binding `(transfer_id, chunk_index, raw_len, flags)`.
- **Zero-SSH Directory Sync & Symmetric Push**:
  - `list` / `sync`: Lists remote files over mTLS (`OpListFiles`) and incrementally pulls missing or changed files over a single warm connection pool.
  - `push` / `push-batch`: Resumable pipelined uploads with full-file SHA-256 verification and atomic commit (disabled by default; requires server `--allow-push`).

## Quick Start

### 1. Build

```bash
make build
# Cross-compile static binaries for linux/amd64, linux/arm64, darwin/arm64:
make cross
```

### 2. Generate Credentials

```bash
./dist/v6beam keygen --out ./keys --hosts "::1,127.0.0.1,2001:db8::1,203.0.113.10"
```

Distribute `ca.crt`, `server.crt`, `server.key`, `payload.psk` to the server, and `ca.crt`, `client.crt`, `client.key`, `payload.psk` to the client. Keep `.key` and `.psk` files mode `0600`.

### 3. Start Server

```bash
./dist/v6beam serve \
  --listen "[::]:51443" \
  --root /srv/data \
  --keys ./keys \
  --transport both \
  --port-hop
```

Add `--allow-push` only if authenticated clients should be allowed to upload files.

### 4. Incremental Directory Sync (Zero SSH, with IPv4 Failover)

```bash
./dist/v6beam sync \
  --addr "[2001:db8::1]:51443" \
  --fallback-addr "203.0.113.10:51443" \
  --out-dir ./incoming \
  --suffixes ".zst,.json" \
  --always-refresh "state.json" \
  --keys ./keys \
  --transport tcp-tls \
  --streams 8 \
  --pipeline 4 \
  --port-hop
```

### 5. Single Pull / Batch Pull / Push

```bash
# Single file pull
./dist/v6beam pull --addr "[2001:db8::1]:51443" --fallback-addr "203.0.113.10:51443" \
  --remote archive.tar.zst --out ./archive.tar.zst --keys ./keys

# Remote directory listing
./dist/v6beam list --addr "[2001:db8::1]:51443" --suffixes ".zst,.json" --keys ./keys --json

# Resumable push (requires server --allow-push)
./dist/v6beam push --addr "[2001:db8::1]:51443" --file ./bundle.zst --remote incoming/bundle.zst --keys ./keys
```

## Testing & Verification

```bash
make test
make audit
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for wire framing, cryptographic details, failover, and resume state machine.

# v6beam

`v6beam` is a lightweight, single-binary peer-to-peer encrypted file transfer tool built for direct IPv6 high-port links (default `[::]:51443`). It supports switchable **QUIC (UDP + TLS 1.3)** and **Multi-stream TCP + TLS 1.3** transports, dual-layer encryption (Ed25519 mTLS + per-chunk ChaCha20-Poly1305 AEAD), adaptive `zstd` compression, and crash-safe SHA-256 chunk resumption.

## Features

- **IPv6-First High-Port Transport**: Binds exclusively to IPv6 (`udp6` / `tcp6`) on a configurable high port (default `51443`) without touching SSH or system daemons.
- **Dual Switchable Engines**:
  - `--transport quic`: Multiplexed QUIC streams over UDPv6 with large flow-control windows tuned for high-BDP paths.
  - `--transport tcp-tls`: Pool of parallel persistent TLS 1.3 connections over TCPv6, requesting Linux BBR congestion control when available and gracefully falling back to kernel default.
- **Dual-Layer Security & Optional Stealth / Port Hopping**:
  - **Transport Layer**: Mandatory TLS 1.3 mutual authentication (mTLS) using Ed25519 certificates with a pinned CA.
  - **Payload Layer**: Per-session HKDF-SHA256 key derivation from a 32-byte pre-shared key (`payload.psk`), ChaCha20-Poly1305 AEAD per chunk with AAD binding `(transfer_id, chunk_index, raw_len, flags)`.
  - **Zero-Overhead SPA Stealth (`--stealth`)**: Optional Single Packet Authorization filter on UDP/QUIC that silently drops packets from unauthorized peers at the socket layer, with 0% throughput overhead after peer authorization.
  - **Deterministic Time-Window Port Hopping (`--port-hop`)**: Optional HMAC-SHA256 time-slot port derivation (`current` + `previous` overlap window on server) requiring zero extra RTT.
- **Adaptive Chunk Pipeline**:
  - Configurable chunk size (`64 KiB` to `16 MiB`, default `4 MiB`).
  - Automatic `zstd` bypass for already-compressed or incompressible chunks.
  - Per-chunk SHA-256 verification, atomic resume checkpoints (`.v6beam.state.json`), full-file SHA-256 check, and atomic rename on completion.

## Quick Start

### 1. Build

```bash
make build
# Or cross-compile static binaries for linux/amd64, linux/arm64, darwin/arm64:
make cross
```

### 2. Generate Credentials

Generate an Ed25519 CA, server certificate, client certificate, and 32-byte payload PSK:

```bash
./dist/v6beam keygen --out ./keys --hosts "::1,2001:db8::1"
```

Distribute `ca.crt`, `server.crt`, `server.key`, `payload.psk` to the server, and `ca.crt`, `client.crt`, `client.key`, `payload.psk` to the client. Keep `.key` and `.psk` files mode `0600`.

### 3. Start Server (Dual-Mode)

```bash
./dist/v6beam serve \
  --listen "[::]:51443" \
  --root /srv/data \
  --keys ./keys \
  --transport both
```

### 4. Pull a File

Using QUIC (UDP):

```bash
./dist/v6beam pull \
  --addr "[2001:db8::1]:51443" \
  --remote archive.tar.zst \
  --out ./archive.tar.zst \
  --keys ./keys \
  --transport quic \
  --streams 4
```

Using Multi-stream TCP-TLS:

```bash
./dist/v6beam pull \
  --addr "[2001:db8::1]:51443" \
  --remote archive.tar.zst \
  --out ./archive.tar.zst \
  --keys ./keys \
  --transport tcp-tls \
  --streams 8
```

## Testing & Verification

```bash
make test
make audit
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for wire framing, cryptographic details, and resume state machine.

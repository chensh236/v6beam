# v6beam

`v6beam` is a lightweight, single-binary peer-to-peer encrypted file transfer tool engineered for high-BDP WAN links over direct IPv6 or IPv4 high ports (default `[::]:51443`). It supports switchable **Multi-stream Pipelined TCP + TLS 1.3** and **QUIC (UDP + TLS 1.3)** transports, dual-layer encryption (Ed25519 mTLS 1.3 + per-chunk AES-256-GCM or ChaCha20-Poly1305 AEAD), warm persistent connection pooling (`pull-batch`), adaptive `zstd` compression, optional SPA stealth, deterministic time-window port hopping, and crash-safe SHA-256 chunk resumption.

## Features (v0.2.0)

- **Dual-Stack IPv6 / IPv4 High-Port Transport**: Works natively on IPv6 (`[::]:51443`) and IPv4 (`0.0.0.0:51443`) without touching SSH or system daemons.
- **Dual Switchable Engines**:
  - `--transport tcp-tls`: Pool of parallel persistent TLS 1.3 connections with `ClientSessionCache`, 16 MiB socket buffers, `TCP_NODELAY`, and Linux BBR congestion control (with automatic kernel fallback). Ideal on trans-continental paths where ISP UDP QoS throttles QUIC.
  - `--transport quic`: Multiplexed QUIC streams over UDP with large flow-control windows tuned for high-BDP paths.
- **Full-Duplex Stream Pipelining (`--pipeline N`)**: Keeps up to `N` chunk requests in flight per stream (default `4`), eliminating per-chunk RTT stalls on 100-300 ms links.
- **Warm Connection Pool Batch Mode (`pull-batch`)**: Pulls multiple files in one command over a single warm pool of persistent TLS 1.3 connections, avoiding repeated TCP/TLS handshakes and BBR slow-start penalties across small-to-medium files.
- **Dual-Layer Security & Optional Stealth / Port Hopping**:
  - **Transport Layer**: Mandatory TLS 1.3 mutual authentication (mTLS) using Ed25519 certificates with a pinned CA.
  - **Payload Layer**: Per-session HKDF-SHA256 key derivation from a 32-byte pre-shared key (`payload.psk`), per-chunk AEAD with AAD binding `(transfer_id, chunk_index, raw_len, flags)`. Supports hardware-accelerated `--cipher aes-gcm` (AES-256-GCM, AES-NI / ARMv8 Crypto) and `--cipher chacha20` (ChaCha20-Poly1305, default).
  - **Zero-Overhead SPA Stealth (`--stealth`)**: Optional Single Packet Authorization filter on UDP/QUIC that silently drops packets from unauthorized peers at the socket layer, with 0% throughput overhead after peer authorization.
  - **Deterministic Time-Window Port Hopping (`--port-hop`)**: Optional HMAC-SHA256 time-slot port derivation (`current` + `previous` overlap window on server) requiring zero extra RTT.
- **Adaptive Chunk Pipeline**:
  - Configurable chunk size (`64 KiB` to `16 MiB`, default `4 MiB`; `1 MiB` recommended on high-loss WANs).
  - Automatic `zstd` bypass for already-compressed or incompressible chunks (`--no-zstd` to skip entirely).
  - Per-chunk SHA-256 verification, atomic resume checkpoints (`.v6beam.state.json`), full-file SHA-256 check, and atomic rename on completion.

## Quick Start

### 1. Build

```bash
make build
# Or cross-compile static binaries for linux/amd64, linux/arm64, darwin/arm64:
make cross
```

### 2. Generate Credentials

Generate an Ed25519 CA, server certificate, client certificate, and 32-byte payload PSK (supports both IPv6 and IPv4 SANs):

```bash
./dist/v6beam keygen --out ./keys --hosts "::1,2001:db8::1,192.0.2.10"
```

Distribute `ca.crt`, `server.crt`, `server.key`, `payload.psk` to the server, and `ca.crt`, `client.crt`, `client.key`, `payload.psk` to the client. Keep `.key` and `.psk` files mode `0600`.

### 3. Start Server (Dual-Stack / Dual-Transport)

```bash
./dist/v6beam serve \
  --listen "[::]:51443" \
  --root /srv/data \
  --keys ./keys \
  --transport tcp-tls \
  --port-hop
```

### 4. Pull a Single File (Pipelined TCP-TLS + AES-256-GCM)

```bash
./dist/v6beam pull \
  --addr "[2001:db8::1]:51443" \
  --remote archive.tar.zst \
  --out ./archive.tar.zst \
  --keys ./keys \
  --transport tcp-tls \
  --port-hop \
  --streams 16 \
  --pipeline 4 \
  --chunk-size 1048576 \
  --cipher aes-gcm \
  --no-zstd
```

### 5. Pull Multiple Files Over One Warm Pool (`pull-batch`)

```bash
./dist/v6beam pull-batch \
  --addr "[2001:db8::1]:51443" \
  --remotes "part1.zst,part2.zst,manifest.json" \
  --out-dir ./staging \
  --keys ./keys \
  --transport tcp-tls \
  --port-hop \
  --streams 8 \
  --pipeline 4 \
  --chunk-size 1048576 \
  --cipher aes-gcm \
  --no-zstd
```

## Linux Kernel Tuning (Recommended for High-BDP WAN)

```bash
cat <<'EOF' | sudo tee /etc/sysctl.d/99-v6beam-bbr.conf
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
net.ipv4.tcp_rmem = 4096 1048576 33554432
net.ipv4.tcp_wmem = 4096 1048576 33554432
EOF
sudo sysctl --system
```

## Testing & Verification

```bash
make test
make audit
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for wire framing, cryptographic details, pipelining, and resume state machine.

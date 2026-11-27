<div align="center">

# :zap: v6beam

**High-throughput, dual-stack IPv6/IPv4 encrypted peer-to-peer file transfer & directory sync**

[![Version](https://img.shields.io/badge/version-v0.3.0-blue?style=flat-square&logo=semver&logoColor=white)](#)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![Transport](https://img.shields.io/badge/Transport-TCP--TLS%201.3%20%7C%20QUIC-6f42c1?style=flat-square&logo=cloudflare&logoColor=white)](#features)
[![Crypto](https://img.shields.io/badge/Crypto-Ed25519%20mTLS%20%2B%20AEAD-2ea44f?style=flat-square&logo=letsencrypt&logoColor=white)](#security)
[![License](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)](LICENSE)

*Single static binary &bull; Zero SSH dependency &bull; Dual-layer encryption &bull; Resumable chunked transfer &bull; Auto IPv6-to-IPv4 failover*

[Features](#features) &bull; [Architecture](#architecture) &bull; [Quick Start](#quick-start) &bull; [CLI Reference](#cli-reference) &bull; [Security](#security) &bull; [Tuning](#tuning)

</div>

---

## :bulb: Why v6beam?

Transferring large datasets over high-latency WAN links often runs into three bottlenecks: single-stream SSH/SCP throughput collapse, brittle tunnel/proxy hops, and exposed management ports.

`v6beam` solves this with a purpose-built, single-binary data plane designed for direct dual-stack IPv6/IPv4 high-port links (default `[::]:51443`):

| Capability | Traditional `scp` / `rsync` over SSH | `v6beam` |
|---|---|---|
| :globe_with_meridians: **Network Path** | Typically single TCP stream on port 22 | Dual-stack IPv6 primary with automatic IPv4 failover (`--fallback-addr`) |
| :rocket: **High-BDP Throughput** | Limited by single SSH channel window | Parallel persistent TLS 1.3 pool + full-duplex chunk pipelining, or QUIC |
| :shield: **Authentication** | Coupled to OS user accounts / `sshd` | Isolated Ed25519 mTLS 1.3 + pinned CA + per-chunk AEAD (zero SSH) |
| :performing_arts: **Port & Probe Hygiene** | Static well-known port | Optional HMAC deterministic port hopping (`--port-hop`) & QUIC SPA (`--stealth`) |
| :arrows_counterclockwise: **Fault Recovery** | Manual re-run or whole-file retry | Per-chunk SHA-256 resume ledger + full-file SHA-256 + atomic commit |
| :file_folder: **Remote Listing & Sync** | Requires shell / SFTP subsystem | Native authenticated `list` and incremental `sync` over one warm pool |

---

<a id="features"></a>
## :sparkles: Core Features

### :globe_with_meridians: Dual-Stack IPv6/IPv4 with Automatic Failover
- Listens on dual-stack `[::]:51443` by default without touching SSH or system daemons.
- Every client command accepts `--addr` (primary, e.g. IPv6) plus comma-separated `--fallback-addr` (e.g. direct IPv4 or secondary endpoint).
- Probes each candidate with a bounded `--dial-timeout` (default `5s`) and automatically fails over if the primary route is unreachable, reusing the warm probe stream with zero wasted handshake.

### :rocket: Dual Switchable Transport Engines
- **`--transport tcp-tls` (Default for client)**: Maintains a warm `PooledSession` of `N` parallel persistent TLS 1.3 connections with full-duplex chunk pipelining (`--pipeline 4`), TLS session resumption, `TCP_NODELAY`, 8 MiB socket buffers, and Linux `bbr` congestion control when available.
- **`--transport quic`**: Multiplexes `N` concurrent bidirectional streams over a single QUIC (UDP + TLS 1.3) connection with large flow-control windows (8-32 MiB stream / 16-64 MiB connection) and optional zero-overhead Single Packet Authorization (`--stealth`).
- The server supports `--transport both` (default), serving TCP-TLS and QUIC simultaneously on the same port.

### :lock: Dual-Layer Defense-in-Depth Security
- **Layer 1 -- Transport (mTLS 1.3 + Ed25519)**: Strict TLS 1.3 with `RequireAndVerifyClientCert`, private Ed25519 CA (`v6beam-ca`), and pinned ALPN (`v6beam/1`). Unauthenticated peers are rejected at the TLS handshake before any application bytes are parsed.
- **Layer 2 -- Payload (HKDF-SHA256 + AEAD)**: Each transfer derives a unique 32-byte session subkey from a 32-byte pre-shared key (`payload.psk`) and a fresh 16-byte salt. Every chunk is encrypted with `--cipher aes-gcm` (AES-256-GCM) or `--cipher chacha20` (ChaCha20-Poly1305), using a unique per-chunk nonce and Additional Authenticated Data (AAD) binding `(transfer_id, chunk_index, raw_len, flags)`.

### :performing_arts: Deterministic Port Hopping & QUIC SPA Stealth
- **`--port-hop`**: Both peers independently derive the active port from `HMAC-SHA256(psk, "v6beam-porthop-v1" || time_slot)` within `[hop-base, hop-base + hop-span)` (defaults: `51000..54999`, rotating every `600s`). The server smoothly maintains `(previous, current, pre-opened next)` listeners to tolerate clock skew and mid-window handoffs.
- **`--stealth` (QUIC)**: Enables Single Packet Authorization (SPA). Unauthorized UDP packets are silently dropped before reaching the QUIC handshake stack.

### :arrows_counterclockwise: Zero-SSH Directory Sync, Batch & Symmetric Push
- **`list` & `sync`**: Lists remote files natively over mTLS (`OpListFiles`, automatically skipping dotfiles and `.v6beam.*` partials) and incrementally pulls missing or changed files over a single warm connection pool. Supports `--recursive`, `--suffixes`, and `--always-refresh`.
- **`push` & `push-batch`**: Symmetric resumable uploads with server-side chunk bounds verification, idle upload cleanup, full-file SHA-256 verification, and atomic rename. **Read-only by default**; the server rejects all uploads unless explicitly started with `--allow-push`.

### :white_check_mark: Chunked Resume & Atomic Commit
- Transfers write to `<dest>.v6beam.part` and track verified chunk hashes in `<dest>.v6beam.state.json`.
- Interrupted transfers resume from the exact set of verified chunks without re-downloading or re-uploading completed data.
- Only after every chunk passes per-chunk verification **and** the assembled file matches the manifest's full-file SHA-256 is `.v6beam.part` atomically renamed to `<dest>`.

---

<a id="architecture"></a>
## :compass: Architecture Overview

```mermaid
flowchart LR
    subgraph Client["Client (pull / sync / push / list)"]
        C1["Candidate Builder\n(--addr + --fallback-addr + --port-hop)"]
        C2["Warm PooledSession\n(N parallel streams x P pipeline)"]
        C3["Payload Codec\n(Optional zstd + HKDF-SHA256 AEAD)"]
        C1 --> C2 --> C3
    end

    subgraph Wire["Direct Dual-Stack Network (IPv6 primary / IPv4 fallback)"]
        W1["TLS 1.3 mTLS (Ed25519, ALPN: v6beam/1)\nTCP-TLS 1.3  |  QUIC (+ optional SPA)"]
    end

    subgraph Server["Server (serve --root /srv/data)"]
        S1["Dual-Stack Listener\n([::]:51443 or Port-Hop Window)"]
        S2["Path Sandbox & Read-Only Gate\n(Blocks '..' traversal; --allow-push opt-in)"]
        S3["Chunked Engine & Atomic Commit\n(.v6beam.part + .v6beam.state.json -> final)"]
        S1 --> S2 --> S3
    end

    C3 <==>|"Framed Control + AEAD Chunks"| W1 <==>|"Per-Chunk & Full-File SHA-256"| S1
```

> [!NOTE]
> For exact binary frame layouts, opcode definitions (`OpPullManifest` through `OpPushFinalize`), and the resume state machine, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

<a id="quick-start"></a>
## :rocket: Quick Start

### :one: Build from Source

Requires **Go 1.26+**. Produces a completely self-contained static binary with zero runtime dependencies.

```bash
# Build for the current platform -> ./dist/v6beam
make build

# Cross-compile static binaries (linux/amd64, linux/arm64, darwin/arm64)
make cross
```

### :two: Generate mTLS Certificates & Payload PSK

```bash
./dist/v6beam keygen \
  --out ./keys \
  --hosts "::1,127.0.0.1,2001:db8::1,203.0.113.10"
```

This creates the following key bundle in `./keys`:

| File | Mode | Deploy To | Purpose |
|---|---|---|---|
| `ca.crt` | `0644` | Server & Client | Private Ed25519 root CA certificate |
| `ca.key` | `0600` | Offline / Vault | Private CA signing key (not needed at runtime) |
| `server.crt` / `server.key` | `0644` / `0600` | Server only | Server TLS 1.3 identity certificate & private key |
| `client.crt` / `client.key` | `0644` / `0600` | Client only | Client mTLS 1.3 identity certificate & private key |
| `payload.psk` | `0600` | Server & Client | 32-byte pre-shared key for HKDF AEAD, port-hop, and SPA |

> [!WARNING]
> Never commit `keys/`, `*.key`, or `payload.psk` to version control. Always keep private keys and `payload.psk` restricted to mode `0600`.

### :three: Start the Server

```bash
./dist/v6beam serve \
  --listen "[::]:51443" \
  --root /srv/data \
  --keys ./keys \
  --transport both \
  --port-hop
```

> [!IMPORTANT]
> The server starts in **read-only mode** by default. Add `--allow-push` only if authenticated clients are permitted to upload files into `--root`.

### :four: Incremental Directory Sync (Zero SSH, Auto IPv4 Failover)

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

### :five: Other Common Operations

```bash
# 1. Single file pull (with zstd enabled by default and automatic resume)
./dist/v6beam pull \
  --addr "[2001:db8::1]:51443" \
  --fallback-addr "203.0.113.10:51443" \
  --remote archive.tar.zst \
  --out ./archive.tar.zst \
  --keys ./keys

# 2. Batch pull multiple files over one warm connection pool
./dist/v6beam pull-batch \
  --addr "[2001:db8::1]:51443" \
  --remotes "part1.zst,part2.zst,manifest.json" \
  --out-dir ./incoming \
  --keys ./keys \
  --json

# 3. Remote directory listing (JSON output for automation/scripts)
./dist/v6beam list \
  --addr "[2001:db8::1]:51443" \
  --remote-dir exports \
  --recursive \
  --suffixes ".zst,.json" \
  --keys ./keys \
  --json

# 4. Resumable single file push (requires server --allow-push)
./dist/v6beam push \
  --addr "[2001:db8::1]:51443" \
  --file ./bundle.zst \
  --remote incoming/bundle.zst \
  --keys ./keys

# 5. Batch push multiple files over one warm connection pool
./dist/v6beam push-batch \
  --addr "[2001:db8::1]:51443" \
  --files "./a.zst,./b.zst" \
  --remote-dir incoming \
  --keys ./keys
```

---

<a id="cli-reference"></a>
## :gear: CLI Reference

### Subcommands Overview

| Command | Direction | Description |
|---|---|---|
| `keygen` | Local | Generate Ed25519 CA, server/client mTLS certs, and 32-byte `payload.psk` |
| `serve` | Server | Start dual-stack QUIC and/or TCP-TLS 1.3 file server |
| `pull` | Server -> Client | Download a single file with chunked resume and SHA-256 verification |
| `pull-batch` | Server -> Client | Download a comma-separated list of files over one warm session pool |
| `list` | Server -> Client | List remote files under `--remote-dir` over mTLS (no SSH) |
| `sync` | Server -> Client | List remote files and incrementally pull missing/changed files |
| `push` | Client -> Server | Upload a single file with chunked resume (requires server `--allow-push`) |
| `push-batch` | Client -> Server | Upload multiple local files over one warm session pool |
| `version` | Local | Print binary version (`v6beam 0.3.0`) |

### Key Flags Explained

#### Server Flags (`serve`)

| Flag | Default | Description |
|---|---|---|
| `--listen` | `[::]:51443` | Dual-stack listen address (`host:port`) |
| `--root` | `.` | Root directory sandbox; all client paths are strictly confined inside this directory |
| `--keys` | `./keys` | Directory containing `ca.crt`, `server.crt`, `server.key`, `payload.psk` |
| `--transport` | `both` | Enabled transport engines: `both`, `tcp-tls`, or `quic` |
| `--allow-push` | `false` | Opt-in switch to allow authenticated clients to upload files |
| `--port-hop` | `false` | Enable HMAC-SHA256 deterministic time-window port hopping |
| `--hop-base` | `51000` | Base port for port-hopping range |
| `--hop-span` | `4000` | Port-hopping span (`51000..54999` by default) |
| `--hop-interval` | `600` | Port rotation interval in seconds (10 minutes) |
| `--stealth` | `false` | Enable QUIC Single Packet Authorization (SPA) first-packet filter |

#### Client Flags (`pull`, `pull-batch`, `sync`, `push`, `push-batch`, `list`)

| Flag | Default | Description |
|---|---|---|
| `--addr` | `[::1]:51443` | Primary server address (typically IPv6) |
| `--fallback-addr` | `""` | Comma-separated fallback addresses (e.g. direct IPv4) tried automatically on failure |
| `--dial-timeout` | `5s` | Per-candidate dial and stream probe timeout |
| `--transport` | `tcp-tls` | Transport engine: `tcp-tls` or `quic` |
| `--streams` | `8` | Parallel streams in the warm connection pool |
| `--pipeline` | `4` | In-flight pipelined chunk requests per stream |
| `--cipher` | `aes-gcm` | Payload AEAD cipher: `aes-gcm` (AES-256-GCM) or `chacha20` (ChaCha20-Poly1305) |
| `--chunk-size` | `4 MiB` (`pull`/`push`)<br>`1 MiB` (`batch`/`sync`) | Chunk size in bytes (clamped to `64 KiB .. 16 MiB`) |
| `--no-zstd` | `false` (`pull`/`push`)<br>`true` (`batch`/`sync`) | Disable on-the-fly zstd chunk compression (recommended for already-compressed `.zst`/`.gz` archives) |
| `--zstd-level` | `2` | zstd compression level (`1`=fastest, `2`=balanced, `3`=better ratio) |
| `--server-name` | `v6beam-server` | Expected TLS SNI / certificate SAN name |
| `--suffixes` | `""` | (`list`/`sync`) Comma-separated filename suffixes to include (e.g. `.zst,.json`) |
| `--always-refresh` | `""` | (`sync`) Comma-separated filenames to always re-pull even when size matches |
| `--recursive` | `false` | (`list`/`sync`) Recurse into subdirectories |
| `--json` | `false` | Emit structured JSON output for scripting and monitoring |

---

<a id="security"></a>
## :shield: Security Model Explained

`v6beam` separates **transport authentication** from **payload confidentiality and integrity** so that even a compromised transport layer cannot forge, reorder, or inspect file chunks:

1. **Mandatory mTLS 1.3 (`Ed25519`)**
   - TLS 1.2 and older are disabled (`MinVersion: tls.VersionTLS13`).
   - Both client and server authenticate against the same private CA (`ca.crt`), with ALPN pinned to `v6beam/1`.
2. **Per-Transfer Key Derivation & Per-Chunk AEAD**
   - Every file transfer generates a fresh 16-byte `transfer_id` and 16-byte `salt`.
   - Subkeys are derived via `HKDF-SHA256(psk, salt, info)` with cipher-specific domain separation (`"v6beam-chunk-aesgcm-v2"` or `"v6beam-chunk-aead-v1"`).
   - Each chunk uses a deterministic unique 12-byte nonce `salt[0:8] || uint32_be(chunk_index)` and authenticates `(transfer_id || chunk_index || raw_len || flags)` via AEAD AAD, preventing chunk reordering, truncation, cipher downgrade, or cross-transfer replay.
3. **Strict Path Sandboxing & Upload Bounds**
   - All relative paths are checked for `..` segments before cleaning and verified to remain inside `--root` (server) or `--out-dir` (client).
   - Server-side `push` validates chunk count, chunk index bounds, byte offsets, and automatically reaps idle partial upload file descriptors after 10 minutes.
4. **Zero-Trace Anonymity Audit**
   - Running `make audit` executes `scripts/anonymity_audit.sh` across tracked files and git commit metadata to ensure pure ASCII hygiene and prevent accidental leakage of private RFC 1918 IP addresses or sensitive strings.

---

<a id="tuning"></a>
## :chart_with_upwards_trend: Performance Tuning

> [!TIP]
> **Choosing `--cipher`**:
> - Use `--cipher aes-gcm` (default) on x86_64 or ARMv8 CPUs with hardware AES-NI / ARMv8 Crypto extensions.
> - Use `--cipher chacha20` on CPUs without AES hardware acceleration or when lower per-packet overhead is observed on your link.

> [!TIP]
> **Compressing vs. Already-Compressed Data**:
> - For raw logs, JSON, or CSV, keep zstd enabled (`--no-zstd=false`). `v6beam` automatically skips storing the compressed form for any individual chunk that does not shrink.
> - For pre-compressed archives (`.zst`, `.gz`, `.xz`, `.mp4`), use `--no-zstd=true` (already the default for `sync`, `pull-batch`, and `push-batch`) to save CPU cycles.

> [!TIP]
> **High-Latency WAN Links (Linux)**:
> - Enable `tcp_bbr` and `fq` qdisc on Linux hosts (`net.core.default_qdisc=fq`, `net.ipv4.tcp_congestion_control=bbr`) and raise socket buffer caps (`net.core.rmem_max`, `net.core.wmem_max` >= 16-32 MiB).
> - Start with `--transport tcp-tls --streams 8 --pipeline 4` for high-BDP paths; try `--transport quic` if UDP is unthrottled on your route.

---

## :hammer_and_wrench: Project Layout & Testing

```text
v6beam/
|-- cmd/v6beam/              # CLI entry point, failover dialer, subcommands, CLI tests
|-- internal/
|   |-- crypto/              # Ed25519 CA/mTLS loader, HKDF-SHA256, AES-GCM & ChaCha20 AEAD
|   |-- protocol/            # Big-endian control & chunk wire framing
|   |-- transfer/            # Chunked Pull/Push/List/Sync engine, pipeline & resume state
|   `-- transport/           # TCP-TLS 1.3 pool, QUIC, SPA stealth filter, port hopping
|-- docs/ARCHITECTURE.md     # Protocol framing, crypto specs & state machine
|-- scripts/anonymity_audit.sh
|-- Makefile
`-- LICENSE
```

Run the full race-detector test suite and hygiene audit before committing or releasing:

```bash
# Run all unit & integration tests with Go race detector
make test

# Run anonymity & open-source hygiene audit
make audit
```

---

## :page_facing_up: License

Released under the [MIT License](LICENSE).

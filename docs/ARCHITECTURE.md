# :compass: v6beam Architecture

This document describes the threat model, dual-layer cryptographic design, transport engines, binary wire protocol, and resumable state machine of `v6beam`.

---

## :shield: 1. Threat Model & Dual-Layer Security

`v6beam` separates **transport authentication** from **payload integrity and confidentiality**:

1. **Transport Layer (mTLS 1.3 + Ed25519)**
   - Both `quic` and `tcp-tls` require TLS 1.3 (`MinVersion: tls.VersionTLS13`) and `tls.RequireAndVerifyClientCert`.
   - Certificates use Ed25519 keys signed by a dedicated private CA (`v6beam-ca`).
   - ALPN is pinned to `v6beam/1`. Unauthorized peers fail during the TLS handshake before any application framing is parsed.
   - Optional `--stealth` enables Single Packet Authorization (SPA) on QUIC, silently dropping unauthorized UDP packets before they reach the QUIC stack.
   - Optional `--port-hop` derives deterministic `(current, previous, pre-opened next)` ports via `HMAC-SHA256(psk, "v6beam-porthop-v1" || slot)`.

2. **Payload Layer (HKDF-SHA256 + AES-256-GCM / ChaCha20-Poly1305)**
   - Each transfer generates a fresh 16-byte `transfer_id` and 16-byte `salt`.
   - Domain-separated 32-byte session subkeys are derived via `HKDF-SHA256(psk, salt, info)`:
     - `"v6beam-chunk-aesgcm-v2"` for AES-256-GCM
     - `"v6beam-chunk-aead-v1"` for ChaCha20-Poly1305
   - Each chunk uses a unique 12-byte nonce `salt[0:8] || uint32_be(chunk_index)` and binds `(transfer_id || chunk_index || raw_len || flags)` as Additional Authenticated Data (AAD), preventing chunk reordering, truncation, cipher downgrade, or cross-transfer replay.

---

## :rocket: 2. Transport Engines & Dual-Stack Failover

| Engine | Socket | Multiplexing | Congestion / Flow Control |
|---|---|---|---|
| `tcp-tls` | dual-stack `tcp` | Warm `PooledSession` of `N` persistent TLS 1.3 connections + `--pipeline` full-duplex requests | `TCP_NODELAY`, 8 MiB socket buffers, Linux `bbr` (graceful fallback), 45s idle eviction |
| `quic` | dual-stack `udp` | Single QUIC connection, `N` concurrent bidirectional streams | QUIC loss recovery + 8-32 MiB stream / 16-64 MiB connection receive windows |

Client commands expand `--addr` and optional comma-separated `--fallback-addr` (plus port-hop slots when enabled) into an ordered candidate list and probe each candidate with a bounded `--dial-timeout` (default `5s`), automatically failing over from IPv6 to IPv4 without external proxy relays. The successful probe stream is returned directly to `PooledSession` (`PutWarm`) so no handshake is wasted.

---

## :satellite: 3. Wire Protocol

All multi-byte integers are **big-endian**:

### Control Frames
`[1B op][4B length][JSON payload]`

| Opcode | Name | Direction | Purpose |
|---:|---|---|---|
| `10` | `OpPullManifest` | Client <-> Server | Negotiate download metadata (`file_size`, `chunk_size`, `num_chunks`, `file_sha256`, `transfer_id`, `salt`) |
| `11` | `OpPushManifest` | Client <-> Server | Negotiate upload metadata and return server `have_chunks` for resume (rejected unless `--allow-push`) |
| `12` | `OpRequestChunk` | Client -> Server | Pipelined chunk pull request |
| `14` | `OpChunkAck` | Server -> Client | Per-chunk verification acknowledgement for push |
| `15` | `OpListFiles` | Client <-> Server | Authenticated remote directory listing (`path`, `size`, `mod_time_unix`), excluding hidden files and `.v6beam.*` partials |
| `16` | `OpPushChunk` | Client -> Server | JSON `PushChunkHeader` immediately followed by `OpChunkData` |
| `17` | `OpPushFinalize` | Client <-> Server | Trigger server full-file SHA-256 verification and atomic rename |

### Chunk Data Frame (`OpChunkData = 13`)
`[1B op=13][4B chunk_index][4B raw_len][1B flags][32B plain_sha256][4B ct_len][ciphertext]`

- `flags & 0x01`: `zstd` compression applied (skipped automatically per chunk if incompressible).
- `flags & 0x02`: AES-256-GCM cipher selected (cleared for ChaCha20-Poly1305).

---

## :arrows_counterclockwise: 4. Chunked Resume, Pipeline Safety & Atomic Commit

```mermaid
sequenceDiagram
    participant C as Client (Pull / Push)
    participant S as Server (Root Sandbox)

    C->>S: OpPullManifest / OpPushManifest (mTLS 1.3)
    S-->>C: Manifest (transfer_id, salt, num_chunks, file_sha256, have_chunks)
    Note over C,S: Load .v6beam.state.json and skip already-verified chunks
    par N Worker Streams x P Pipelined Chunks
        C->>S: OpRequestChunk / OpPushChunk + OpChunkData (AEAD)
        S-->>C: OpChunkData / OpChunkAck (SHA-256 verified)
    end
    Note over C,S: Verify full-file SHA-256 against manifest
    Note over C,S: Atomic rename .v6beam.part -> destination & delete .v6beam.state.json
```

1. Both `Pull` and `Push` track verified chunk hashes in `<dest>.v6beam.state.json` alongside `<dest>.v6beam.part`.
2. Worker goroutines run full-duplex pipelined reader/writer loops with `discardOnce` teardown and context cancellation watchers so interrupted streams are immediately discarded rather than deadlocking or poisoning `PooledSession`.
3. Server-side `Push` enforces strict chunk bounds (`NumChunks == expectedChunks`, `ChunkIndex < NumChunks`, `offset + len(plain) <= FileSize`) and reaps idle partial upload file descriptors after 10 minutes (`pushIdleTTL`).
4. Upon completion of all chunks, full-file SHA-256 is verified against the manifest before atomically renaming `<dest>.v6beam.part` to `<dest>` and removing `<dest>.v6beam.state.json`.

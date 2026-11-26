# v6beam Architecture

## 1. Threat Model & Dual-Layer Security

`v6beam` separates transport authentication from payload integrity and confidentiality:

1. **Transport Layer (mTLS 1.3 + Ed25519)**
   - Both `quic` and `tcp-tls` require TLS 1.3 (`MinVersion: tls.VersionTLS13`) and `tls.RequireAndVerifyClientCert`.
   - Certificates use Ed25519 keys signed by a dedicated private CA (`v6beam-ca`).
   - ALPN is pinned to `v6beam/1`. Unauthorized peers fail during the TLS handshake before any application framing is parsed.
   - Client TLS configs enable `ClientSessionCache` for fast TLS 1.3 session resumption across parallel sockets.

2. **Payload Layer (HKDF-SHA256 + AES-256-GCM / ChaCha20-Poly1305)**
   - Each transfer generates a fresh 16-byte `transfer_id` and 16-byte `salt`.
   - A 32-byte session subkey is derived via `HKDF-SHA256(psk, salt, "v6beam-chunk-aead-v1")`.
   - Each chunk uses a unique 12-byte nonce `salt[0:8] || uint32_be(chunk_index)` and binds `(transfer_id || chunk_index || raw_len || flags)` as Additional Authenticated Data (AAD), preventing chunk reordering, truncation, or cross-transfer replay.
   - Cipher selection (`chacha20` or `aes-gcm`) is negotiated per chunk request and encoded in `flags & 0x02` (`FlagCipherAESGCM`), so hardware AES instructions (AES-NI / ARMv8 Crypto) can be used with zero compatibility break.

3. **Optional Stealth & Port Hopping**
   - `--stealth` (QUIC/UDP): 48-byte HMAC-SHA256 Single Packet Authorization (SPA) knock (`magic || ts || nonce || hmac`) with 120s replay window; unauthenticated packets are silently dropped at the UDP socket wrapper.
   - `--port-hop`: Deterministic port derived from `HMAC-SHA256(psk, "v6beam-port-hop-v1:" || slot)` over a 600s time window (`[40000, 60000)`). The server listens on both `current` and `previous` slots for zero-downtime boundary handover.

## 2. Transport Engines & Pipelining

| Engine | Socket | Multiplexing | Congestion / Flow Control |
|---|---|---|---|
| `tcp-tls` | `tcp` (dual-stack IPv6/IPv4) | Warm pool of `N` persistent TLS 1.3 connections (`PooledSession`) | `TCP_NODELAY`, 16 MiB socket buffers, requests Linux `bbr` (falls back to kernel default) |
| `quic` | `udp` (dual-stack IPv6/IPv4) | Single QUIC connection, `N` concurrent bidirectional streams | QUIC loss recovery + 8-32 MiB stream / 16-64 MiB connection receive windows |

- **Full-Duplex Stream Pipelining (`--pipeline P`)**: Within each worker stream, an asynchronous writer goroutine sends up to `P` `OpRequestChunk` frames ahead of the reader goroutine. On a 165 ms RTT trans-Pacific path, keeping `P=4` chunks in flight per stream prevents TCP cwnd idle decay between chunks.
- **Warm Pool Reuse (`pull-batch`)**: Instead of opening and closing TCP+TLS sockets for every file, `PooledSession` returns clean idle streams to the pool (`ReleaseStream`) and discards broken streams (`DiscardStream`), allowing subsequent files in a batch to immediately reuse established BBR-paced connections.

## 3. Wire Protocol

All frames are big-endian:

- **Control Frames (`OpPullManifest`, `OpRequestChunk`, `OpPushManifest`, `OpError`)**:
  `[1B op][4B length][JSON payload]`
- **Chunk Data Frame (`OpChunkData`)**:
  `[1B op=13][4B chunk_index][4B raw_len][1B flags][32B plain_sha256][4B ct_len][ciphertext]`
  - `flags & 0x01` (`FlagCompressed`): `zstd` compression applied. If `zstd` does not shrink the chunk, the raw plaintext is encrypted directly.
  - `flags & 0x02` (`FlagCipherAESGCM`): Chunk encrypted with AES-256-GCM; when unset, ChaCha20-Poly1305 is used.

## 4. Chunked Resume & Atomic Commit

1. Client fetches `ManifestResp` containing `file_size`, `chunk_size`, `num_chunks`, `file_sha256`, `transfer_id`, and `salt`.
2. Client loads `<out>.v6beam.state.json` if it matches `(file_size, chunk_size, num_chunks, file_sha256)` and `<out>.v6beam.part` exists.
3. Already-verified chunk indices are skipped; remaining indices are dispatched across `N` worker streams with pipeline depth `P`.
4. Each worker decrypts (AEAD tag check), decompresses (if flagged), verifies plaintext SHA-256 against the frame header, writes at `offset = chunk_index * chunk_size` via `WriteAt`, and checkpoints state atomically.
5. Once all chunks complete, the client computes full-file SHA-256 over `<out>.v6beam.part`, verifies it against `ManifestResp.FileSHA256`, atomically renames `<out>.v6beam.part` to `<out>`, and removes `<out>.v6beam.state.json`.

# v6beam Architecture

## 1. Threat Model & Dual-Layer Security

`v6beam` separates transport authentication from payload integrity and confidentiality:

1. **Transport Layer (mTLS 1.3 + Ed25519)**
   - Both `quic` and `tcp-tls` require TLS 1.3 (`MinVersion: tls.VersionTLS13`) and `tls.RequireAndVerifyClientCert`.
   - Certificates use Ed25519 keys signed by a dedicated private CA (`v6beam-ca`).
   - ALPN is pinned to `v6beam/1`. Unauthorized peers fail during the TLS handshake before any application framing is parsed.

2. **Payload Layer (HKDF-SHA256 + ChaCha20-Poly1305)**
   - Each transfer generates a fresh 16-byte `transfer_id` and 16-byte `salt`.
   - A 32-byte session subkey is derived via `HKDF-SHA256(psk, salt, "v6beam-chunk-aead-v1")`.
   - Each chunk uses a unique 12-byte nonce `salt[0:8] || uint32_be(chunk_index)` and binds `(transfer_id || chunk_index || raw_len || flags)` as Additional Authenticated Data (AAD), preventing chunk reordering, truncation, or cross-transfer replay.

## 2. Transport Engines

| Engine | Socket | Multiplexing | Congestion / Flow Control |
|---|---|---|---|
| `quic` | `udp6` | Single QUIC connection, `N` concurrent bidirectional streams | QUIC loss recovery + 8-32 MiB stream / 16-64 MiB connection receive windows |
| `tcp-tls` | `tcp6` | Pool of `N` persistent TLS 1.3 connections | `TCP_NODELAY`, 8 MiB socket buffers, requests Linux `bbr` (falls back to kernel default) |

Server mode `--transport both` binds `udp6` and `tcp6` simultaneously on the same high port (default `[::]:51443`), allowing clients to select or benchmark either engine without server restarts.

## 3. Wire Protocol

All frames are big-endian:

- **Control Frames (`OpPullManifest`, `OpRequestChunk`, `OpPushManifest`, `OpError`)**:
  `[1B op][4B length][JSON payload]`
- **Chunk Data Frame (`OpChunkData`)**:
  `[1B op=13][4B chunk_index][4B raw_len][1B flags][32B plain_sha256][4B ct_len][ciphertext]`
  - `flags & 0x01`: `zstd` compression applied. If `zstd` does not shrink the chunk, the raw plaintext is encrypted directly with `flags = 0`.

## 4. Chunked Resume & Atomic Commit

1. Client fetches `ManifestResp` containing `file_size`, `chunk_size`, `num_chunks`, `file_sha256`, `transfer_id`, and `salt`.
2. Client loads `<out>.v6beam.state.json` if it matches `(file_size, chunk_size, num_chunks, file_sha256)` and `<out>.v6beam.part` exists.
3. Already-verified chunk indices are skipped; remaining indices are dispatched across `N` worker streams.
4. Each worker decrypts (AEAD tag check), decompresses (if flagged), verifies plaintext SHA-256 against the frame header, writes at `offset = chunk_index * chunk_size` via `WriteAt`, and checkpoints state atomically.
5. Once all chunks complete, the client computes full-file SHA-256 over `<out>.v6beam.part`, verifies it against `ManifestResp.FileSHA256`, atomically renames `<out>.v6beam.part` to `<out>`, and removes `<out>.v6beam.state.json`.

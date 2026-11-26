package crypto

import (
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	FlagCompressed byte = 1 << 0
)

// ChunkCodec performs zstd compression and ChaCha20-Poly1305 AEAD encryption per chunk.
type ChunkCodec struct {
	aead cipher.AEAD
	salt []byte
	enc  *zstd.Encoder
	dec  *zstd.Decoder
}

// NewChunkCodec derives a per-session ChaCha20-Poly1305 key using HKDF-SHA256.
func NewChunkCodec(psk []byte, salt []byte, zstdLevel int) (*ChunkCodec, error) {
	if len(psk) != 32 {
		return nil, fmt.Errorf("invalid psk length: %d", len(psk))
	}
	if len(salt) != 16 {
		return nil, fmt.Errorf("invalid salt length: %d", len(salt))
	}
	r := hkdf.New(sha256.New, psk, salt, []byte("v6beam-chunk-aead-v1"))
	subkey := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(r, subkey); err != nil {
		return nil, fmt.Errorf("hkdf derive: %w", err)
	}
	aead, err := chacha20poly1305.New(subkey)
	if err != nil {
		return nil, fmt.Errorf("chacha20poly1305 init: %w", err)
	}

	lvl := zstd.SpeedDefault
	switch {
	case zstdLevel <= 1:
		lvl = zstd.SpeedFastest
	case zstdLevel == 2:
		lvl = zstd.SpeedDefault
	case zstdLevel >= 3:
		lvl = zstd.SpeedBetterCompression
	}
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(lvl), zstd.WithEncoderConcurrency(1))
	if err != nil {
		return nil, fmt.Errorf("zstd encoder: %w", err)
	}
	dec, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1))
	if err != nil {
		enc.Close()
		return nil, fmt.Errorf("zstd decoder: %w", err)
	}
	saltCopy := append([]byte(nil), salt...)
	return &ChunkCodec{
		aead: aead,
		salt: saltCopy,
		enc:  enc,
		dec:  dec,
	}, nil
}

func (c *ChunkCodec) Close() {
	if c.enc != nil {
		c.enc.Close()
	}
	if c.dec != nil {
		c.dec.Close()
	}
}

func (c *ChunkCodec) makeNonce(chunkIndex uint32) []byte {
	nonce := make([]byte, chacha20poly1305.NonceSize)
	copy(nonce[:8], c.salt[:8])
	binary.BigEndian.PutUint32(nonce[8:12], chunkIndex)
	return nonce
}

func makeAAD(transferID [16]byte, chunkIndex uint32, rawLen uint32, flags byte) []byte {
	aad := make([]byte, 16+4+4+1)
	copy(aad[:16], transferID[:])
	binary.BigEndian.PutUint32(aad[16:20], chunkIndex)
	binary.BigEndian.PutUint32(aad[20:24], rawLen)
	aad[24] = flags
	return aad
}

// Seal optionally zstd-compresses plain and encrypts with ChaCha20-Poly1305.
// If compression does not reduce size, raw bytes are encrypted directly with flags=0.
func (c *ChunkCodec) Seal(transferID [16]byte, chunkIndex uint32, plain []byte, enableZstd bool) (ciphertext []byte, flags byte, err error) {
	payload := plain
	if enableZstd && len(plain) > 64 {
		comp := c.enc.EncodeAll(plain, make([]byte, 0, len(plain)))
		if len(comp) < len(plain) {
			payload = comp
			flags |= FlagCompressed
		}
	}
	nonce := c.makeNonce(chunkIndex)
	aad := makeAAD(transferID, chunkIndex, uint32(len(plain)), flags)
	ct := c.aead.Seal(nil, nonce, payload, aad)
	return ct, flags, nil
}

// Open decrypts with ChaCha20-Poly1305 and decompresses if FlagCompressed is set.
func (c *ChunkCodec) Open(transferID [16]byte, chunkIndex uint32, rawLen uint32, flags byte, ciphertext []byte) ([]byte, error) {
	nonce := c.makeNonce(chunkIndex)
	aad := makeAAD(transferID, chunkIndex, rawLen, flags)
	payload, err := c.aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("aead open chunk %d: %w", chunkIndex, err)
	}
	if flags&FlagCompressed != 0 {
		plain, err := c.dec.DecodeAll(payload, make([]byte, 0, rawLen))
		if err != nil {
			return nil, fmt.Errorf("zstd decode chunk %d: %w", chunkIndex, err)
		}
		if uint32(len(plain)) != rawLen {
			return nil, fmt.Errorf("chunk %d decoded length mismatch: got %d want %d", chunkIndex, len(plain), rawLen)
		}
		return plain, nil
	}
	if uint32(len(payload)) != rawLen {
		return nil, fmt.Errorf("chunk %d raw length mismatch: got %d want %d", chunkIndex, len(payload), rawLen)
	}
	return payload, nil
}

package crypto

import (
	"bytes"
	"crypto/rand"
	"path/filepath"
	"testing"
)

func TestKeygenAndTLSLoad(t *testing.T) {
	dir := t.TempDir()
	if err := GenerateKeyBundle(dir, "::1,localhost"); err != nil {
		t.Fatalf("GenerateKeyBundle: %v", err)
	}
	psk, err := LoadPSK(filepath.Join(dir, "payload.psk"))
	if err != nil {
		t.Fatalf("LoadPSK: %v", err)
	}
	if len(psk) != 32 {
		t.Fatalf("expected 32-byte PSK, got %d", len(psk))
	}
	if _, err := LoadServerTLS(
		filepath.Join(dir, "server.crt"),
		filepath.Join(dir, "server.key"),
		filepath.Join(dir, "ca.crt"),
	); err != nil {
		t.Fatalf("LoadServerTLS: %v", err)
	}
	if _, err := LoadClientTLS(
		filepath.Join(dir, "client.crt"),
		filepath.Join(dir, "client.key"),
		filepath.Join(dir, "ca.crt"),
		"v6beam-server",
	); err != nil {
		t.Fatalf("LoadClientTLS: %v", err)
	}
}

func TestChunkCodecRoundTripAndTamper(t *testing.T) {
	psk := make([]byte, 32)
	salt := make([]byte, 16)
	var tid [16]byte
	_, _ = rand.Read(psk)
	_, _ = rand.Read(salt)
	_, _ = rand.Read(tid[:])

	codec, err := NewChunkCodec(psk, salt, 2)
	if err != nil {
		t.Fatalf("NewChunkCodec: %v", err)
	}
	defer codec.Close()

	// Compressible payload
	plain := bytes.Repeat([]byte("v6beam-compressible-block-0123456789"), 2000)
	ct, flags, err := codec.Seal(tid, 7, plain, true)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if flags&FlagCompressed == 0 {
		t.Fatalf("expected FlagCompressed for repetitive data")
	}
	got, err := codec.Open(tid, 7, uint32(len(plain)), flags, ct)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("plaintext mismatch after roundtrip")
	}

	// Wrong chunk index must fail AAD check
	if _, err := codec.Open(tid, 8, uint32(len(plain)), flags, ct); err == nil {
		t.Fatalf("expected AEAD failure on wrong chunk index")
	}

	// Bit flip in ciphertext must fail AEAD check
	bad := append([]byte(nil), ct...)
	bad[len(bad)/2] ^= 0xFF
	if _, err := codec.Open(tid, 7, uint32(len(plain)), flags, bad); err == nil {
		t.Fatalf("expected AEAD failure on tampered ciphertext")
	}

	// Incompressible random payload should skip compression flag
	rnd := make([]byte, 64*1024)
	_, _ = rand.Read(rnd)
	ct2, flags2, err := codec.Seal(tid, 1, rnd, true)
	if err != nil {
		t.Fatalf("Seal random: %v", err)
	}
	if flags2&FlagCompressed != 0 {
		t.Fatalf("expected incompressible random data to skip zstd flag")
	}
	got2, err := codec.Open(tid, 1, uint32(len(rnd)), flags2, ct2)
	if err != nil || !bytes.Equal(got2, rnd) {
		t.Fatalf("random roundtrip failed: %v", err)
	}
}

func TestAESGCMCodecRoundTripAndMismatch(t *testing.T) {
	psk := make([]byte, 32)
	salt := make([]byte, 16)
	var tid [16]byte
	_, _ = rand.Read(psk)
	_, _ = rand.Read(salt)
	_, _ = rand.Read(tid[:])

	codec, err := NewChunkCodecWithCipher(psk, salt, 2, CipherAESGCM)
	if err != nil {
		t.Fatalf("NewChunkCodecWithCipher aes-gcm: %v", err)
	}
	defer codec.Close()

	plain := make([]byte, 128*1024)
	_, _ = rand.Read(plain)
	ct, flags, err := codec.Seal(tid, 3, plain, false)
	if err != nil {
		t.Fatalf("Seal aes-gcm: %v", err)
	}
	if flags&FlagCipherAESGCM == 0 {
		t.Fatalf("expected FlagCipherAESGCM to be set")
	}
	got, err := codec.Open(tid, 3, uint32(len(plain)), flags, ct)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("Open aes-gcm failed: %v", err)
	}

	// Opening with wrong cipher flag must fail
	if _, err := codec.Open(tid, 3, uint32(len(plain)), flags&^FlagCipherAESGCM, ct); err == nil {
		t.Fatalf("expected error on cipher flag mismatch")
	}

	// Opening AES-GCM frame with ChaCha20 codec must also fail
	ccCodec, err := NewChunkCodecWithCipher(psk, salt, 2, CipherChaCha20)
	if err != nil {
		t.Fatalf("NewChunkCodecWithCipher chacha20: %v", err)
	}
	defer ccCodec.Close()
	if _, err := ccCodec.Open(tid, 3, uint32(len(plain)), flags, ct); err == nil {
		t.Fatalf("expected error opening aes-gcm frame with chacha20 codec")
	}
}

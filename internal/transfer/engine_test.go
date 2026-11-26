package transfer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"v6beam/internal/crypto"
	"v6beam/internal/transport"
)

func pickFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestLoopbackQUICAndTCPTLSAndResume(t *testing.T) {
	keysDir := t.TempDir()
	rootDir := t.TempDir()
	outDir := t.TempDir()

	if err := crypto.GenerateKeyBundle(keysDir, "::1,localhost"); err != nil {
		t.Fatalf("GenerateKeyBundle: %v", err)
	}
	srvTLS, err := crypto.LoadServerTLS(
		filepath.Join(keysDir, "server.crt"),
		filepath.Join(keysDir, "server.key"),
		filepath.Join(keysDir, "ca.crt"),
	)
	if err != nil {
		t.Fatalf("LoadServerTLS: %v", err)
	}
	cliTLS, err := crypto.LoadClientTLS(
		filepath.Join(keysDir, "client.crt"),
		filepath.Join(keysDir, "client.key"),
		filepath.Join(keysDir, "ca.crt"),
		"v6beam-server",
	)
	if err != nil {
		t.Fatalf("LoadClientTLS: %v", err)
	}
	psk, err := crypto.LoadPSK(filepath.Join(keysDir, "payload.psk"))
	if err != nil {
		t.Fatalf("LoadPSK: %v", err)
	}

	// Create a 1.5 MiB test file (mix of random + compressible)
	data := make([]byte, 1536*1024)
	_, _ = rand.Read(data[:1024*1024])
	copy(data[1024*1024:], bytes.Repeat([]byte("ABCDEF0123456789"), 32768))
	srcPath := filepath.Join(rootDir, "sample.bin")
	if err := os.WriteFile(srcPath, data, 0o644); err != nil {
		t.Fatalf("write sample: %v", err)
	}
	wantSum := sha256.Sum256(data)
	wantHex := hex.EncodeToString(wantSum[:])

	port := pickFreePort(t)
	addr := fmt.Sprintf("[::1]:%d", port)
	srv := NewServer(rootDir, psk, false)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() { _ = transport.ServeQUIC(ctx, addr, srvTLS.Clone(), srv.HandleStream) }()
	go func() { _ = transport.ServeTCPTLS(ctx, addr, srvTLS.Clone(), srv.HandleStream) }()
	time.Sleep(150 * time.Millisecond)

	for _, mode := range []string{transport.ModeQUIC, transport.ModeTCPTLS} {
		t.Run("pull_"+mode, func(t *testing.T) {
			sess, err := transport.Dial(ctx, mode, addr, cliTLS.Clone())
			if err != nil {
				t.Fatalf("Dial %s: %v", mode, err)
			}
			defer sess.Close()

			dest := filepath.Join(outDir, "out_"+mode+".bin")
			stats, err := Pull(ctx, PullOptions{
				Transport:  mode,
				Addr:       addr,
				RemotePath: "sample.bin",
				OutPath:    dest,
				Streams:    4,
				ChunkSize:  256 * 1024,
				ZstdLevel:  2,
				EnableZstd: true,
				PSK:        psk,
				Session:    sess,
			})
			if err != nil {
				t.Fatalf("Pull %s: %v", mode, err)
			}
			if stats.FileSHA256 != wantHex {
				t.Fatalf("sha256 mismatch: got %s want %s", stats.FileSHA256, wantHex)
			}
			if stats.ChunksTotal != 6 || stats.ChunksSent != 6 || stats.ChunksResumed != 0 {
				t.Fatalf("unexpected chunk counts: %+v", stats)
			}
		})
	}

	t.Run("resume_partial", func(t *testing.T) {
		dest := filepath.Join(outDir, "resumed.bin")
		partPath := dest + ".v6beam.part"
		metaPath := dest + ".v6beam.state.json"

		// Pre-populate first 2 chunks (512 KiB)
		part := make([]byte, len(data))
		copy(part[:512*1024], data[:512*1024])
		if err := os.WriteFile(partPath, part, 0o644); err != nil {
			t.Fatalf("write part: %v", err)
		}
		c0 := sha256.Sum256(data[:256*1024])
		c1 := sha256.Sum256(data[256*1024 : 512*1024])
		st := &ResumeState{
			TransferID: "00112233445566778899aabbccddeeff",
			FileSize:   int64(len(data)),
			ChunkSize:  256 * 1024,
			NumChunks:  6,
			FileSHA256: wantHex,
			Done: map[uint32]string{
				0: hex.EncodeToString(c0[:]),
				1: hex.EncodeToString(c1[:]),
			},
		}
		b, _ := json.Marshal(st)
		if err := os.WriteFile(metaPath, b, 0o600); err != nil {
			t.Fatalf("write state: %v", err)
		}

		sess, err := transport.Dial(ctx, transport.ModeQUIC, addr, cliTLS.Clone())
		if err != nil {
			t.Fatalf("Dial resume: %v", err)
		}
		defer sess.Close()

		stats, err := Pull(ctx, PullOptions{
			Transport:  transport.ModeQUIC,
			Addr:       addr,
			RemotePath: "sample.bin",
			OutPath:    dest,
			Streams:    2,
			ChunkSize:  256 * 1024,
			ZstdLevel:  2,
			EnableZstd: true,
			PSK:        psk,
			Session:    sess,
		})
		if err != nil {
			t.Fatalf("Pull resume: %v", err)
		}
		if stats.ChunksResumed != 2 || stats.ChunksSent != 4 {
			t.Fatalf("expected 2 resumed and 4 sent, got %+v", stats)
		}
		if stats.FileSHA256 != wantHex {
			t.Fatalf("resumed sha256 mismatch")
		}
	})

	t.Run("path_traversal_blocked", func(t *testing.T) {
		sess, err := transport.Dial(ctx, transport.ModeTCPTLS, addr, cliTLS.Clone())
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer sess.Close()
		_, err = Pull(ctx, PullOptions{
			Transport:  transport.ModeTCPTLS,
			Addr:       addr,
			RemotePath: "../../etc/passwd",
			OutPath:    filepath.Join(outDir, "bad.bin"),
			Streams:    1,
			ChunkSize:  256 * 1024,
			PSK:        psk,
			Session:    sess,
		})
		if err == nil {
			t.Fatalf("expected path traversal error")
		}
	})

	t.Run("mtls_rejects_untrusted_client", func(t *testing.T) {
		rogueDir := t.TempDir()
		if err := crypto.GenerateKeyBundle(rogueDir, "::1"); err != nil {
			t.Fatalf("rogue keygen: %v", err)
		}
		rogueTLS, err := crypto.LoadClientTLS(
			filepath.Join(rogueDir, "client.crt"),
			filepath.Join(rogueDir, "client.key"),
			filepath.Join(keysDir, "ca.crt"), // trusts server, but client cert signed by rogue CA
			"v6beam-server",
		)
		if err != nil {
			t.Fatalf("LoadClientTLS rogue: %v", err)
		}
		dCtx, dCancel := context.WithTimeout(ctx, 2*time.Second)
		defer dCancel()
		sess, err := transport.Dial(dCtx, transport.ModeTCPTLS, addr, rogueTLS)
		if err == nil {
			// On TLS 1.3, server verifies client cert after client handshake finishes;
			// opening a stream and reading must fail.
			st, oerr := sess.OpenStream(dCtx)
			if oerr == nil {
				_, rerr := st.Read(make([]byte, 8))
				_ = st.Close()
				if rerr == nil {
					t.Fatalf("expected mTLS rejection for untrusted client cert")
				}
			}
			_ = sess.Close()
		}
	})
}

func TestPipelinedAESGCMPooledBatchAndIPv4DualStack(t *testing.T) {
	keysDir := t.TempDir()
	rootDir := t.TempDir()
	outDir := t.TempDir()

	if err := crypto.GenerateKeyBundle(keysDir, "127.0.0.1,::1,localhost"); err != nil {
		t.Fatalf("GenerateKeyBundle: %v", err)
	}
	srvTLS, err := crypto.LoadServerTLS(
		filepath.Join(keysDir, "server.crt"),
		filepath.Join(keysDir, "server.key"),
		filepath.Join(keysDir, "ca.crt"),
	)
	if err != nil {
		t.Fatalf("LoadServerTLS: %v", err)
	}
	cliTLS, err := crypto.LoadClientTLS(
		filepath.Join(keysDir, "client.crt"),
		filepath.Join(keysDir, "client.key"),
		filepath.Join(keysDir, "ca.crt"),
		"v6beam-server",
	)
	if err != nil {
		t.Fatalf("LoadClientTLS: %v", err)
	}
	psk, err := crypto.LoadPSK(filepath.Join(keysDir, "payload.psk"))
	if err != nil {
		t.Fatalf("LoadPSK: %v", err)
	}

	// Create 3 test files of varying sizes
	files := map[string][]byte{
		"batch_a.bin": make([]byte, 2*1024*1024+12345),
		"batch_b.bin": make([]byte, 768*1024+77),
		"batch_c.bin": make([]byte, 32*1024),
	}
	wants := make(map[string]string)
	for name, buf := range files {
		_, _ = rand.Read(buf)
		if err := os.WriteFile(filepath.Join(rootDir, name), buf, 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		sum := sha256.Sum256(buf)
		wants[name] = hex.EncodeToString(sum[:])
	}

	// Pick free IPv4 loopback port to verify dual-stack IPv4 support
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	srv := NewServer(rootDir, psk, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() { _ = transport.ServeTCPTLS(ctx, addr, srvTLS.Clone(), srv.HandleStream) }()
	time.Sleep(120 * time.Millisecond)

	sess, err := transport.Dial(ctx, transport.ModeTCPTLS, addr, cliTLS.Clone())
	if err != nil {
		t.Fatalf("Dial IPv4 tcp-tls: %v", err)
	}
	defer sess.Close()

	for _, name := range []string{"batch_a.bin", "batch_b.bin", "batch_c.bin"} {
		dest := filepath.Join(outDir, name)
		stats, err := Pull(ctx, PullOptions{
			Transport:  transport.ModeTCPTLS,
			Addr:       addr,
			RemotePath: name,
			OutPath:    dest,
			Streams:    4,
			Pipeline:   4,
			ChunkSize:  256 * 1024,
			EnableZstd: false,
			Cipher:     crypto.CipherAESGCM,
			PSK:        psk,
			Session:    sess,
		})
		if err != nil {
			t.Fatalf("Pull %s (pipelined aes-gcm over IPv4): %v", name, err)
		}
		if stats.FileSHA256 != wants[name] {
			t.Fatalf("sha256 mismatch for %s: got %s want %s", name, stats.FileSHA256, wants[name])
		}
	}
}

func TestPipelinedMidCancelDoesNotDeadlockOrPoisonPool(t *testing.T) {
	keysDir := t.TempDir()
	rootDir := t.TempDir()
	outDir := t.TempDir()

	if err := crypto.GenerateKeyBundle(keysDir, "127.0.0.1,::1,localhost"); err != nil {
		t.Fatalf("GenerateKeyBundle: %v", err)
	}
	srvTLS, err := crypto.LoadServerTLS(
		filepath.Join(keysDir, "server.crt"),
		filepath.Join(keysDir, "server.key"),
		filepath.Join(keysDir, "ca.crt"),
	)
	if err != nil {
		t.Fatalf("LoadServerTLS: %v", err)
	}
	cliTLS, err := crypto.LoadClientTLS(
		filepath.Join(keysDir, "client.crt"),
		filepath.Join(keysDir, "client.key"),
		filepath.Join(keysDir, "ca.crt"),
		"v6beam-server",
	)
	if err != nil {
		t.Fatalf("LoadClientTLS: %v", err)
	}
	psk, err := crypto.LoadPSK(filepath.Join(keysDir, "payload.psk"))
	if err != nil {
		t.Fatalf("LoadPSK: %v", err)
	}

	// 8 MiB file (64 chunks of 128 KiB) to reliably trigger mid-transfer cancel
	big := make([]byte, 8*1024*1024)
	_, _ = rand.Read(big)
	if err := os.WriteFile(filepath.Join(rootDir, "big.bin"), big, 0o644); err != nil {
		t.Fatalf("write big.bin: %v", err)
	}
	wantBig := sha256.Sum256(big)
	wantBigHex := hex.EncodeToString(wantBig[:])

	small := make([]byte, 512*1024)
	_, _ = rand.Read(small)
	if err := os.WriteFile(filepath.Join(rootDir, "clean.bin"), small, 0o644); err != nil {
		t.Fatalf("write clean.bin: %v", err)
	}
	wantSmall := sha256.Sum256(small)
	wantSmallHex := hex.EncodeToString(wantSmall[:])

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	srv := NewServer(rootDir, psk, false)
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	go func() { _ = transport.ServeTCPTLS(srvCtx, addr, srvTLS.Clone(), srv.HandleStream) }()
	time.Sleep(100 * time.Millisecond)

	rawSess, err := transport.Dial(srvCtx, transport.ModeTCPTLS, addr, cliTLS.Clone())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	pooled := transport.NewPooledSession(rawSess, 8)
	defer pooled.Close()

	// Cancel mid-transfer across multiple streams + pipeline=4; must exit promptly without deadlock
	cancelCtx, cancel := context.WithTimeout(srvCtx, 12*time.Millisecond)
	defer cancel()
	doneCh := make(chan error, 1)
	go func() {
		_, err := Pull(cancelCtx, PullOptions{
			Transport:  transport.ModeTCPTLS,
			Addr:       addr,
			RemotePath: "big.bin",
			OutPath:    filepath.Join(outDir, "big_cancel.bin"),
			Streams:    4,
			Pipeline:   4,
			ChunkSize:  128 * 1024,
			EnableZstd: false,
			Cipher:     crypto.CipherAESGCM,
			PSK:        psk,
			Session:    pooled,
		})
		doneCh <- err
	}()
	select {
	case <-doneCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("deadlock detected on mid-transfer pipeline cancel")
	}

	// Reusing the SAME PooledSession must succeed cleanly with zero dirty-stream framing corruption
	st1, err := Pull(srvCtx, PullOptions{
		Transport:  transport.ModeTCPTLS,
		Addr:       addr,
		RemotePath: "clean.bin",
		OutPath:    filepath.Join(outDir, "clean_after_cancel.bin"),
		Streams:    4,
		Pipeline:   4,
		ChunkSize:  128 * 1024,
		EnableZstd: false,
		Cipher:     crypto.CipherAESGCM,
		PSK:        psk,
		Session:    pooled,
	})
	if err != nil {
		t.Fatalf("subsequent Pull on reused PooledSession failed (pool poisoned?): %v", err)
	}
	if st1.FileSHA256 != wantSmallHex {
		t.Fatalf("clean.bin sha256 mismatch: got %s want %s", st1.FileSHA256, wantSmallHex)
	}

	// Resume the cancelled big.bin on the same PooledSession
	st2, err := Pull(srvCtx, PullOptions{
		Transport:  transport.ModeTCPTLS,
		Addr:       addr,
		RemotePath: "big.bin",
		OutPath:    filepath.Join(outDir, "big_cancel.bin"),
		Streams:    4,
		Pipeline:   4,
		ChunkSize:  128 * 1024,
		EnableZstd: false,
		Cipher:     crypto.CipherAESGCM,
		PSK:        psk,
		Session:    pooled,
	})
	if err != nil {
		t.Fatalf("resumed big.bin Pull failed: %v", err)
	}
	if st2.FileSHA256 != wantBigHex {
		t.Fatalf("resumed big.bin sha256 mismatch: got %s want %s", st2.FileSHA256, wantBigHex)
	}
}

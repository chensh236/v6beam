package transfer

import (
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
	"v6beam/internal/protocol"
	"v6beam/internal/transport"
)

func setupTestServer(t *testing.T, allowPush bool) (rootDir string, addr string, psk []byte, cliSess *transport.PooledSession, cleanup func()) {
	t.Helper()
	keysDir := t.TempDir()
	rootDir = t.TempDir()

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
	psk, err = crypto.LoadPSK(filepath.Join(keysDir, "payload.psk"))
	if err != nil {
		t.Fatalf("LoadPSK: %v", err)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	addr = fmt.Sprintf("127.0.0.1:%d", port)

	srv := NewServer(rootDir, psk, allowPush)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = transport.ServeTCPTLS(ctx, addr, srvTLS.Clone(), srv.HandleStream) }()
	time.Sleep(100 * time.Millisecond)

	rawSess, err := transport.Dial(ctx, transport.ModeTCPTLS, addr, cliTLS.Clone())
	if err != nil {
		cancel()
		t.Fatalf("Dial: %v", err)
	}
	pooled := transport.NewPooledSession(rawSess, 12)
	return rootDir, addr, psk, pooled, func() {
		_ = pooled.Close()
		cancel()
		srv.Close()
	}
}

func TestListFilesAndIncrementalSync(t *testing.T) {
	rootDir, addr, psk, pooled, cleanup := setupTestServer(t, false)
	defer cleanup()
	outDir := t.TempDir()
	ctx := context.Background()

	// Seed files including hidden dotfile, partial temp file, and subdirectory
	aBytes := make([]byte, 256*1024)
	bBytes := []byte(`{"state":"open","v":1}`)
	_, _ = rand.Read(aBytes)
	_ = os.WriteFile(filepath.Join(rootDir, "seg_001.jsonl.zst"), aBytes, 0o644)
	_ = os.WriteFile(filepath.Join(rootDir, "state.json"), bBytes, 0o644)
	_ = os.WriteFile(filepath.Join(rootDir, ".hidden.json"), []byte("{}"), 0o644)
	_ = os.WriteFile(filepath.Join(rootDir, "wip.bin.v6beam.part"), []byte("tmp"), 0o644)
	_ = os.WriteFile(filepath.Join(rootDir, "notes.txt"), []byte("ignore"), 0o644)

	listed, err := ListFiles(ctx, pooled, &protocol.ListFilesReq{
		Suffixes: []string{".zst", ".json"},
	})
	if err != nil {
		t.Fatalf("ListFiles: %v", err)
	}
	if len(listed) != 2 {
		t.Fatalf("expected 2 filtered files, got %d: %+v", len(listed), listed)
	}

	// First sync should pull both files
	st1, err := Sync(ctx, SyncOptions{
		Transport:     transport.ModeTCPTLS,
		Addr:          addr,
		OutDir:        outDir,
		Suffixes:      []string{".zst", ".json"},
		AlwaysRefresh: map[string]bool{"state.json": true},
		Streams:       4,
		Pipeline:      4,
		ChunkSize:     128 * 1024,
		EnableZstd:    false,
		Cipher:        crypto.CipherAESGCM,
		PSK:           psk,
		Session:       pooled,
	})
	if err != nil {
		t.Fatalf("Sync #1: %v", err)
	}
	if st1.FilesListed != 2 || st1.FilesSynced != 2 || st1.FilesSkipped != 0 {
		t.Fatalf("unexpected Sync #1 stats: %+v", st1)
	}

	// Second sync should skip immutable .zst and refresh state.json only
	st2, err := Sync(ctx, SyncOptions{
		Transport:     transport.ModeTCPTLS,
		Addr:          addr,
		OutDir:        outDir,
		Suffixes:      []string{".zst", ".json"},
		AlwaysRefresh: map[string]bool{"state.json": true},
		Streams:       4,
		Pipeline:      4,
		ChunkSize:     128 * 1024,
		EnableZstd:    false,
		Cipher:        crypto.CipherAESGCM,
		PSK:           psk,
		Session:       pooled,
	})
	if err != nil {
		t.Fatalf("Sync #2: %v", err)
	}
	if st2.FilesListed != 2 || st2.FilesSynced != 1 || st2.FilesSkipped != 1 {
		t.Fatalf("unexpected Sync #2 stats: %+v", st2)
	}
}

func TestPushReadOnlyGateAndResumablePush(t *testing.T) {
	// 1. Default read-only server must reject push
	t.Run("reject_when_allow_push_false", func(t *testing.T) {
		_, addr, psk, pooled, cleanup := setupTestServer(t, false)
		defer cleanup()
		srcDir := t.TempDir()
		srcFile := filepath.Join(srcDir, "up.bin")
		_ = os.WriteFile(srcFile, []byte("hello"), 0o644)

		_, err := Push(context.Background(), PushOptions{
			Transport:  transport.ModeTCPTLS,
			Addr:       addr,
			LocalPath:  srcFile,
			RemotePath: "up.bin",
			Streams:    2,
			Pipeline:   2,
			ChunkSize:  64 * 1024,
			Cipher:     crypto.CipherAESGCM,
			PSK:        psk,
			Session:    pooled,
		})
		if err == nil {
			t.Fatalf("expected push rejection when AllowPush=false")
		}
	})

	// 2. AllowPush=true supports pipelined upload, resume, and path traversal rejection
	t.Run("push_and_resume_when_enabled", func(t *testing.T) {
		rootDir, addr, psk, pooled, cleanup := setupTestServer(t, true)
		defer cleanup()
		srcDir := t.TempDir()
		ctx := context.Background()

		// 1 MiB random payload (8 chunks of 128 KiB)
		payload := make([]byte, 1024*1024)
		_, _ = rand.Read(payload)
		srcFile := filepath.Join(srcDir, "upload.bin")
		if err := os.WriteFile(srcFile, payload, 0o644); err != nil {
			t.Fatalf("write src: %v", err)
		}
		wantSum := sha256.Sum256(payload)
		wantHex := hex.EncodeToString(wantSum[:])

		// Full push
		st, err := Push(ctx, PushOptions{
			Transport:  transport.ModeTCPTLS,
			Addr:       addr,
			LocalPath:  srcFile,
			RemotePath: "sub/upload.bin",
			Streams:    4,
			Pipeline:   4,
			ChunkSize:  128 * 1024,
			EnableZstd: true,
			Cipher:     crypto.CipherAESGCM,
			PSK:        psk,
			Session:    pooled,
		})
		if err != nil {
			t.Fatalf("Push: %v", err)
		}
		if st.FileSHA256 != wantHex || st.ChunksTotal != 8 || st.ChunksSent != 8 {
			t.Fatalf("unexpected push stats: %+v", st)
		}
		gotHash, err := computeFileSHA256(filepath.Join(rootDir, "sub", "upload.bin"))
		if err != nil || gotHash != wantHex {
			t.Fatalf("server file hash mismatch: got %s want %s err=%v", gotHash, wantHex, err)
		}

		// Resumable push: pre-seed 3 chunks on server side
		dest := filepath.Join(rootDir, "resumed_up.bin")
		partPath := dest + ".v6beam.part"
		metaPath := dest + ".v6beam.state.json"
		part := make([]byte, len(payload))
		copy(part[:3*128*1024], payload[:3*128*1024])
		_ = os.WriteFile(partPath, part, 0o644)
		doneMap := make(map[uint32]string)
		for i := uint32(0); i < 3; i++ {
			c := sha256.Sum256(payload[i*128*1024 : (i+1)*128*1024])
			doneMap[i] = hex.EncodeToString(c[:])
		}
		b, _ := json.Marshal(&ResumeState{
			TransferID: "00112233445566778899aabbccddeeff",
			FileSize:   int64(len(payload)),
			ChunkSize:  128 * 1024,
			NumChunks:  8,
			FileSHA256: wantHex,
			Done:       doneMap,
		})
		_ = os.WriteFile(metaPath, b, 0o600)

		st2, err := Push(ctx, PushOptions{
			Transport:  transport.ModeTCPTLS,
			Addr:       addr,
			LocalPath:  srcFile,
			RemotePath: "resumed_up.bin",
			Streams:    4,
			Pipeline:   4,
			ChunkSize:  128 * 1024,
			EnableZstd: false,
			Cipher:     crypto.CipherChaCha20,
			PSK:        psk,
			Session:    pooled,
		})
		if err != nil {
			t.Fatalf("Resumed Push: %v", err)
		}
		if st2.ChunksResumed != 3 || st2.ChunksSent != 5 || st2.FileSHA256 != wantHex {
			t.Fatalf("unexpected resumed push stats: %+v", st2)
		}

		// Path traversal on push must fail
		_, err = Push(ctx, PushOptions{
			Transport:  transport.ModeTCPTLS,
			Addr:       addr,
			LocalPath:  srcFile,
			RemotePath: "../../escape.bin",
			Streams:    1,
			Pipeline:   1,
			ChunkSize:  128 * 1024,
			Cipher:     crypto.CipherAESGCM,
			PSK:        psk,
			Session:    pooled,
		})
		if err == nil {
			t.Fatalf("expected path traversal error on push")
		}
	})
}

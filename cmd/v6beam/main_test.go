package main

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	"v6beam/internal/crypto"
	"v6beam/internal/transfer"
	"v6beam/internal/transport"
)

func TestConnectWithFailoverPrimaryUnreachableToFallback(t *testing.T) {
	keysDir := t.TempDir()
	rootDir := t.TempDir()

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

	// Pick a closed port as unreachable primary, and a live port as fallback
	deadLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dead: %v", err)
	}
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	liveLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen live: %v", err)
	}
	livePort := liveLn.Addr().(*net.TCPAddr).Port
	_ = liveLn.Close()
	liveAddr := fmt.Sprintf("127.0.0.1:%d", livePort)

	srv := transfer.NewServer(rootDir, psk, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = transport.ServeTCPTLS(ctx, liveAddr, srvTLS.Clone(), srv.HandleStream) }()
	time.Sleep(100 * time.Millisecond)

	cands, err := buildCandidates(deadAddr, liveAddr, false, psk, transport.DefaultHopBase, transport.DefaultHopSpan, transport.DefaultHopInterval)
	if err != nil {
		t.Fatalf("buildCandidates: %v", err)
	}
	pooled, activeAddr, usedFallback, err := connectWithFailover(ctx, transport.ModeTCPTLS, cands, false, psk, cliTLS, 4, 2*time.Second)
	if err != nil {
		t.Fatalf("connectWithFailover: %v", err)
	}
	defer pooled.Close()

	if !usedFallback || activeAddr != liveAddr {
		t.Fatalf("expected fallback to %s, got addr=%s usedFallback=%v", liveAddr, activeAddr, usedFallback)
	}
}

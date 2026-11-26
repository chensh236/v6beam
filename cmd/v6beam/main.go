package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"v6beam/internal/crypto"
	"v6beam/internal/transfer"
	"v6beam/internal/transport"
)

const version = "0.1.0"

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "keygen":
		runKeygen(os.Args[2:])
	case "serve":
		runServe(os.Args[2:])
	case "pull":
		runPull(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("v6beam %s\n", version)
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `v6beam %s - Encrypted IPv6 high-port file transfer (QUIC / Multi-stream TCP-TLS)

Usage:
  v6beam keygen --out <dir> [--hosts "<ip_or_dns>,..."]
  v6beam serve  --listen "[::]:51443" --root <dir> --keys <dir> [--transport both|quic|tcp-tls]
  v6beam pull   --addr "[<ipv6>]:51443" --remote <relpath> --out <file> --keys <dir> [options]
  v6beam version
`, version)
}

func runKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	outDir := fs.String("out", "./keys", "output directory for Ed25519 certs and PSK")
	hosts := fs.String("hosts", "::1,localhost", "comma-separated extra SAN IPs or DNS names")
	_ = fs.Parse(args)

	if err := crypto.GenerateKeyBundle(*outDir, *hosts); err != nil {
		log.Fatalf("keygen failed: %v", err)
	}
	fmt.Printf("generated Ed25519 mTLS bundle and 32-byte PSK in %s\n", *outDir)
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", "[::]:51443", "IPv6 listen address")
	root := fs.String("root", ".", "root directory to serve files from")
	keysDir := fs.String("keys", "./keys", "directory containing ca.crt, server.crt, server.key, payload.psk")
	mode := fs.String("transport", transport.ModeBoth, "transport mode: quic, tcp-tls, or both")
	allowPush := fs.Bool("allow-push", false, "allow authenticated clients to push files")
	stealth := fs.Bool("stealth", false, "enable zero-overhead SPA first-packet stealth filter on QUIC")
	portHop := fs.Bool("port-hop", false, "derive deterministic time-window port from payload.psk")
	hopBase := fs.Int("hop-base", transport.DefaultHopBase, "port-hop base port")
	hopSpan := fs.Int("hop-span", transport.DefaultHopSpan, "port-hop port range span")
	hopInterval := fs.Int("hop-interval", transport.DefaultHopInterval, "port-hop window interval seconds")
	_ = fs.Parse(args)

	tlsConf, err := crypto.LoadServerTLS(
		filepath.Join(*keysDir, "server.crt"),
		filepath.Join(*keysDir, "server.key"),
		filepath.Join(*keysDir, "ca.crt"),
	)
	if err != nil {
		log.Fatalf("load server tls: %v", err)
	}
	psk, err := crypto.LoadPSK(filepath.Join(*keysDir, "payload.psk"))
	if err != nil {
		log.Fatalf("load psk: %v", err)
	}

	var stealthPSK []byte
	if *stealth {
		stealthPSK = psk
	}
	listenAddrs := []string{*listen}
	if *portHop {
		curP, prevP := transport.DeriveHopPorts(psk, *hopBase, *hopSpan, *hopInterval, time.Now())
		a1, err1 := transport.ReplaceHostPort(*listen, curP)
		a2, err2 := transport.ReplaceHostPort(*listen, prevP)
		if err1 != nil || err2 != nil {
			log.Fatalf("port-hop listen addr error: %v %v", err1, err2)
		}
		listenAddrs = []string{a1}
		if a2 != a1 {
			listenAddrs = append(listenAddrs, a2)
		}
	}

	srv := transfer.NewServer(*root, psk, *allowPush)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	errCh := make(chan error, len(listenAddrs)*2)
	for _, laddr := range listenAddrs {
		addrCopy := laddr
		if *mode == transport.ModeQUIC || *mode == transport.ModeBoth {
			log.Printf("listening on udp6 %s (QUIC + mTLS 1.3, stealth=%v)", addrCopy, *stealth)
			go func() {
				errCh <- transport.ServeQUICWithOptions(ctx, addrCopy, tlsConf.Clone(), stealthPSK, srv.HandleStream)
			}()
		}
		if *mode == transport.ModeTCPTLS || *mode == transport.ModeBoth {
			log.Printf("listening on tcp6 %s (Multi-stream TCP-TLS 1.3)", addrCopy)
			go func() {
				errCh <- transport.ServeTCPTLS(ctx, addrCopy, tlsConf.Clone(), srv.HandleStream)
			}()
		}
	}
	if *mode != transport.ModeQUIC && *mode != transport.ModeTCPTLS && *mode != transport.ModeBoth {
		log.Fatalf("invalid --transport %q", *mode)
	}

	select {
	case <-ctx.Done():
		log.Printf("shutting down")
	case err := <-errCh:
		if err != nil {
			log.Fatalf("server error: %v", err)
		}
	}
}

func runPull(args []string) {
	fs := flag.NewFlagSet("pull", flag.ExitOnError)
	addr := fs.String("addr", "[::1]:51443", "target IPv6 server address")
	remote := fs.String("remote", "", "remote file path relative to server root")
	out := fs.String("out", "", "local output file path")
	keysDir := fs.String("keys", "./keys", "directory containing ca.crt, client.crt, client.key, payload.psk")
	mode := fs.String("transport", transport.ModeQUIC, "transport mode: quic or tcp-tls")
	streams := fs.Int("streams", 4, "number of parallel streams")
	chunkSize := fs.Int64("chunk-size", transfer.DefaultChunkSize, "chunk size in bytes (64KiB..16MiB)")
	zstdLevel := fs.Int("zstd-level", 2, "zstd compression level (1=fastest, 2=default, 3=better)")
	noZstd := fs.Bool("no-zstd", false, "disable zstd payload compression")
	serverName := fs.String("server-name", "v6beam-server", "TLS server name for certificate verification")
	stealth := fs.Bool("stealth", false, "send SPA knock before dialing stealth QUIC server")
	portHop := fs.Bool("port-hop", false, "derive deterministic time-window target port from payload.psk")
	hopBase := fs.Int("hop-base", transport.DefaultHopBase, "port-hop base port")
	hopSpan := fs.Int("hop-span", transport.DefaultHopSpan, "port-hop port range span")
	hopInterval := fs.Int("hop-interval", transport.DefaultHopInterval, "port-hop window interval seconds")
	jsonOut := fs.Bool("json", false, "output stats as JSON")
	_ = fs.Parse(args)

	if *remote == "" || *out == "" {
		log.Fatalf("--remote and --out are required")
	}

	tlsConf, err := crypto.LoadClientTLS(
		filepath.Join(*keysDir, "client.crt"),
		filepath.Join(*keysDir, "client.key"),
		filepath.Join(*keysDir, "ca.crt"),
		*serverName,
	)
	if err != nil {
		log.Fatalf("load client tls: %v", err)
	}
	psk, err := crypto.LoadPSK(filepath.Join(*keysDir, "payload.psk"))
	if err != nil {
		log.Fatalf("load psk: %v", err)
	}

	targetAddr := *addr
	if *portHop {
		curP, _ := transport.DeriveHopPorts(psk, *hopBase, *hopSpan, *hopInterval, time.Now())
		a, err := transport.ReplaceHostPort(*addr, curP)
		if err != nil {
			log.Fatalf("port-hop addr error: %v", err)
		}
		targetAddr = a
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if *stealth && *mode == transport.ModeQUIC {
		if err := transport.SendSPAKnock(targetAddr, psk, 2); err != nil {
			log.Fatalf("spa knock %s: %v", targetAddr, err)
		}
	}

	sess, err := transport.Dial(ctx, *mode, targetAddr, tlsConf)
	if err != nil {
		log.Fatalf("dial %s (%s): %v", targetAddr, *mode, err)
	}
	defer sess.Close()

	stats, err := transfer.Pull(ctx, transfer.PullOptions{
		Transport:  *mode,
		Addr:       targetAddr,
		RemotePath: *remote,
		OutPath:    *out,
		Streams:    *streams,
		ChunkSize:  *chunkSize,
		ZstdLevel:  *zstdLevel,
		EnableZstd: !*noZstd,
		PSK:        psk,
		Session:    sess,
	})
	if err != nil {
		log.Fatalf("pull failed: %v", err)
	}

	if *jsonOut {
		b, _ := json.MarshalIndent(stats, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Printf("OK transport=%s streams=%d size=%d wire=%d chunks=%d(resumed=%d) time=%.3fs speed=%.2f MiB/s sha256=%s\n",
		stats.Transport, stats.Streams, stats.FileSize, stats.WireBytes,
		stats.ChunksTotal, stats.ChunksResumed, stats.DurationSec, stats.ThroughputMBps, stats.FileSHA256[:16])
}

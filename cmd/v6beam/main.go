package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"v6beam/internal/crypto"
	"v6beam/internal/transfer"
	"v6beam/internal/transport"
)

const version = "0.2.0"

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
	case "pull-batch":
		runPullBatch(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("v6beam %s\n", version)
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `v6beam %s - Encrypted dual-stack IPv6/IPv4 high-port file transfer (QUIC / Pipelined Multi-stream TCP-TLS)

Usage:
  v6beam keygen     --out <dir> [--hosts "<ip_or_dns>,..."]
  v6beam serve      --listen "[::]:51443" --root <dir> --keys <dir> [--transport both|quic|tcp-tls] [--port-hop] [--stealth]
  v6beam pull       --addr "[<ip>]:51443" --remote <relpath> --out <file> --keys <dir> [options]
  v6beam pull-batch --addr "[<ip>]:51443" --remotes "f1,f2,..." --out-dir <dir> --keys <dir> [options]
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

	srv := transfer.NewServer(*root, psk, *allowPush)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if *mode != transport.ModeQUIC && *mode != transport.ModeTCPTLS && *mode != transport.ModeBoth {
		log.Fatalf("invalid --transport %q", *mode)
	}

	if *portHop {
		servePortHopLoop(ctx, *listen, *mode, tlsConf, stealthPSK, psk, *hopBase, *hopSpan, *hopInterval, srv)
		return
	}

	errCh := make(chan error, 2)
	if *mode == transport.ModeQUIC || *mode == transport.ModeBoth {
		log.Printf("listening on udp6 %s (QUIC + mTLS 1.3, stealth=%v)", *listen, *stealth)
		go func() {
			errCh <- transport.ServeQUICWithOptions(ctx, *listen, tlsConf.Clone(), stealthPSK, srv.HandleStream)
		}()
	}
	if *mode == transport.ModeTCPTLS || *mode == transport.ModeBoth {
		log.Printf("listening on tcp6 %s (Multi-stream TCP-TLS 1.3)", *listen)
		go func() {
			errCh <- transport.ServeTCPTLS(ctx, *listen, tlsConf.Clone(), srv.HandleStream)
		}()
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

// servePortHopLoop dynamically rotates IPv6 listeners across (current, previous)
// deterministic time-slot ports so long-running daemons never stall on window boundaries.
func servePortHopLoop(
	ctx context.Context,
	baseListen, mode string,
	tlsConf *tls.Config,
	stealthPSK, psk []byte,
	hopBase, hopSpan, hopInterval int,
	srv *transfer.Server,
) {
	type activeListener struct {
		cancel context.CancelFunc
	}
	var (
		mu     sync.Mutex
		active = make(map[int]*activeListener)
	)
	reconcile := func() {
		now := time.Now()
		curP, prevP := transport.DeriveHopPorts(psk, hopBase, hopSpan, hopInterval, now)
		want := map[int]bool{curP: true, prevP: true}
		// Pre-open next slot 30s ahead of boundary to eliminate boundary blind windows.
		rem := int64(hopInterval) - (now.UTC().Unix() % int64(hopInterval))
		if rem <= 30 {
			nextP, _ := transport.DeriveHopPorts(psk, hopBase, hopSpan, hopInterval, now.Add(time.Duration(rem+1)*time.Second))
			want[nextP] = true
		}

		mu.Lock()
		defer mu.Unlock()
		for p, al := range active {
			if !want[p] {
				log.Printf("port-hop retiring port %d", p)
				al.cancel()
				delete(active, p)
			}
		}
		for p := range want {
			if _, exists := active[p]; exists {
				continue
			}
			laddr, err := transport.ReplaceHostPort(baseListen, p)
			if err != nil {
				log.Printf("port-hop addr error for %d: %v", p, err)
				continue
			}
			lctx, lcancel := context.WithCancel(ctx)
			active[p] = &activeListener{cancel: lcancel}
			if mode == transport.ModeQUIC || mode == transport.ModeBoth {
				log.Printf("port-hop listening on udp %s (QUIC + mTLS 1.3, stealth=%v)", laddr, len(stealthPSK) > 0)
				go func(a string) {
					if err := transport.ServeQUICWithOptions(lctx, a, tlsConf.Clone(), stealthPSK, srv.HandleStream); err != nil && lctx.Err() == nil {
						log.Printf("quic listener %s stopped: %v", a, err)
					}
				}(laddr)
			}
			if mode == transport.ModeTCPTLS || mode == transport.ModeBoth {
				log.Printf("port-hop listening on tcp %s (Multi-stream TCP-TLS 1.3)", laddr)
				go func(a string) {
					if err := transport.ServeTCPTLS(lctx, a, tlsConf.Clone(), srv.HandleStream); err != nil && lctx.Err() == nil {
						log.Printf("tcp-tls listener %s stopped: %v", a, err)
					}
				}(laddr)
			}
		}
	}

	reconcile()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Printf("port-hop server shutting down")
			return
		case <-tick.C:
			reconcile()
		}
	}
}

func runPull(args []string) {
	fs := flag.NewFlagSet("pull", flag.ExitOnError)
	addr := fs.String("addr", "[::1]:51443", "target IPv6 server address")
	remote := fs.String("remote", "", "remote file path relative to server root")
	out := fs.String("out", "", "local output file path")
	keysDir := fs.String("keys", "./keys", "directory containing ca.crt, client.crt, client.key, payload.psk")
	mode := fs.String("transport", transport.ModeTCPTLS, "transport mode: tcp-tls or quic")
	streams := fs.Int("streams", 8, "number of parallel streams")
	pipeline := fs.Int("pipeline", 4, "in-flight pipelined chunks per stream")
	cipherName := fs.String("cipher", crypto.CipherAESGCM, "payload AEAD cipher: aes-gcm or chacha20")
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

	candidateAddrs := []string{*addr}
	if *portHop {
		curP, prevP := transport.DeriveHopPorts(psk, *hopBase, *hopSpan, *hopInterval, time.Now())
		a1, err1 := transport.ReplaceHostPort(*addr, curP)
		a2, err2 := transport.ReplaceHostPort(*addr, prevP)
		if err1 != nil || err2 != nil {
			log.Fatalf("port-hop addr error: %v %v", err1, err2)
		}
		candidateAddrs = []string{a1}
		if a2 != a1 {
			candidateAddrs = append(candidateAddrs, a2)
		}
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	var (
		stats    *transfer.TransferStats
		lastErr  error
		usedAddr string
	)
	for _, targetAddr := range candidateAddrs {
		if *stealth && *mode == transport.ModeQUIC {
			if err := transport.SendSPAKnock(targetAddr, psk, 2); err != nil {
				lastErr = fmt.Errorf("spa knock %s: %w", targetAddr, err)
				continue
			}
		}
		sess, err := transport.Dial(ctx, *mode, targetAddr, tlsConf)
		if err != nil {
			lastErr = fmt.Errorf("dial %s (%s): %w", targetAddr, *mode, err)
			continue
		}
		st, err := transfer.Pull(ctx, transfer.PullOptions{
			Transport:  *mode,
			Addr:       targetAddr,
			RemotePath: *remote,
			OutPath:    *out,
			Streams:    *streams,
			Pipeline:   *pipeline,
			ChunkSize:  *chunkSize,
			ZstdLevel:  *zstdLevel,
			EnableZstd: !*noZstd,
			Cipher:     *cipherName,
			PSK:        psk,
			Session:    sess,
		})
		_ = sess.Close()
		if err == nil {
			stats = st
			usedAddr = targetAddr
			break
		}
		lastErr = err
	}
	if stats == nil {
		log.Fatalf("pull failed: %v", lastErr)
	}
	_ = usedAddr

	if *jsonOut {
		b, _ := json.MarshalIndent(stats, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Printf("OK transport=%s streams=%d size=%d wire=%d chunks=%d(resumed=%d) time=%.3fs speed=%.2f MiB/s sha256=%s\n",
		stats.Transport, stats.Streams, stats.FileSize, stats.WireBytes,
		stats.ChunksTotal, stats.ChunksResumed, stats.DurationSec, stats.ThroughputMBps, stats.FileSHA256[:16])
}

// runPullBatch reuses a single warm persistent stream pool across multiple remote files,
// eliminating repeated TCP+TLS handshakes and BBR slow-start on small/medium batches.
func runPullBatch(args []string) {
	fs := flag.NewFlagSet("pull-batch", flag.ExitOnError)
	addr := fs.String("addr", "[::1]:51443", "target server address")
	remotes := fs.String("remotes", "", "comma-separated remote file paths relative to server root")
	outDir := fs.String("out-dir", ".", "local output directory")
	keysDir := fs.String("keys", "./keys", "directory containing ca.crt, client.crt, client.key, payload.psk")
	mode := fs.String("transport", transport.ModeTCPTLS, "transport mode: tcp-tls or quic")
	streams := fs.Int("streams", 8, "number of parallel streams in warm pool")
	pipeline := fs.Int("pipeline", 4, "in-flight pipelined chunks per stream")
	cipherName := fs.String("cipher", crypto.CipherAESGCM, "payload AEAD cipher: aes-gcm or chacha20")
	chunkSize := fs.Int64("chunk-size", 1024*1024, "chunk size in bytes")
	zstdLevel := fs.Int("zstd-level", 2, "zstd compression level")
	noZstd := fs.Bool("no-zstd", true, "disable zstd payload compression")
	serverName := fs.String("server-name", "v6beam-server", "TLS server name")
	stealth := fs.Bool("stealth", false, "send SPA knock before dialing stealth QUIC server")
	portHop := fs.Bool("port-hop", false, "derive deterministic time-window target port from payload.psk")
	hopBase := fs.Int("hop-base", transport.DefaultHopBase, "port-hop base port")
	hopSpan := fs.Int("hop-span", transport.DefaultHopSpan, "port-hop port range span")
	hopInterval := fs.Int("hop-interval", transport.DefaultHopInterval, "port-hop window interval seconds")
	jsonOut := fs.Bool("json", false, "output batch stats as JSON")
	_ = fs.Parse(args)

	var fileList []string
	for _, r := range strings.Split(*remotes, ",") {
		r = strings.TrimSpace(r)
		if r != "" {
			fileList = append(fileList, r)
		}
	}
	if len(fileList) == 0 {
		log.Fatalf("--remotes requires at least one file")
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

	candidateAddrs := []string{*addr}
	if *portHop {
		curP, prevP := transport.DeriveHopPorts(psk, *hopBase, *hopSpan, *hopInterval, time.Now())
		a1, err1 := transport.ReplaceHostPort(*addr, curP)
		a2, err2 := transport.ReplaceHostPort(*addr, prevP)
		if err1 != nil || err2 != nil {
			log.Fatalf("port-hop addr error: %v %v", err1, err2)
		}
		candidateAddrs = []string{a1}
		if a2 != a1 {
			candidateAddrs = append(candidateAddrs, a2)
		}
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	var (
		pooled     *transport.PooledSession
		activeAddr string
		dialErr    error
	)
	for _, cand := range candidateAddrs {
		if *stealth && *mode == transport.ModeQUIC {
			if err := transport.SendSPAKnock(cand, psk, 2); err != nil {
				dialErr = err
				continue
			}
		}
		rawSess, err := transport.Dial(ctx, *mode, cand, tlsConf)
		if err != nil {
			dialErr = err
			continue
		}
		// Probe connectivity with one stream before committing to this port candidate
		probe, err := rawSess.OpenStream(ctx)
		if err != nil {
			_ = rawSess.Close()
			dialErr = err
			continue
		}
		ps := transport.NewPooledSession(rawSess, *streams+4)
		// Put warm probe stream directly into pool to save 1 TLS handshake.
		ps.PutWarm(probe)
		pooled = ps
		activeAddr = cand
		break
	}
	if pooled == nil {
		log.Fatalf("pull-batch connect failed: %v", dialErr)
	}
	defer pooled.Close()

	tStart := time.Now()
	var (
		totalBytes int64
		results    []*transfer.TransferStats
	)
	for _, rel := range fileList {
		dst := filepath.Join(*outDir, filepath.Base(rel))
		st, err := transfer.Pull(ctx, transfer.PullOptions{
			Transport:  *mode,
			Addr:       activeAddr,
			RemotePath: rel,
			OutPath:    dst,
			Streams:    *streams,
			Pipeline:   *pipeline,
			ChunkSize:  *chunkSize,
			ZstdLevel:  *zstdLevel,
			EnableZstd: !*noZstd,
			Cipher:     *cipherName,
			PSK:        psk,
			Session:    pooled,
		})
		if err != nil {
			log.Fatalf("pull-batch failed on %s: %v", rel, err)
		}
		totalBytes += st.FileSize
		results = append(results, st)
	}
	dur := time.Since(tStart).Seconds()
	mbps := 0.0
	if dur > 0 {
		mbps = (float64(totalBytes) / (1024.0 * 1024.0)) / dur
	}
	if *jsonOut {
		b, _ := json.MarshalIndent(map[string]any{
			"ok":              true,
			"files":           len(results),
			"total_bytes":     totalBytes,
			"duration_sec":    dur,
			"throughput_mbps": mbps,
			"items":           results,
		}, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Printf("BATCH_OK files=%d transport=%s streams=%d pipeline=%d cipher=%s total_bytes=%d time=%.3fs speed=%.2f MiB/s\n",
		len(results), *mode, *streams, *pipeline, *cipherName, totalBytes, dur, mbps)
}

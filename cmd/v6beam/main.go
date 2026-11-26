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
	"v6beam/internal/protocol"
	"v6beam/internal/transfer"
	"v6beam/internal/transport"
)

const version = "0.3.0"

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
	case "list":
		runList(os.Args[2:])
	case "sync":
		runSync(os.Args[2:])
	case "push":
		runPush(os.Args[2:])
	case "push-batch":
		runPushBatch(os.Args[2:])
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
  v6beam serve      --listen "[::]:51443" --root <dir> --keys <dir> [--transport both|quic|tcp-tls] [--port-hop] [--stealth] [--allow-push]
  v6beam pull       --addr "[<ip>]:51443" [--fallback-addr "<ip>:51443"] --remote <relpath> --out <file> --keys <dir> [options]
  v6beam pull-batch --addr "[<ip>]:51443" [--fallback-addr "<ip>:51443"] --remotes "f1,f2,..." --out-dir <dir> --keys <dir> [options]
  v6beam list       --addr "[<ip>]:51443" [--fallback-addr "<ip>:51443"] [--remote-dir <dir>] [--suffixes ".zst,.json"] --keys <dir>
  v6beam sync       --addr "[<ip>]:51443" [--fallback-addr "<ip>:51443"] [--remote-dir <dir>] --out-dir <dir> --keys <dir> [options]
  v6beam push       --addr "[<ip>]:51443" [--fallback-addr "<ip>:51443"] --file <local> --remote <relpath> --keys <dir> [options]
  v6beam push-batch --addr "[<ip>]:51443" [--fallback-addr "<ip>:51443"] --files "l1,l2,..." [--remote-dir <dir>] --keys <dir> [options]
  v6beam version
`, version)
}

type dialCandidate struct {
	addr       string
	isFallback bool
}

func buildCandidates(primary, fallbackCSV string, portHop bool, psk []byte, hopBase, hopSpan, hopInterval int) ([]dialCandidate, error) {
	type baseEntry struct {
		addr       string
		isFallback bool
	}
	bases := []baseEntry{{addr: strings.TrimSpace(primary), isFallback: false}}
	for _, fb := range strings.Split(fallbackCSV, ",") {
		fb = strings.TrimSpace(fb)
		if fb != "" && fb != bases[0].addr {
			bases = append(bases, baseEntry{addr: fb, isFallback: true})
		}
	}

	var out []dialCandidate
	now := time.Now()
	for _, b := range bases {
		if !portHop {
			out = append(out, dialCandidate{addr: b.addr, isFallback: b.isFallback})
			continue
		}
		curP, prevP := transport.DeriveHopPorts(psk, hopBase, hopSpan, hopInterval, now)
		a1, err1 := transport.ReplaceHostPort(b.addr, curP)
		a2, err2 := transport.ReplaceHostPort(b.addr, prevP)
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("port-hop addr error for %s: %v %v", b.addr, err1, err2)
		}
		out = append(out, dialCandidate{addr: a1, isFallback: b.isFallback})
		if a2 != a1 {
			out = append(out, dialCandidate{addr: a2, isFallback: b.isFallback})
		}
	}
	return out, nil
}

// connectWithFailover dials the primary address (and port-hop slots) and automatically
// fails over to --fallback-addr (e.g. direct IPv4) if the primary path is unreachable.
func connectWithFailover(
	ctx context.Context,
	mode string,
	candidates []dialCandidate,
	stealth bool,
	psk []byte,
	tlsConf *tls.Config,
	poolCap int,
	dialTimeout time.Duration,
) (*transport.PooledSession, string, bool, error) {
	if dialTimeout <= 0 {
		dialTimeout = 5 * time.Second
	}
	var lastErr error
	for _, cand := range candidates {
		if ctx.Err() != nil {
			return nil, "", false, ctx.Err()
		}
		if stealth && mode == transport.ModeQUIC {
			if err := transport.SendSPAKnock(cand.addr, psk, 2); err != nil {
				lastErr = fmt.Errorf("spa knock %s: %w", cand.addr, err)
				continue
			}
		}
		dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
		rawSess, err := transport.Dial(dialCtx, mode, cand.addr, tlsConf)
		if err != nil {
			cancel()
			lastErr = fmt.Errorf("dial %s (%s): %w", cand.addr, mode, err)
			continue
		}
		probe, err := rawSess.OpenStream(dialCtx)
		cancel()
		if err != nil {
			_ = rawSess.Close()
			lastErr = fmt.Errorf("probe %s (%s): %w", cand.addr, mode, err)
			continue
		}
		ps := transport.NewPooledSession(rawSess, poolCap)
		ps.PutWarm(probe)
		return ps, cand.addr, cand.isFallback, nil
	}
	return nil, "", false, lastErr
}

func loadClientCreds(keysDir, serverName string) (*tls.Config, []byte) {
	tlsConf, err := crypto.LoadClientTLS(
		filepath.Join(keysDir, "client.crt"),
		filepath.Join(keysDir, "client.key"),
		filepath.Join(keysDir, "ca.crt"),
		serverName,
	)
	if err != nil {
		log.Fatalf("load client tls: %v", err)
	}
	psk, err := crypto.LoadPSK(filepath.Join(keysDir, "payload.psk"))
	if err != nil {
		log.Fatalf("load psk: %v", err)
	}
	return tlsConf, psk
}

func splitCSV(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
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
	listen := fs.String("listen", "[::]:51443", "IPv6/dual-stack listen address")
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
	defer srv.Close()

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
		log.Printf("listening on udp %s (QUIC + mTLS 1.3, stealth=%v, allow_push=%v)", *listen, *stealth, *allowPush)
		go func() {
			errCh <- transport.ServeQUICWithOptions(ctx, *listen, tlsConf.Clone(), stealthPSK, srv.HandleStream)
		}()
	}
	if *mode == transport.ModeTCPTLS || *mode == transport.ModeBoth {
		log.Printf("listening on tcp %s (Multi-stream TCP-TLS 1.3, allow_push=%v)", *listen, *allowPush)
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
	addr := fs.String("addr", "[::1]:51443", "primary target server address")
	fallbackAddr := fs.String("fallback-addr", "", "optional comma-separated fallback addresses (e.g. IPv4)")
	dialTimeout := fs.Duration("dial-timeout", 5*time.Second, "per-candidate dial/probe timeout")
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
	tlsConf, psk := loadClientCreds(*keysDir, *serverName)
	cands, err := buildCandidates(*addr, *fallbackAddr, *portHop, psk, *hopBase, *hopSpan, *hopInterval)
	if err != nil {
		log.Fatalf("%v", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	pooled, activeAddr, usedFallback, err := connectWithFailover(ctx, *mode, cands, *stealth, psk, tlsConf, *streams+4, *dialTimeout)
	if err != nil {
		log.Fatalf("pull connect failed: %v", err)
	}
	defer pooled.Close()

	stats, err := transfer.Pull(ctx, transfer.PullOptions{
		Transport:  *mode,
		Addr:       activeAddr,
		RemotePath: *remote,
		OutPath:    *out,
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
		log.Fatalf("pull failed: %v", err)
	}

	if *jsonOut {
		b, _ := json.MarshalIndent(stats, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Printf("OK transport=%s fallback=%v streams=%d size=%d wire=%d chunks=%d(resumed=%d) time=%.3fs speed=%.2f MiB/s sha256=%s\n",
		stats.Transport, usedFallback, stats.Streams, stats.FileSize, stats.WireBytes,
		stats.ChunksTotal, stats.ChunksResumed, stats.DurationSec, stats.ThroughputMBps, stats.FileSHA256[:16])
}

func runPullBatch(args []string) {
	fs := flag.NewFlagSet("pull-batch", flag.ExitOnError)
	addr := fs.String("addr", "[::1]:51443", "primary target server address")
	fallbackAddr := fs.String("fallback-addr", "", "optional comma-separated fallback addresses (e.g. IPv4)")
	dialTimeout := fs.Duration("dial-timeout", 5*time.Second, "per-candidate dial/probe timeout")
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

	fileList := splitCSV(*remotes)
	if len(fileList) == 0 {
		log.Fatalf("--remotes requires at least one file")
	}
	tlsConf, psk := loadClientCreds(*keysDir, *serverName)
	cands, err := buildCandidates(*addr, *fallbackAddr, *portHop, psk, *hopBase, *hopSpan, *hopInterval)
	if err != nil {
		log.Fatalf("%v", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	pooled, activeAddr, usedFallback, err := connectWithFailover(ctx, *mode, cands, *stealth, psk, tlsConf, *streams+4, *dialTimeout)
	if err != nil {
		log.Fatalf("pull-batch connect failed: %v", err)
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
			"used_fallback":   usedFallback,
			"files":           len(results),
			"total_bytes":     totalBytes,
			"duration_sec":    dur,
			"throughput_mbps": mbps,
			"items":           results,
		}, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Printf("BATCH_OK files=%d transport=%s fallback=%v streams=%d pipeline=%d cipher=%s total_bytes=%d time=%.3fs speed=%.2f MiB/s\n",
		len(results), *mode, usedFallback, *streams, *pipeline, *cipherName, totalBytes, dur, mbps)
}

func runList(args []string) {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	addr := fs.String("addr", "[::1]:51443", "primary target server address")
	fallbackAddr := fs.String("fallback-addr", "", "optional comma-separated fallback addresses")
	dialTimeout := fs.Duration("dial-timeout", 5*time.Second, "per-candidate dial/probe timeout")
	remoteDir := fs.String("remote-dir", "", "remote directory relative to server root")
	recursive := fs.Bool("recursive", false, "list subdirectories recursively")
	suffixes := fs.String("suffixes", "", "optional comma-separated filename suffixes (e.g. .zst,.json)")
	keysDir := fs.String("keys", "./keys", "directory containing ca.crt, client.crt, client.key, payload.psk")
	mode := fs.String("transport", transport.ModeTCPTLS, "transport mode: tcp-tls or quic")
	serverName := fs.String("server-name", "v6beam-server", "TLS server name")
	stealth := fs.Bool("stealth", false, "send SPA knock before dialing stealth QUIC server")
	portHop := fs.Bool("port-hop", false, "derive deterministic time-window target port from payload.psk")
	hopBase := fs.Int("hop-base", transport.DefaultHopBase, "port-hop base port")
	hopSpan := fs.Int("hop-span", transport.DefaultHopSpan, "port-hop port range span")
	hopInterval := fs.Int("hop-interval", transport.DefaultHopInterval, "port-hop window interval seconds")
	jsonOut := fs.Bool("json", false, "output file list as JSON")
	_ = fs.Parse(args)

	tlsConf, psk := loadClientCreds(*keysDir, *serverName)
	cands, err := buildCandidates(*addr, *fallbackAddr, *portHop, psk, *hopBase, *hopSpan, *hopInterval)
	if err != nil {
		log.Fatalf("%v", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	pooled, _, _, err := connectWithFailover(ctx, *mode, cands, *stealth, psk, tlsConf, 4, *dialTimeout)
	if err != nil {
		log.Fatalf("list connect failed: %v", err)
	}
	defer pooled.Close()

	files, err := transfer.ListFiles(ctx, pooled, &protocol.ListFilesReq{
		Dir:       *remoteDir,
		Recursive: *recursive,
		Suffixes:  splitCSV(*suffixes),
	})
	if err != nil {
		log.Fatalf("list failed: %v", err)
	}

	if *jsonOut {
		b, _ := json.MarshalIndent(files, "", "  ")
		fmt.Println(string(b))
		return
	}
	for _, f := range files {
		fmt.Printf("%12d  %d  %s\n", f.Size, f.ModTimeUnix, f.Path)
	}
}

func runSync(args []string) {
	fs := flag.NewFlagSet("sync", flag.ExitOnError)
	addr := fs.String("addr", "[::1]:51443", "primary target server address")
	fallbackAddr := fs.String("fallback-addr", "", "optional comma-separated fallback addresses")
	dialTimeout := fs.Duration("dial-timeout", 5*time.Second, "per-candidate dial/probe timeout")
	remoteDir := fs.String("remote-dir", "", "remote directory relative to server root")
	outDir := fs.String("out-dir", ".", "local destination directory")
	recursive := fs.Bool("recursive", false, "sync subdirectories recursively")
	suffixes := fs.String("suffixes", "", "optional comma-separated filename suffixes (e.g. .zst,.gz,.json)")
	alwaysRefresh := fs.String("always-refresh", "", "comma-separated filenames to always re-pull even if size matches")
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
	jsonOut := fs.Bool("json", false, "output sync stats as JSON")
	_ = fs.Parse(args)

	tlsConf, psk := loadClientCreds(*keysDir, *serverName)
	cands, err := buildCandidates(*addr, *fallbackAddr, *portHop, psk, *hopBase, *hopSpan, *hopInterval)
	if err != nil {
		log.Fatalf("%v", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	pooled, activeAddr, usedFallback, err := connectWithFailover(ctx, *mode, cands, *stealth, psk, tlsConf, *streams+4, *dialTimeout)
	if err != nil {
		log.Fatalf("sync connect failed: %v", err)
	}
	defer pooled.Close()

	refreshMap := make(map[string]bool)
	for _, name := range splitCSV(*alwaysRefresh) {
		refreshMap[name] = true
	}

	stats, err := transfer.Sync(ctx, transfer.SyncOptions{
		Transport:     *mode,
		Addr:          activeAddr,
		UsedFallback:  usedFallback,
		RemoteDir:     *remoteDir,
		OutDir:        *outDir,
		Recursive:     *recursive,
		Suffixes:      splitCSV(*suffixes),
		AlwaysRefresh: refreshMap,
		Streams:       *streams,
		Pipeline:      *pipeline,
		ChunkSize:     *chunkSize,
		ZstdLevel:     *zstdLevel,
		EnableZstd:    !*noZstd,
		Cipher:        *cipherName,
		PSK:           psk,
		Session:       pooled,
	})
	if err != nil {
		log.Fatalf("sync failed: %v", err)
	}

	if *jsonOut {
		b, _ := json.MarshalIndent(stats, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Printf("SYNC_OK transport=%s fallback=%v listed=%d synced=%d skipped=%d total_bytes=%d time=%.3fs speed=%.2f MiB/s\n",
		stats.Transport, stats.UsedFallback, stats.FilesListed, stats.FilesSynced, stats.FilesSkipped,
		stats.TotalBytes, stats.DurationSec, stats.ThroughputMBps)
}

func runPush(args []string) {
	fs := flag.NewFlagSet("push", flag.ExitOnError)
	addr := fs.String("addr", "[::1]:51443", "primary target server address")
	fallbackAddr := fs.String("fallback-addr", "", "optional comma-separated fallback addresses")
	dialTimeout := fs.Duration("dial-timeout", 5*time.Second, "per-candidate dial/probe timeout")
	localFile := fs.String("file", "", "local file path to upload")
	remote := fs.String("remote", "", "destination path relative to server root")
	keysDir := fs.String("keys", "./keys", "directory containing ca.crt, client.crt, client.key, payload.psk")
	mode := fs.String("transport", transport.ModeTCPTLS, "transport mode: tcp-tls or quic")
	streams := fs.Int("streams", 8, "number of parallel streams")
	pipeline := fs.Int("pipeline", 4, "in-flight pipelined chunks per stream")
	cipherName := fs.String("cipher", crypto.CipherAESGCM, "payload AEAD cipher: aes-gcm or chacha20")
	chunkSize := fs.Int64("chunk-size", transfer.DefaultChunkSize, "chunk size in bytes (64KiB..16MiB)")
	zstdLevel := fs.Int("zstd-level", 2, "zstd compression level")
	noZstd := fs.Bool("no-zstd", false, "disable zstd payload compression")
	serverName := fs.String("server-name", "v6beam-server", "TLS server name")
	stealth := fs.Bool("stealth", false, "send SPA knock before dialing stealth QUIC server")
	portHop := fs.Bool("port-hop", false, "derive deterministic time-window target port from payload.psk")
	hopBase := fs.Int("hop-base", transport.DefaultHopBase, "port-hop base port")
	hopSpan := fs.Int("hop-span", transport.DefaultHopSpan, "port-hop port range span")
	hopInterval := fs.Int("hop-interval", transport.DefaultHopInterval, "port-hop window interval seconds")
	jsonOut := fs.Bool("json", false, "output stats as JSON")
	_ = fs.Parse(args)

	if *localFile == "" || *remote == "" {
		log.Fatalf("--file and --remote are required")
	}
	tlsConf, psk := loadClientCreds(*keysDir, *serverName)
	cands, err := buildCandidates(*addr, *fallbackAddr, *portHop, psk, *hopBase, *hopSpan, *hopInterval)
	if err != nil {
		log.Fatalf("%v", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	pooled, activeAddr, usedFallback, err := connectWithFailover(ctx, *mode, cands, *stealth, psk, tlsConf, *streams+4, *dialTimeout)
	if err != nil {
		log.Fatalf("push connect failed: %v", err)
	}
	defer pooled.Close()

	stats, err := transfer.Push(ctx, transfer.PushOptions{
		Transport:  *mode,
		Addr:       activeAddr,
		LocalPath:  *localFile,
		RemotePath: *remote,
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
		log.Fatalf("push failed: %v", err)
	}

	if *jsonOut {
		b, _ := json.MarshalIndent(stats, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Printf("PUSH_OK transport=%s fallback=%v streams=%d size=%d wire=%d chunks=%d(resumed=%d) time=%.3fs speed=%.2f MiB/s sha256=%s\n",
		stats.Transport, usedFallback, stats.Streams, stats.FileSize, stats.WireBytes,
		stats.ChunksTotal, stats.ChunksResumed, stats.DurationSec, stats.ThroughputMBps, stats.FileSHA256[:16])
}

func runPushBatch(args []string) {
	fs := flag.NewFlagSet("push-batch", flag.ExitOnError)
	addr := fs.String("addr", "[::1]:51443", "primary target server address")
	fallbackAddr := fs.String("fallback-addr", "", "optional comma-separated fallback addresses")
	dialTimeout := fs.Duration("dial-timeout", 5*time.Second, "per-candidate dial/probe timeout")
	filesCSV := fs.String("files", "", "comma-separated local file paths to upload")
	remoteDir := fs.String("remote-dir", "", "optional remote destination directory relative to server root")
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

	localFiles := splitCSV(*filesCSV)
	if len(localFiles) == 0 {
		log.Fatalf("--files requires at least one file")
	}
	tlsConf, psk := loadClientCreds(*keysDir, *serverName)
	cands, err := buildCandidates(*addr, *fallbackAddr, *portHop, psk, *hopBase, *hopSpan, *hopInterval)
	if err != nil {
		log.Fatalf("%v", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	pooled, activeAddr, usedFallback, err := connectWithFailover(ctx, *mode, cands, *stealth, psk, tlsConf, *streams+4, *dialTimeout)
	if err != nil {
		log.Fatalf("push-batch connect failed: %v", err)
	}
	defer pooled.Close()

	tStart := time.Now()
	var (
		totalBytes int64
		results    []*transfer.TransferStats
	)
	for _, lf := range localFiles {
		rem := filepath.Base(lf)
		if *remoteDir != "" && *remoteDir != "." {
			rem = filepath.ToSlash(filepath.Join(*remoteDir, rem))
		}
		st, err := transfer.Push(ctx, transfer.PushOptions{
			Transport:  *mode,
			Addr:       activeAddr,
			LocalPath:  lf,
			RemotePath: rem,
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
			log.Fatalf("push-batch failed on %s: %v", lf, err)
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
			"used_fallback":   usedFallback,
			"files":           len(results),
			"total_bytes":     totalBytes,
			"duration_sec":    dur,
			"throughput_mbps": mbps,
			"items":           results,
		}, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Printf("PUSH_BATCH_OK files=%d transport=%s fallback=%v streams=%d pipeline=%d cipher=%s total_bytes=%d time=%.3fs speed=%.2f MiB/s\n",
		len(results), *mode, usedFallback, *streams, *pipeline, *cipherName, totalBytes, dur, mbps)
}

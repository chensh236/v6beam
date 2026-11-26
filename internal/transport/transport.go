package transport

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	ModeQUIC   = "quic"
	ModeTCPTLS = "tcp-tls"
	ModeBoth   = "both"

	defaultPoolMaxIdle = 45 * time.Second
)

// ClientSession represents a client transport session capable of opening parallel streams.
type ClientSession interface {
	OpenStream(ctx context.Context) (io.ReadWriteCloser, error)
	Close() error
}

type pooledEntry struct {
	st       io.ReadWriteCloser
	lastUsed time.Time
}

// PooledSession wraps any ClientSession to reuse already-established warm streams
// across multiple sequential or batched file transfers (eliminates repeated TLS handshakes
// and BBR slow-start across multi-file syncs).
type PooledSession struct {
	inner   ClientSession
	pool    chan pooledEntry
	maxIdle time.Duration
}

func NewPooledSession(inner ClientSession, capacity int) *PooledSession {
	if capacity < 1 {
		capacity = 16
	}
	return &PooledSession{
		inner:   inner,
		pool:    make(chan pooledEntry, capacity),
		maxIdle: defaultPoolMaxIdle,
	}
}

// IsPooled reports whether s is backed by a PooledSession.
func IsPooled(s ClientSession) bool {
	_, ok := s.(*PooledSession)
	return ok
}

// PutWarm places an already-established clean stream into the warm pool.
func (p *PooledSession) PutWarm(st io.ReadWriteCloser) {
	if st == nil {
		return
	}
	select {
	case p.pool <- pooledEntry{st: st, lastUsed: time.Now()}:
	default:
		_ = st.Close()
	}
}

func (p *PooledSession) OpenStream(ctx context.Context) (io.ReadWriteCloser, error) {
	now := time.Now()
	for {
		select {
		case entry := <-p.pool:
			if p.maxIdle > 0 && now.Sub(entry.lastUsed) > p.maxIdle {
				_ = entry.st.Close()
				continue
			}
			return &pooledStream{ReadWriteCloser: entry.st, parent: p}, nil
		default:
			st, err := p.inner.OpenStream(ctx)
			if err != nil {
				return nil, err
			}
			return &pooledStream{ReadWriteCloser: st, parent: p}, nil
		}
	}
}

// DiscardStream closes a broken/dirty stream instead of returning it to the pool.
func DiscardStream(st io.ReadWriteCloser) {
	if st == nil {
		return
	}
	if ps, ok := st.(*pooledStream); ok {
		ps.discard()
		return
	}
	_ = st.Close()
}

func (p *PooledSession) Close() error {
	for {
		select {
		case entry := <-p.pool:
			_ = entry.st.Close()
		default:
			return p.inner.Close()
		}
	}
}

type pooledStream struct {
	io.ReadWriteCloser
	parent *PooledSession
	mu     sync.Mutex
	dirty  bool
	closed bool
}

func (s *pooledStream) discard() {
	s.mu.Lock()
	s.dirty = true
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	_ = s.ReadWriteCloser.Close()
}

func (s *pooledStream) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	dirty := s.dirty
	s.mu.Unlock()

	if dirty {
		return s.ReadWriteCloser.Close()
	}
	select {
	case s.parent.pool <- pooledEntry{st: s.ReadWriteCloser, lastUsed: time.Now()}:
		return nil
	default:
		return s.ReadWriteCloser.Close()
	}
}

// StreamHandler handles an accepted bidirectional stream on the server.
type StreamHandler func(ctx context.Context, stream io.ReadWriteCloser)

func defaultQUICConfig() *quic.Config {
	return &quic.Config{
		MaxIdleTimeout:                 60 * time.Second,
		KeepAlivePeriod:                15 * time.Second,
		InitialStreamReceiveWindow:     8 * 1024 * 1024,
		MaxStreamReceiveWindow:         32 * 1024 * 1024,
		InitialConnectionReceiveWindow: 16 * 1024 * 1024,
		MaxConnectionReceiveWindow:     64 * 1024 * 1024,
		MaxIncomingStreams:             128,
		MaxIncomingUniStreams:          16,
	}
}

// --- QUIC Client ---

type quicClientSession struct {
	conn *quic.Conn
}

func DialQUIC(ctx context.Context, addr string, tlsConf *tls.Config) (ClientSession, error) {
	conn, err := quic.DialAddr(ctx, addr, tlsConf, defaultQUICConfig())
	if err != nil {
		return nil, fmt.Errorf("quic dial %s: %w", addr, err)
	}
	return &quicClientSession{conn: conn}, nil
}

func (s *quicClientSession) OpenStream(ctx context.Context) (io.ReadWriteCloser, error) {
	return s.conn.OpenStreamSync(ctx)
}

func (s *quicClientSession) Close() error {
	return s.conn.CloseWithError(0, "done")
}

// --- TCP-TLS Multi-Stream Client ---

type tcpTLSClientSession struct {
	addr    string
	tlsConf *tls.Config
	dialer  net.Dialer
}

func DialTCPTLS(_ context.Context, addr string, tlsConf *tls.Config) (ClientSession, error) {
	cloned := tlsConf.Clone()
	if cloned.ClientSessionCache == nil {
		cloned.ClientSessionCache = tls.NewLRUClientSessionCache(64)
	}
	d := net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			tuneTCPConn(c)
			return nil
		},
	}
	return &tcpTLSClientSession{
		addr:    addr,
		tlsConf: cloned,
		dialer:  d,
	}, nil
}

func (s *tcpTLSClientSession) OpenStream(ctx context.Context) (io.ReadWriteCloser, error) {
	rawConn, err := s.dialer.DialContext(ctx, "tcp", s.addr)
	if err != nil {
		return nil, fmt.Errorf("tcp dial %s: %w", s.addr, err)
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	tlsConn := tls.Client(rawConn, s.tlsConf)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("tls handshake %s: %w", s.addr, err)
	}
	return tlsConn, nil
}

func (s *tcpTLSClientSession) Close() error {
	return nil
}

// Dial selects the requested transport engine.
func Dial(ctx context.Context, mode, addr string, tlsConf *tls.Config) (ClientSession, error) {
	switch mode {
	case ModeQUIC:
		return DialQUIC(ctx, addr, tlsConf)
	case ModeTCPTLS:
		return DialTCPTLS(ctx, addr, tlsConf)
	default:
		return nil, fmt.Errorf("unsupported transport mode: %q (use quic or tcp-tls)", mode)
	}
}

// --- Server Listeners ---

// ServeQUICWithOptions listens for QUIC over dual-stack udp with optional zero-overhead SPA stealth gating.
func ServeQUICWithOptions(ctx context.Context, listenAddr string, tlsConf *tls.Config, stealthPSK []byte, handler StreamHandler) error {
	rawConn, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return fmt.Errorf("udp listen %s: %w", listenAddr, err)
	}
	pconn := rawConn
	if len(stealthPSK) > 0 {
		pconn = NewStealthPacketConn(rawConn, stealthPSK)
	}
	tr := &quic.Transport{Conn: pconn}
	ln, err := tr.Listen(tlsConf, defaultQUICConfig())
	if err != nil {
		_ = pconn.Close()
		return fmt.Errorf("quic listen %s: %w", listenAddr, err)
	}
	var activeConns sync.WaitGroup
	go func() {
		<-ctx.Done()
		// Stop accepting new QUIC connections immediately, then allow active transfers
		// up to 30s to drain before tearing down the underlying transport.
		_ = ln.Close()
		done := make(chan struct{})
		go func() {
			activeConns.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
		}
		_ = tr.Close()
	}()
	for {
		conn, err := ln.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("quic accept: %w", err)
		}
		activeConns.Add(1)
		go func(c *quic.Conn) {
			defer activeConns.Done()
			connCtx := c.Context()
			for {
				st, err := c.AcceptStream(connCtx)
				if err != nil {
					return
				}
				go handler(connCtx, st)
			}
		}(conn)
	}
}

func ServeQUIC(ctx context.Context, listenAddr string, tlsConf *tls.Config, handler StreamHandler) error {
	return ServeQUICWithOptions(ctx, listenAddr, tlsConf, nil, handler)
}

// SendSPAKnock transmits redundant SPA authorization datagrams before dialing a stealth QUIC server.
func SendSPAKnock(addr string, psk []byte, copies int) error {
	if copies < 1 {
		copies = 2
	}
	conn, err := net.DialTimeout("udp", addr, 5*time.Second)
	if err != nil {
		return fmt.Errorf("spa udp dial %s: %w", addr, err)
	}
	defer conn.Close()
	for i := 0; i < copies; i++ {
		var nonce [16]byte
		_, _ = cryptoRandRead(nonce[:])
		pkt := BuildSPAPacket(psk, nonce, time.Now())
		if _, err := conn.Write(pkt); err != nil {
			return err
		}
		if i+1 < copies {
			time.Sleep(25 * time.Millisecond)
		}
	}
	return nil
}

func ServeTCPTLS(ctx context.Context, listenAddr string, tlsConf *tls.Config, handler StreamHandler) error {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			tuneTCPConn(c)
			return nil
		},
	}
	rawLn, err := lc.Listen(ctx, "tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("tcp listen %s: %w", listenAddr, err)
	}
	tlsLn := tls.NewListener(rawLn, tlsConf)
	go func() {
		<-ctx.Done()
		_ = tlsLn.Close()
	}()
	for {
		conn, err := tlsLn.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("tcp-tls accept: %w", err)
		}
		go func(c net.Conn) {
			if tc, ok := c.(*tls.Conn); ok {
				if err := tc.HandshakeContext(ctx); err != nil {
					_ = c.Close()
					return
				}
			}
			handler(ctx, c)
		}(conn)
	}
}

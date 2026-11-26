package transport

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	ModeQUIC   = "quic"
	ModeTCPTLS = "tcp-tls"
	ModeBoth   = "both"
)

// ClientSession represents a client transport session capable of opening parallel streams.
type ClientSession interface {
	OpenStream(ctx context.Context) (io.ReadWriteCloser, error)
	Close() error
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
		tlsConf: tlsConf.Clone(),
		dialer:  d,
	}, nil
}

func (s *tcpTLSClientSession) OpenStream(ctx context.Context) (io.ReadWriteCloser, error) {
	rawConn, err := s.dialer.DialContext(ctx, "tcp6", s.addr)
	if err != nil {
		return nil, fmt.Errorf("tcp6 dial %s: %w", s.addr, err)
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

// ServeQUICWithOptions listens for QUIC over udp6 with optional zero-overhead SPA stealth gating.
func ServeQUICWithOptions(ctx context.Context, listenAddr string, tlsConf *tls.Config, stealthPSK []byte, handler StreamHandler) error {
	rawConn, err := net.ListenPacket("udp6", listenAddr)
	if err != nil {
		return fmt.Errorf("udp6 listen %s: %w", listenAddr, err)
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
	go func() {
		<-ctx.Done()
		_ = ln.Close()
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
		go func(c *quic.Conn) {
			for {
				st, err := c.AcceptStream(ctx)
				if err != nil {
					return
				}
				go handler(ctx, st)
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
	conn, err := net.DialTimeout("udp6", addr, 5*time.Second)
	if err != nil {
		return fmt.Errorf("spa udp6 dial %s: %w", addr, err)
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
	rawLn, err := lc.Listen(ctx, "tcp6", listenAddr)
	if err != nil {
		return fmt.Errorf("tcp6 listen %s: %w", listenAddr, err)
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

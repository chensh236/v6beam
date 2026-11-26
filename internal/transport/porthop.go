package transport

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

func cryptoRandRead(b []byte) (int, error) {
	return rand.Read(b)
}

const (
	DefaultHopBase     = 51000
	DefaultHopSpan     = 4000
	DefaultHopInterval = 600 // seconds (10 minutes)

	spaMagic          = "V6B1"
	spaPacketLen      = 4 + 8 + 16 + 32 // magic + unix_ts + nonce + hmac-sha256
	spaSkewWindowSec  = 60
	spaPeerLeaseTTL   = 5 * time.Minute
)

// DeriveHopPorts computes deterministic current and previous-window UDP/TCP ports
// from a shared PSK and UTC time slot. Zero extra RTT and zero data-path overhead.
func DeriveHopPorts(psk []byte, basePort, span, intervalSec int, now time.Time) (int, int) {
	if basePort < 1024 || basePort > 60000 {
		basePort = DefaultHopBase
	}
	if span < 16 || basePort+span > 65535 {
		span = DefaultHopSpan
	}
	if intervalSec < 30 {
		intervalSec = DefaultHopInterval
	}
	slot := now.UTC().Unix() / int64(intervalSec)
	return deriveSlotPort(psk, basePort, span, slot), deriveSlotPort(psk, basePort, span, slot-1)
}

func deriveSlotPort(psk []byte, basePort, span int, slot int64) int {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte("v6beam-porthop-v1"))
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], uint64(slot))
	mac.Write(sb[:])
	sum := mac.Sum(nil)
	v := binary.BigEndian.Uint32(sum[:4])
	return basePort + int(v%uint32(span))
}

// ReplaceHostPort substitutes the port of an IPv6 "[host]:port" string cleanly.
func ReplaceHostPort(addr string, port int) (string, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("split host/port %q: %w", addr, err)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// BuildSPAPacket constructs a Single Packet Authorization (SPA) knock datagram
// bound to a shared PSK, timestamp, and 16-byte nonce (replay protected).
func BuildSPAPacket(psk []byte, nonce [16]byte, now time.Time) []byte {
	var pkt [spaPacketLen]byte
	copy(pkt[0:4], spaMagic)
	binary.BigEndian.PutUint64(pkt[4:12], uint64(now.UTC().Unix()))
	copy(pkt[12:28], nonce[:])
	mac := hmac.New(sha256.New, psk)
	mac.Write(pkt[0:28])
	copy(pkt[28:60], mac.Sum(nil))
	return pkt[:]
}

// VerifySPAPacket validates an SPA knock packet against PSK and clock skew window.
func VerifySPAPacket(psk []byte, pkt []byte, now time.Time) (string, bool) {
	if len(pkt) != spaPacketLen || string(pkt[0:4]) != spaMagic {
		return "", false
	}
	ts := int64(binary.BigEndian.Uint64(pkt[4:12]))
	diff := now.UTC().Unix() - ts
	if diff < -spaSkewWindowSec || diff > spaSkewWindowSec {
		return "", false
	}
	mac := hmac.New(sha256.New, psk)
	mac.Write(pkt[0:28])
	expected := mac.Sum(nil)
	if !hmac.Equal(expected, pkt[28:60]) {
		return "", false
	}
	return string(pkt[12:28]), true
}

// StealthPacketConn wraps a net.PacketConn so unauthorized UDP packets from unknown
// peers are silently dropped at the socket layer until a valid SPA knock is received.
// Once authorized, peer IPv6 packets pass through with zero framing or throughput overhead.
type StealthPacketConn struct {
	net.PacketConn
	psk        []byte
	mu         sync.RWMutex
	allowedIPs map[string]time.Time
	seenNonces map[string]time.Time
}

func NewStealthPacketConn(inner net.PacketConn, psk []byte) *StealthPacketConn {
	return &StealthPacketConn{
		PacketConn: inner,
		psk:        append([]byte(nil), psk...),
		allowedIPs: make(map[string]time.Time),
		seenNonces: make(map[string]time.Time),
	}
}

func peerIPKey(addr net.Addr) string {
	if ua, ok := addr.(*net.UDPAddr); ok && ua.IP != nil {
		return ua.IP.String()
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err == nil {
		return host
	}
	return addr.String()
}

func (s *StealthPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := s.PacketConn.ReadFrom(p)
		if err != nil {
			return n, addr, err
		}
		now := time.Now()
		ipKey := peerIPKey(addr)

		// Fast path: check if packet is an SPA knock (always accepted to open/renew lease)
		if n == spaPacketLen && string(p[0:4]) == spaMagic {
			if nonceKey, ok := VerifySPAPacket(s.psk, p[:n], now); ok {
				s.mu.Lock()
				if _, replay := s.seenNonces[nonceKey]; !replay {
					s.seenNonces[nonceKey] = now.Add(2 * spaSkewWindowSec * time.Second)
					s.allowedIPs[ipKey] = now.Add(spaPeerLeaseTTL)
				}
				// Periodic lightweight cleanup
				if len(s.seenNonces) > 256 {
					for k, exp := range s.seenNonces {
						if now.After(exp) {
							delete(s.seenNonces, k)
						}
					}
				}
				s.mu.Unlock()
			}
			continue // Never forward SPA packet into QUIC stack
		}

		// Data path: fast RLock check; only upgrade to write lock when lease < half TTL.
		s.mu.RLock()
		exp, ok := s.allowedIPs[ipKey]
		s.mu.RUnlock()
		if ok && now.Before(exp) {
			if exp.Sub(now) < spaPeerLeaseTTL/2 {
				s.mu.Lock()
				s.allowedIPs[ipKey] = now.Add(spaPeerLeaseTTL)
				s.mu.Unlock()
			}
			return n, addr, nil
		}
		if ok {
			s.mu.Lock()
			if curExp, still := s.allowedIPs[ipKey]; still && !now.Before(curExp) {
				delete(s.allowedIPs, ipKey)
			}
			s.mu.Unlock()
		}
		// Unauthorized source: silently drop!
	}
}

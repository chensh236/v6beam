package transport

import (
	"crypto/rand"
	"net"
	"testing"
	"time"
)

func TestDeriveHopPortsDeterministicAndBounded(t *testing.T) {
	psk := make([]byte, 32)
	for i := range psk {
		psk[i] = byte(i + 1)
	}
	t0 := time.Unix(1795700000, 0).UTC()
	cur1, prev1 := DeriveHopPorts(psk, 51000, 4000, 600, t0)
	cur2, prev2 := DeriveHopPorts(psk, 51000, 4000, 600, t0.Add(30*time.Second))
	if cur1 != cur2 || prev1 != prev2 {
		t.Fatalf("ports changed within same window: (%d,%d) vs (%d,%d)", cur1, prev1, cur2, prev2)
	}
	if cur1 < 51000 || cur1 >= 55000 || prev1 < 51000 || prev1 >= 55000 {
		t.Fatalf("ports out of range: cur=%d prev=%d", cur1, prev1)
	}
	// Next slot's previous port must equal current slot's port
	curNext, prevNext := DeriveHopPorts(psk, 51000, 4000, 600, t0.Add(600*time.Second))
	if prevNext != cur1 {
		t.Fatalf("continuity broken: next.prev=%d != cur=%d (next.cur=%d)", prevNext, cur1, curNext)
	}
}

func TestStealthSPAKnockAndSilentDrop(t *testing.T) {
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)

	srvRaw, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("udp6 loopback unavailable: %v", err)
	}
	defer srvRaw.Close()
	stealth := NewStealthPacketConn(srvRaw, psk)

	cli, err := net.Dial("udp6", srvRaw.LocalAddr().String())
	if err != nil {
		t.Fatalf("dial udp6: %v", err)
	}
	defer cli.Close()

	// 1. Unauthorized payload must be silently dropped
	_, _ = cli.Write([]byte("unauthorized-probe"))
	// 2. Valid SPA knock opens lease for peer IPv6
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	_, _ = cli.Write(BuildSPAPacket(psk, nonce, time.Now()))
	// 3. Subsequent data packet passes straight through with zero overhead
	want := "hello-after-spa"
	_, _ = cli.Write([]byte(want))

	_ = srvRaw.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, _, err := stealth.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom failed: %v", err)
	}
	if string(buf[:n]) != want {
		t.Fatalf("got %q, want %q", string(buf[:n]), want)
	}
}

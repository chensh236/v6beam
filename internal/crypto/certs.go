package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const ALPNProto = "v6beam/1"

// GenerateKeyBundle creates an Ed25519 CA, server cert, client cert, and a 32-byte PSK.
func GenerateKeyBundle(outDir string, hostsCSV string) error {
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", outDir, err)
	}

	caPub, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate ca key: %w", err)
	}
	caSerial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "v6beam-ca"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caPriv)
	if err != nil {
		return fmt.Errorf("create ca cert: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}

	if err := writeCertKey(outDir, "ca", caDER, caPriv); err != nil {
		return err
	}

	// Server certificate
	srvPub, srvPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	srvSerial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	srvTmpl := &x509.Certificate{
		SerialNumber: srvSerial,
		Subject:      pkix.Name{CommonName: "v6beam-server"},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"v6beam-server", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("::1"), net.ParseIP("127.0.0.1")},
	}
	for _, h := range strings.Split(hostsCSV, ",") {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			srvTmpl.IPAddresses = append(srvTmpl.IPAddresses, ip)
		} else {
			srvTmpl.DNSNames = append(srvTmpl.DNSNames, h)
		}
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, srvPub, caPriv)
	if err != nil {
		return fmt.Errorf("create server cert: %w", err)
	}
	if err := writeCertKey(outDir, "server", srvDER, srvPriv); err != nil {
		return err
	}

	// Client certificate
	cliPub, cliPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	cliSerial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	cliTmpl := &x509.Certificate{
		SerialNumber: cliSerial,
		Subject:      pkix.Name{CommonName: "v6beam-client"},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, cliPub, caPriv)
	if err != nil {
		return fmt.Errorf("create client cert: %w", err)
	}
	if err := writeCertKey(outDir, "client", cliDER, cliPriv); err != nil {
		return err
	}

	// 32-byte payload AEAD PSK
	psk := make([]byte, 32)
	if _, err := rand.Read(psk); err != nil {
		return err
	}
	pskPath := filepath.Join(outDir, "payload.psk")
	if err := os.WriteFile(pskPath, []byte(hex.EncodeToString(psk)+"\n"), 0o600); err != nil {
		return err
	}
	return nil
}

func writeCertKey(dir, name string, der []byte, priv ed25519.PrivateKey) error {
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(dir, name+".crt"), certPEM, 0o644); err != nil {
		return err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	if err := os.WriteFile(filepath.Join(dir, name+".key"), keyPEM, 0o600); err != nil {
		return err
	}
	return nil
}

// LoadPSK loads a 32-byte hex-encoded pre-shared key from disk.
func LoadPSK(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read psk: %w", err)
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("decode psk hex: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("psk must be 32 bytes, got %d", len(key))
	}
	return key, nil
}

// LoadServerTLS builds a TLS 1.3 mTLS server configuration.
func LoadServerTLS(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load server keypair: %w", err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("invalid ca pem")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		NextProtos:   []string{ALPNProto},
	}, nil
}

// LoadClientTLS builds a TLS 1.3 mTLS client configuration.
// serverName defaults to "v6beam-server" so direct IPv6 literals work cleanly with pinned CA.
func LoadClientTLS(certFile, keyFile, caFile, serverName string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load client keypair: %w", err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("invalid ca pem")
	}
	if serverName == "" {
		serverName = "v6beam-server"
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		ServerName:   serverName,
		NextProtos:   []string{ALPNProto},
	}, nil
}

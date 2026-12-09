package tlspolicy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestRequireLoopbackForInsecure(t *testing.T) {
	allowed := []string{
		"https://localhost:8443",
		"https://LOCALHOST",
		"https://127.0.0.1:8443",
		"https://127.10.0.5",
		"https://[::1]:8443",
	}
	for _, u := range allowed {
		if err := RequireLoopbackForInsecure(u); err != nil {
			t.Errorf("%s: unexpected error: %v", u, err)
		}
	}

	rejected := []string{
		"https://arkfile.net",
		"https://192.168.1.10:8443",
		"https://localhost.evil.example",
		"https://[2001:db8::1]",
		"",
	}
	for _, u := range rejected {
		if err := RequireLoopbackForInsecure(u); err == nil {
			t.Errorf("%s: expected rejection", u)
		}
	}
}

func TestClientTLSConfigKeyExchange(t *testing.T) {
	cert, roots := generateTestCert(t)

	for _, tc := range []struct {
		name         string
		serverGroups []tls.CurveID
		serverMaxVer uint16
		wantGroup    tls.CurveID // Zero means the handshake must fail.
	}{
		{"prefer hybrid", []tls.CurveID{tls.CurveP384, tls.X25519MLKEM768}, tls.VersionTLS13, tls.X25519MLKEM768},
		{"P-384 fallback", []tls.CurveID{tls.CurveP384}, tls.VersionTLS13, tls.CurveP384},
		{"reject plain X25519 server", []tls.CurveID{tls.X25519}, tls.VersionTLS13, 0},
		{"reject P-256 server", []tls.CurveID{tls.CurveP256}, tls.VersionTLS13, 0},
		{"reject TLS 1.2 server", []tls.CurveID{tls.CurveP384}, tls.VersionTLS12, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
				Certificates:     []tls.Certificate{cert},
				CurvePreferences: tc.serverGroups,
				MaxVersion:       tc.serverMaxVer,
			})
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}()

			clientTLS := ClientTLSConfig(false)
			clientTLS.RootCAs = roots
			clientTLS.ServerName = "localhost"

			dialer := &net.Dialer{Timeout: time.Second}
			conn, err := tls.DialWithDialer(dialer, "tcp", ln.Addr().String(), clientTLS)
			if tc.wantGroup == 0 {
				if err == nil {
					conn.Close()
					t.Fatal("expected TLS handshake failure")
				}
				<-done
				return
			}
			if err != nil {
				t.Fatalf("unexpected TLS handshake error: %v", err)
			}
			defer conn.Close()
			if got := conn.ConnectionState().CurveID; got != tc.wantGroup {
				t.Fatalf("negotiated group %v, want %v", got, tc.wantGroup)
			}
			<-done
		})
	}
}

func generateTestCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"localhost"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots
}

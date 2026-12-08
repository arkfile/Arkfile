package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

func TestServerTLSKeyExchange(t *testing.T) {
	certFile, keyFile, roots := testTLSCertificate(t)
	server := echo.New()
	server.GET("/", func(c echo.Context) error { return c.NoContent(http.StatusNoContent) })
	require.NoError(t, ConfigureHTTPSServer(server.TLSServer, "127.0.0.1:0", certFile, keyFile))
	go func() { _ = server.StartServer(server.TLSServer) }()
	t.Cleanup(func() { _ = server.Close() })
	require.Eventually(t, func() bool { return server.TLSListenerAddr() != nil }, time.Second, time.Millisecond)
	url := "https://" + server.TLSListenerAddr().String()

	for _, tc := range []struct {
		name       string
		groups     []tls.CurveID
		maxVersion uint16
		wantGroup  tls.CurveID // Zero means the handshake must fail.
	}{
		{"prefer hybrid", []tls.CurveID{tls.CurveP384, tls.X25519MLKEM768}, tls.VersionTLS13, tls.X25519MLKEM768},
		{"P-384 fallback", []tls.CurveID{tls.CurveP384}, tls.VersionTLS13, tls.CurveP384},
		{"no plain X25519", []tls.CurveID{tls.X25519}, tls.VersionTLS13, 0},
		{"no P-256", []tls.CurveID{tls.CurveP256}, tls.VersionTLS13, 0},
		{"no TLS 1.2", []tls.CurveID{tls.CurveP384}, tls.VersionTLS12, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport := &http.Transport{
				ForceAttemptHTTP2: true,
				TLSClientConfig: &tls.Config{
					RootCAs:          roots,
					ServerName:       "localhost",
					CurvePreferences: tc.groups,
					MaxVersion:       tc.maxVersion,
				},
			}
			t.Cleanup(transport.CloseIdleConnections)
			client := &http.Client{Transport: transport, Timeout: time.Second}
			resp, err := client.Get(url)
			if resp != nil {
				defer resp.Body.Close()
			}
			if tc.wantGroup == 0 {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, http.StatusNoContent, resp.StatusCode)
			require.Equal(t, 2, resp.ProtoMajor)
			require.Equal(t, tc.wantGroup, resp.TLS.CurveID)
		})
	}
}

func testTLSCertificate(t *testing.T) (certFile, keyFile string, roots *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"localhost"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)

	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	require.NoError(t, os.WriteFile(certFile, certPEM, 0600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600))
	roots = x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(certPEM))
	return certFile, keyFile, roots
}

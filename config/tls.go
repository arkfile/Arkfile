package config

import (
	"crypto/tls"
	"net/http"
)

// ConfigureHTTPSServer loads the certificate and applies the Caddyfiles' TLS policy.
func ConfigureHTTPSServer(server *http.Server, address, certFile, keyFile string) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	server.Addr = address
	server.TLSConfig = &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384},
		NextProtos:       []string{"h2", "http/1.1"},
	}
	return nil
}

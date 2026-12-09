// Package tlspolicy holds TLS rules shared by the Arkfile CLI tools.
package tlspolicy

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// ClientTLSConfig returns the standard TLS 1.3 client configuration for
// Arkfile CLI tools, restricting key exchange to X25519MLKEM768 or P-384.
func ClientTLSConfig(insecureSkipVerify bool) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: insecureSkipVerify,
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384},
	}
}

// RequireLoopbackForInsecure returns an error unless serverURL names a
// loopback host. Skipping certificate verification against any other host
// lets a network attacker take the session tokens and MFA codes in transit.
func RequireLoopbackForInsecure(serverURL string) error {
	parsed, err := url.Parse(serverURL)
	if err != nil {
		return fmt.Errorf("--tls-insecure: invalid server URL: %w", err)
	}
	host := parsed.Hostname()
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("--tls-insecure is only allowed for localhost or loopback addresses, not %q; install the server's certificate as trusted instead", host)
}

package checks

import (
	"crypto/tls"
	"fmt"

	"github.com/boyvinall/go-testssl/internal/cipherdb"
	"github.com/boyvinall/go-testssl/internal/config"
	"github.com/boyvinall/go-testssl/internal/probe"
)

// probeOpts builds a probe.Options from a config.Config.
func probeOpts(cfg *config.Config) probe.Options {
	return probe.Options{
		Host:    cfg.Host,
		IP:      cfg.IP,
		Port:    cfg.Port,
		Timeout: 0, // uses probe default
	}
}

// cipherName returns a human-readable name for a cipher suite ID.
func cipherName(id uint16) string {
	// Check our database first.
	if s := cipherdb.ByID(id); s != nil {
		return s.OpenSSL
	}
	// Fall back to Go's built-in names.
	for _, cs := range tls.CipherSuites() {
		if cs.ID == id {
			return cs.Name
		}
	}
	for _, cs := range tls.InsecureCipherSuites() {
		if cs.ID == id {
			return cs.Name
		}
	}
	return fmt.Sprintf("0x%04X", id)
}

// tlsVersionName returns a human-readable TLS version string.
func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLSv1.0"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS13:
		return "TLSv1.3"
	default:
		return fmt.Sprintf("0x%04X", v)
	}
}

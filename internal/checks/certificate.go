package checks

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/boyvinall/go-testssl/internal/config"
	"github.com/boyvinall/go-testssl/internal/output"
	"github.com/boyvinall/go-testssl/internal/probe"
	"github.com/boyvinall/go-testssl/internal/result"
)

// RunServerDefaults displays certificate info and server TLS defaults.
// Corresponds to testssl.sh's run_server_defaults() / -S flag.
func RunServerDefaults(cfg *config.Config, sink output.Sink) error {
	sink.SectionHeader("Testing server defaults (rating)")

	opts := probeOpts(cfg)
	opts.InsecureSkipVerify = true

	certs, state, err := probe.GetCertChain(opts)
	if err != nil {
		sink.Finding(result.Finding{
			ID:      "cert",
			Title:   "Certificate",
			Finding: fmt.Sprintf("Could not retrieve: %v", err),
			Level:   result.SeverityCritical,
		})
		return err
	}

	if len(certs) == 0 {
		sink.Finding(result.Finding{
			ID:      "cert",
			Title:   "Certificate",
			Finding: "No certificate received",
			Level:   result.SeverityCritical,
		})
		return nil
	}

	leaf := certs[0]

	// ── Protocol and cipher negotiated ────────────────────────────────────
	sink.Finding(result.Finding{
		ID:      "TLS_version_offered",
		Title:   "TLS version offered",
		Finding: tlsVersionName(state.Version),
		Level:   result.SeverityInfo,
	})
	sink.Finding(result.Finding{
		ID:      "cipher_offered",
		Title:   "Cipher offered",
		Finding: cipherName(state.CipherSuite),
		Level:   result.SeverityInfo,
	})

	// ── Certificate: basic info ────────────────────────────────────────────
	sink.Finding(result.Finding{
		ID:      "cert_subject",
		Title:   "Subject",
		Finding: leaf.Subject.String(),
		Level:   result.SeverityInfo,
	})

	// SANs
	sans := leaf.DNSNames
	if len(leaf.IPAddresses) > 0 {
		for _, ip := range leaf.IPAddresses {
			sans = append(sans, ip.String())
		}
	}
	sanStr := strings.Join(sans, " ")
	if sanStr == "" {
		sanStr = "(none)"
	}
	sink.Finding(result.Finding{
		ID:      "cert_SANs",
		Title:   "Subject Alternative Names",
		Finding: sanStr,
		Level:   result.SeverityInfo,
	})

	sink.Finding(result.Finding{
		ID:      "cert_issuer",
		Title:   "Issuer",
		Finding: leaf.Issuer.String(),
		Level:   result.SeverityInfo,
	})

	// ── Validity period ───────────────────────────────────────────────────
	notBefore := leaf.NotBefore.UTC().Format("2006-01-02 15:04 UTC")
	notAfter := leaf.NotAfter.UTC().Format("2006-01-02 15:04 UTC")
	daysLeft := int(time.Until(leaf.NotAfter).Hours() / 24)

	sink.Finding(result.Finding{
		ID:      "cert_notBefore",
		Title:   "Not valid before",
		Finding: notBefore,
		Level:   result.SeverityInfo,
	})

	var expiryLevel result.Severity
	var expiryDetail string
	switch {
	case daysLeft < 0:
		expiryLevel = result.SeverityCritical
		expiryDetail = fmt.Sprintf("%s -- EXPIRED %d days ago!", notAfter, -daysLeft)
	case daysLeft < 10:
		expiryLevel = result.SeverityCritical
		expiryDetail = fmt.Sprintf("%s (%d days left) -- CRITICAL", notAfter, daysLeft)
	case daysLeft < 30:
		expiryLevel = result.SeverityHigh
		expiryDetail = fmt.Sprintf("%s (%d days left) -- HIGH", notAfter, daysLeft)
	case daysLeft < 60:
		expiryLevel = result.SeverityMedium
		expiryDetail = fmt.Sprintf("%s (%d days left) -- WARNING", notAfter, daysLeft)
	default:
		expiryLevel = result.SeverityOK
		expiryDetail = fmt.Sprintf("%s (%d days left)", notAfter, daysLeft)
	}
	sink.Finding(result.Finding{
		ID:      "cert_notAfter",
		Title:   "Not valid after",
		Finding: expiryDetail,
		Level:   expiryLevel,
	})

	// ── Key info ──────────────────────────────────────────────────────────
	keyType, keyBits := pubKeyInfo(leaf)
	var keyLevel result.Severity
	keyDetail := fmt.Sprintf("%s %d bit", keyType, keyBits)
	switch keyType {
	case "RSA":
		if keyBits < 2048 {
			keyLevel = result.SeverityCritical
			keyDetail += " -- insufficient (< 2048)"
		} else {
			keyLevel = result.SeverityOK
		}
	case "EC":
		if keyBits < 224 {
			keyLevel = result.SeverityHigh
			keyDetail += " -- weak curve"
		} else {
			keyLevel = result.SeverityOK
		}
	default:
		keyLevel = result.SeverityInfo
	}
	sink.Finding(result.Finding{
		ID:      "cert_key",
		Title:   "Key type / size",
		Finding: keyDetail,
		Level:   keyLevel,
	})

	// ── Signature algorithm ────────────────────────────────────────────────
	sigAlg := leaf.SignatureAlgorithm.String()
	sigLevel := result.SeverityOK
	if strings.Contains(strings.ToLower(sigAlg), "md5") || strings.Contains(strings.ToLower(sigAlg), "sha1") {
		sigLevel = result.SeverityHigh
		sigAlg += " -- WEAK"
	}
	sink.Finding(result.Finding{
		ID:      "cert_signAlgorithm",
		Title:   "Signature Algorithm",
		Finding: sigAlg,
		Level:   sigLevel,
	})

	// ── Fingerprint ───────────────────────────────────────────────────────
	fp := sha256.Sum256(leaf.Raw)
	fpStr := hex.EncodeToString(fp[:])
	formatted := make([]byte, 0, len(fpStr)+len(fpStr)/2)
	for i, c := range fpStr {
		if i > 0 && i%2 == 0 {
			formatted = append(formatted, ':')
		}
		formatted = append(formatted, byte(c))
	}
	sink.Finding(result.Finding{
		ID:      "cert_fingerprintSHA256",
		Title:   "Fingerprint / Serial",
		Finding: fmt.Sprintf("SHA256:%s", string(formatted)),
		Level:   result.SeverityInfo,
	})

	// ── Trust / chain ─────────────────────────────────────────────────────
	verifyOpts := x509.VerifyOptions{
		Intermediates: x509.NewCertPool(),
	}
	for _, c := range certs[1:] {
		verifyOpts.Intermediates.AddCert(c)
	}
	verifyOpts.DNSName = cfg.Host
	_, verifyErr := leaf.Verify(verifyOpts)
	if verifyErr != nil {
		sink.Finding(result.Finding{
			ID:      "cert_chain_of_trust",
			Title:   "Chain of trust",
			Finding: fmt.Sprintf("FAILED: %v", verifyErr),
			Level:   result.SeverityCritical,
		})
	} else {
		sink.Finding(result.Finding{
			ID:      "cert_chain_of_trust",
			Title:   "Chain of trust",
			Finding: "OK (trusted)",
			Level:   result.SeverityOK,
		})
	}

	// ── OCSP stapling ─────────────────────────────────────────────────────
	if len(state.OCSPResponse) > 0 {
		sink.Finding(result.Finding{
			ID:      "OCSP_stapling",
			Title:   "OCSP stapling",
			Finding: "offered",
			Level:   result.SeverityOK,
		})
	} else {
		sink.Finding(result.Finding{
			ID:      "OCSP_stapling",
			Title:   "OCSP stapling",
			Finding: "not offered",
			Level:   result.SeverityInfo,
		})
	}

	// ── Certificate chain depth ───────────────────────────────────────────
	sink.Finding(result.Finding{
		ID:      "cert_chain_count",
		Title:   "Certificate chain",
		Finding: fmt.Sprintf("%d cert(s) in chain", len(certs)),
		Level:   result.SeverityInfo,
	})

	return nil
}

// ── helpers ────────────────────────────────────────────────────────────────────

func pubKeyInfo(cert *x509.Certificate) (keyType string, bits int) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", pub.N.BitLen()
	case *ecdsa.PublicKey:
		return "EC", pub.Curve.Params().BitSize
	default:
		return fmt.Sprintf("%T", cert.PublicKey), 0
	}
}

// RunServerPreference checks which protocol+cipher the server prefers.
// Corresponds to testssl.sh's run_server_preference() / -P flag.
func RunServerPreference(cfg *config.Config, sink output.Sink) error {
	sink.SectionHeader("Testing server preferences")

	opts := probeOpts(cfg)
	opts.InsecureSkipVerify = true

	conn, state, err := probe.Dial(opts)
	if err != nil {
		return err
	}
	_ = conn.Close()

	sink.Finding(result.Finding{
		ID:      "server_preference_protocol",
		Title:   "Has server cipher order?",
		Finding: tlsVersionName(state.Version) + " -- " + cipherName(state.CipherSuite),
		Level:   result.SeverityInfo,
	})

	// Check if server enforces its own order by offering two different cipher lists
	// and seeing if the server always picks the same one.
	preferA := probeWithPreference(opts, []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384})
	preferB := probeWithPreference(opts, []uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256})

	if preferA != 0 && preferA == preferB {
		sink.Finding(result.Finding{
			ID:      "server_cipher_order",
			Title:   "Cipher order",
			Finding: fmt.Sprintf("server -- %s", cipherName(preferA)),
			Level:   result.SeverityOK,
		})
	} else if preferA != preferB {
		sink.Finding(result.Finding{
			ID:      "server_cipher_order",
			Title:   "Cipher order",
			Finding: "client -- server follows client preference",
			Level:   result.SeverityInfo,
		})
	}

	return nil
}

func probeWithPreference(opts probe.Options, ciphers []uint16) uint16 {
	o := opts
	o.CipherSuites = ciphers
	conn, state, err := probe.Dial(o)
	if err != nil {
		return 0
	}
	_ = conn.Close()
	return state.CipherSuite
}

// RunForwardSecrecy checks forward secrecy / PFS settings.
// Corresponds to testssl.sh's run_fs() / -f flag.
func RunForwardSecrecy(cfg *config.Config, sink output.Sink) error {
	sink.SectionHeader("Testing forward secrecy (FS)")

	opts := probeOpts(cfg)
	opts.InsecureSkipVerify = true

	// Probe for ECDHE ciphers.
	ecdheCiphers := []uint16{
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
	}

	var fsOffered []string
	for _, c := range ecdheCiphers {
		_, ok, _ := probe.ProbeCipher(opts, c)
		if ok {
			fsOffered = append(fsOffered, cipherName(c))
		}
	}

	if len(fsOffered) > 0 {
		sink.Finding(result.Finding{
			ID:      "FS",
			Title:   "Forward Secrecy",
			Finding: fmt.Sprintf("ECDHE offered: %s", strings.Join(fsOffered, ", ")),
			Level:   result.SeverityOK,
		})
	} else {
		sink.Finding(result.Finding{
			ID:      "FS",
			Title:   "Forward Secrecy",
			Finding: "not offered -- VULNERABLE to key compromise impersonation",
			Level:   result.SeverityMedium,
		})
	}

	// TLS 1.3 always has FS.
	if ok, _, _ := probe.ProbeVersion(opts, tls.VersionTLS13); ok {
		sink.Finding(result.Finding{
			ID:      "FS_TLS13",
			Title:   "TLS 1.3",
			Finding: "has PFS by design (key shares)",
			Level:   result.SeverityOK,
		})
	}

	return nil
}

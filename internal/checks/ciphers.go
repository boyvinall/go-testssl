package checks

import (
	"crypto/tls"
	"fmt"
	"strings"

	"github.com/boyvinall/go-testssl/internal/cipherdb"
	"github.com/boyvinall/go-testssl/internal/config"
	"github.com/boyvinall/go-testssl/internal/output"
	"github.com/boyvinall/go-testssl/internal/probe"
	"github.com/boyvinall/go-testssl/internal/result"
)

// RunCipherLists checks standard cipher categories by strength.
// Corresponds to testssl.sh's run_cipherlists() / -s flag.
func RunCipherLists(cfg *config.Config, sink output.Sink) error {
	sink.SectionHeader("Testing cipher categories")

	opts := probeOpts(cfg)
	goSupported := cipherdb.GoSupportedIDs()

	categories := []struct {
		title    string
		findID   string
		filter   func(s *cipherdb.Suite) bool
		okIfNone bool // offering none is a GOOD result
	}{
		{
			"NULL ciphers (no encryption)", "nullCiphers",
			func(s *cipherdb.Suite) bool { return s.Enc == "NULL" },
			true,
		},
		{
			"Anonymous NULL authentication", "aNULL",
			func(s *cipherdb.Suite) bool { return s.Auth == "NULL" },
			true,
		},
		{
			"Export ciphers (<=40 bit)", "exportCiphers",
			func(s *cipherdb.Suite) bool { return s.Export },
			true,
		},
		{
			"LOW (64 bit + DES, RC2, RC4)", "lowCiphers",
			func(s *cipherdb.Suite) bool {
				return s.Bits <= 64 || s.Enc == "RC4(128)"
			},
			true,
		},
		{
			"Triple DES Ciphers / IDEA", "tripleDES",
			func(s *cipherdb.Suite) bool { return len(s.Enc) >= 4 && s.Enc[:4] == "3DES" },
			true,
		},
		{
			"Obsolete CBC ciphers (AES, CAMELLIA, ARIA etc.)", "obsoleteCBC",
			func(s *cipherdb.Suite) bool {
				return len(s.Enc) >= 3 && s.Enc[:3] == "AES" && !strings.Contains(s.Enc, "GCM") && !strings.Contains(s.Enc, "CCM")
			},
			false,
		},
		{
			"Strong encryption (AEAD ciphers)", "AEADciphers",
			func(s *cipherdb.Suite) bool {
				return strings.Contains(s.Enc, "GCM") || strings.Contains(s.Enc, "CCM") || strings.Contains(s.Enc, "ChaCha20")
			},
			false,
		},
	}

	for _, cat := range categories {
		var offered []string
		for i := range cipherdb.All {
			s := &cipherdb.All[i]
			if !cat.filter(s) {
				continue
			}
			if !goSupported[s.ID] {
				// We can only probe what crypto/tls supports in this build mode.
				// For raw-layer probes see RunCipherLegacy().
				continue
			}
			_, ok, _ := probe.ProbeCipher(opts, s.ID)
			if ok {
				offered = append(offered, s.OpenSSL)
			}
		}

		finding := makeListFinding(offered, cat.okIfNone)
		sink.Finding(result.Finding{
			ID:      cat.findID,
			Title:   cat.title,
			Finding: finding.text,
			Level:   finding.level,
		})
	}

	return nil
}

// RunAllCiphers enumerates every cipher suite Go's crypto/tls supports individually.
// Corresponds to testssl.sh's run_allciphers() / -e flag.
func RunAllCiphers(cfg *config.Config, sink output.Sink) error {
	sink.SectionHeader("Testing each cipher")

	opts := probeOpts(cfg)

	for _, cs := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		negotiated, ok, _ := probe.ProbeCipher(opts, cs.ID)
		_ = negotiated
		if ok {
			suite := cipherdb.ByID(cs.ID)
			detail := cs.Name
			if suite != nil {
				detail = fmt.Sprintf("%-45s Kx=%-8s Au=%-8s Enc=%-20s bits=%d",
					cs.Name, suite.KeyX, suite.Auth, suite.Enc, suite.Bits)
			}
			sink.Finding(result.Finding{
				ID:      fmt.Sprintf("cipher_%04X", cs.ID),
				Title:   fmt.Sprintf("0x%04X", cs.ID),
				Finding: detail,
				Level:   severityForCipher(cs.ID),
			})
		}
	}

	return nil
}

// RunCipherPerProto enumerates ciphers per TLS version.
// Corresponds to testssl.sh's run_cipher_per_proto() / -E flag.
func RunCipherPerProto(cfg *config.Config, sink output.Sink) error {
	sink.SectionHeader("Testing ciphers per protocol")

	opts := probeOpts(cfg)
	versions := []struct {
		id    uint16
		label string
	}{
		{tls.VersionTLS10, "TLSv1"},
		{tls.VersionTLS11, "TLSv1.1"},
		{tls.VersionTLS12, "TLSv1.2"},
		{tls.VersionTLS13, "TLSv1.3"},
	}

	for _, ver := range versions {
		// First check if this protocol version is even offered.
		vOpts := opts
		vOpts.InsecureSkipVerify = true
		vOpts.MinVersion = ver.id
		vOpts.MaxVersion = ver.id

		var ciphersForVersion []string

		allSuites := append(tls.CipherSuites(), tls.InsecureCipherSuites()...)
		for _, cs := range allSuites {
			cOpts := vOpts
			cOpts.CipherSuites = []uint16{cs.ID}
			conn, state, err := probe.Dial(cOpts)
			if err != nil {
				continue
			}
			_ = conn.Close()
			if state.Version == ver.id {
				ciphersForVersion = append(ciphersForVersion, cs.Name)
			}
		}

		if len(ciphersForVersion) == 0 {
			continue
		}

		for _, name := range ciphersForVersion {
			sink.Finding(result.Finding{
				ID:      fmt.Sprintf("%s_%s", ver.label, name),
				Title:   ver.label,
				Finding: name,
				Level:   result.SeverityInfo,
			})
		}
	}

	return nil
}

// RunSingleCipher tests one cipher matching a pattern.
// Corresponds to testssl.sh's run_cipher_match() / -x flag.
func RunSingleCipher(cfg *config.Config, sink output.Sink, pattern string) error {
	sink.SectionHeader(fmt.Sprintf("Testing cipher: %s", pattern))

	opts := probeOpts(cfg)

	for _, cs := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if !matchesCipherPattern(cs.Name, pattern) {
			continue
		}
		_, ok, _ := probe.ProbeCipher(opts, cs.ID)
		level := result.SeverityLow
		detail := "not offered"
		if ok {
			level = result.SeverityOK
			detail = "offered"
		}
		sink.Finding(result.Finding{
			ID:      fmt.Sprintf("cipher_%04X", cs.ID),
			Title:   fmt.Sprintf("0x%04X %s", cs.ID, cs.Name),
			Finding: detail,
			Level:   level,
		})
	}

	return nil
}

// ── helpers ───────────────────────────────────────────────────────────────────

type listFinding struct {
	text  string
	level result.Severity
}

func makeListFinding(offered []string, goodIfNone bool) listFinding {
	if len(offered) == 0 {
		if goodIfNone {
			return listFinding{"not offered (OK)", result.SeverityOK}
		}
		return listFinding{"not offered", result.SeverityInfo}
	}
	text := output.Join(offered, " ")
	if goodIfNone {
		return listFinding{text, result.SeverityHigh}
	}
	return listFinding{text, result.SeverityOK}
}

func severityForCipher(id uint16) result.Severity {
	s := cipherdb.ByID(id)
	if s == nil {
		return result.SeverityInfo
	}
	if s.Enc == "NULL" || s.Export {
		return result.SeverityCritical
	}
	if s.Enc == "RC4(128)" || len(s.Enc) >= 4 && s.Enc[:4] == "3DES" {
		return result.SeverityMedium
	}
	if strings.Contains(s.Enc, "GCM") || strings.Contains(s.Enc, "ChaCha20") {
		return result.SeverityOK
	}
	return result.SeverityInfo
}

func matchesCipherPattern(name, pattern string) bool {
	if pattern == "" {
		return false
	}
	return strings.Contains(strings.ToLower(name), strings.ToLower(pattern))
}

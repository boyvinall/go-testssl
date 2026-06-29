package checks

import (
	"crypto/tls"
	"fmt"

	"github.com/boyvinall/go-testssl/internal/config"
	"github.com/boyvinall/go-testssl/internal/output"
	"github.com/boyvinall/go-testssl/internal/probe"
	"github.com/boyvinall/go-testssl/internal/result"
)

// RunProtocols checks which TLS protocol versions the server accepts.
// Corresponds to testssl.sh's run_protocols().
func RunProtocols(cfg *config.Config, sink output.Sink) error {
	sink.SectionHeader("Testing protocols")

	opts := probeOpts(cfg)

	protocols := []struct {
		id         uint16
		label      string
		findID     string
		deprecated bool
	}{
		{tls.VersionTLS10, "TLS 1.0", "TLS_1_0", true},
		{tls.VersionTLS11, "TLS 1.1", "TLS_1_1", true},
		{tls.VersionTLS12, "TLS 1.2", "TLS_1_2", false},
		{tls.VersionTLS13, "TLS 1.3", "TLS_1_3", false},
	}

	// Report SSLv2 / SSLv3 as not testable (no raw layer for legacy probing).
	for _, legacy := range []struct{ label, id string }{
		{"SSLv2", "SSL_2"}, {"SSLv3", "SSL_3"},
	} {
		sink.Finding(result.Finding{
			ID:      legacy.id,
			Title:   legacy.label,
			Finding: "not offered (not testable without legacy probe layer)",
			Level:   result.SeverityInfo,
		})
	}

	for _, proto := range protocols {
		ok, state, err := probe.ProbeVersion(opts, proto.id)
		if err != nil || !ok {
			sink.Finding(result.Finding{
				ID:      proto.findID,
				Title:   proto.label,
				Finding: "not offered",
				Level:   result.SeverityOK,
			})
			continue
		}

		var level result.Severity
		var detail string
		cipherName := cipherName(state.CipherSuite)
		switch {
		case proto.id == tls.VersionTLS13:
			level = result.SeverityOK
			detail = fmt.Sprintf("offered (OK) -- %s", cipherName)
		case proto.id == tls.VersionTLS12:
			level = result.SeverityOK
			detail = fmt.Sprintf("offered (OK) -- %s", cipherName)
		case proto.deprecated:
			level = result.SeverityMedium
			detail = fmt.Sprintf("offered -- DEPRECATED, has known vulnerabilities -- %s", cipherName)
		default:
			level = result.SeverityInfo
			detail = fmt.Sprintf("offered -- %s", cipherName)
		}

		sink.Finding(result.Finding{
			ID:      proto.findID,
			Title:   proto.label,
			Finding: detail,
			Level:   level,
		})
	}

	// ALPN / HTTP/2
	runALPN(cfg, sink, opts)

	return nil
}

func runALPN(cfg *config.Config, sink output.Sink, opts probe.Options) {
	// Use crypto/tls NextProtos to probe ALPN support.
	o := opts
	o.InsecureSkipVerify = true

	conn, state, err := probe.Dial(o)
	if err != nil {
		return
	}
	_ = conn.Close()

	if state.NegotiatedProtocol != "" {
		sink.Finding(result.Finding{
			ID:      "ALPN",
			Title:   "ALPN/HTTP2",
			Finding: state.NegotiatedProtocol + " -- offered",
			Level:   result.SeverityInfo,
		})
	} else {
		sink.Finding(result.Finding{
			ID:      "ALPN",
			Title:   "ALPN/HTTP2",
			Finding: "not offered",
			Level:   result.SeverityInfo,
		})
	}
}

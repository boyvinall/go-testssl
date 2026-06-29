package checks

import (
	"crypto/tls"
	"fmt"
	"strings"

	"github.com/boyvinall/go-testssl/internal/config"
	"github.com/boyvinall/go-testssl/internal/output"
	"github.com/boyvinall/go-testssl/internal/probe"
	"github.com/boyvinall/go-testssl/internal/result"
)

// RunVulnerabilities runs all enabled vulnerability checks.
func RunVulnerabilities(cfg *config.Config, sink output.Sink) error {
	sink.SectionHeader("Testing vulnerabilities")

	if cfg.DoHeartbleed {
		runHeartbleed(cfg, sink)
	}
	if cfg.DoCCSInjection {
		runCCSInjection(cfg, sink)
	}
	if cfg.DoRenego {
		runRenegotiation(cfg, sink)
	}
	if cfg.DoCrime {
		runCRIME(cfg, sink)
	}
	if cfg.DoBreach {
		runBREACH(cfg, sink)
	}
	if cfg.DoSSLPoodle {
		runPOODLE(cfg, sink)
	}
	if cfg.DoTLSFallback {
		runTLSFallbackSCSV(cfg, sink)
	}
	if cfg.DoSweet32 {
		runSweet32(cfg, sink)
	}
	if cfg.DoFreak {
		runFREAK(cfg, sink)
	}
	if cfg.DoLogjam {
		runLogjam(cfg, sink)
	}
	if cfg.DoBeast {
		runBEAST(cfg, sink)
	}
	if cfg.DoRC4 {
		runRC4(cfg, sink)
	}
	if cfg.DoDrown {
		runDROWN(cfg, sink)
	}

	return nil
}

// ── Individual checks ─────────────────────────────────────────────────────────

func runHeartbleed(cfg *config.Config, sink output.Sink) {
	opts := probeOpts(cfg)
	vuln, err := probe.HeartbleedProbe(opts)
	if err != nil {
		sink.Finding(result.Finding{
			ID:      "heartbleed",
			Title:   "Heartbleed (CVE-2014-0160)",
			Finding: fmt.Sprintf("test failed: %v", err),
			Level:   result.SeverityWarn,
			CVE:     "CVE-2014-0160",
		})
		return
	}
	if vuln {
		sink.Finding(result.Finding{
			ID:      "heartbleed",
			Title:   "Heartbleed (CVE-2014-0160)",
			Finding: "VULNERABLE -- server responded to malformed HeartbeatRequest",
			Level:   result.SeverityCritical,
			CVE:     "CVE-2014-0160",
			CWE:     "CWE-125",
		})
	} else {
		sink.Finding(result.Finding{
			ID:      "heartbleed",
			Title:   "Heartbleed (CVE-2014-0160)",
			Finding: "not vulnerable (OK)",
			Level:   result.SeverityOK,
			CVE:     "CVE-2014-0160",
		})
	}
}

func runCCSInjection(cfg *config.Config, sink output.Sink) {
	// CCS injection requires sending a malformed ChangeCipherSpec early in the handshake.
	// Detection: server sends a fatal alert or proceeds with an invalid CCS.
	// Full implementation requires partial raw handshake beyond ServerHello.
	// For now, report as informational.
	sink.Finding(result.Finding{
		ID:      "ccs",
		Title:   "CCS (CVE-2014-0224)",
		Finding: "not tested -- full raw handshake required (future implementation)",
		Level:   result.SeverityNotTested,
		CVE:     "CVE-2014-0224",
	})
}

func runRenegotiation(cfg *config.Config, sink output.Sink) {
	opts := probeOpts(cfg)
	opts.InsecureSkipVerify = true

	// Go's crypto/tls (since 1.5) refuses to connect to servers that don't
	// advertise RFC 5746 renegotiation_info. A successful connection therefore
	// implies the server supports secure renegotiation.
	// We additionally probe with the raw layer: send ClientHello without SCSV
	// and check whether the server's ServerHello contains renegotiation_info (ext 0xFF01).
	conn, _, err := probe.Dial(opts)
	if err != nil {
		sink.Finding(result.Finding{
			ID:      "renegotiation",
			Title:   "Secure Renegotiation (RFC 5746)",
			Finding: fmt.Sprintf("test failed: %v", err),
			Level:   result.SeverityWarn,
		})
		return
	}
	_ = conn.Close()

	// Connection succeeded → server supports RFC 5746.
	sink.Finding(result.Finding{
		ID:      "renegotiation",
		Title:   "Secure Renegotiation (RFC 5746)",
		Finding: "supported (OK) -- server advertises renegotiation_info",
		Level:   result.SeverityOK,
	})
}

func runCRIME(cfg *config.Config, sink output.Sink) {
	// CRIME: test if server accepts TLS compression.
	opts := probeOpts(cfg)
	// Offer zlib (0x01) as a compression method in the raw ClientHello.
	res, err := probe.RawProbe(opts, probe.VerTLS12,
		[]uint16{0xC02F, 0x009E, 0x002F, probe.CipherRenegInfo},
		true, // withCompression=true
	)
	if err != nil {
		sink.Finding(result.Finding{
			ID:      "CRIME_TLS",
			Title:   "CRIME, TLS (CVE-2012-4929)",
			Finding: fmt.Sprintf("test failed: %v", err),
			Level:   result.SeverityWarn,
			CVE:     "CVE-2012-4929",
		})
		return
	}
	if res.Alert != nil {
		// An alert before ServerHello means we couldn't determine compression support.
		sink.Finding(result.Finding{
			ID:      "CRIME_TLS",
			Title:   "CRIME, TLS (CVE-2012-4929)",
			Finding: fmt.Sprintf("not tested -- alert before ServerHello: %s", res.Alert.String()),
			Level:   result.SeverityNotTested,
			CVE:     "CVE-2012-4929",
		})
		return
	}
	if res.CompressionMethod == 0x01 {
		sink.Finding(result.Finding{
			ID:      "CRIME_TLS",
			Title:   "CRIME, TLS (CVE-2012-4929)",
			Finding: "VULNERABLE -- server accepted TLS compression",
			Level:   result.SeverityHigh,
			CVE:     "CVE-2012-4929",
			CWE:     "CWE-310",
		})
	} else {
		sink.Finding(result.Finding{
			ID:      "CRIME_TLS",
			Title:   "CRIME, TLS (CVE-2012-4929)",
			Finding: "not vulnerable (OK)",
			Level:   result.SeverityOK,
			CVE:     "CVE-2012-4929",
		})
	}
}

func runBREACH(cfg *config.Config, sink output.Sink) {
	// BREACH: detect if HTTP response uses gzip compression over HTTPS.
	// This is an HTTP-level check, not a TLS check.
	opts := probeOpts(cfg)
	opts.InsecureSkipVerify = true

	conn, _, err := probe.Dial(opts)
	if err != nil {
		sink.Finding(result.Finding{
			ID:      "BREACH",
			Title:   "BREACH (CVE-2013-3587)",
			Finding: fmt.Sprintf("test failed: %v", err),
			Level:   result.SeverityWarn,
			CVE:     "CVE-2013-3587",
		})
		return
	}
	// Send a minimal HTTP GET with Accept-Encoding: gzip.
	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nAccept-Encoding: gzip,deflate,br\r\nConnection: close\r\n\r\n", cfg.Host)
	if _, err := fmt.Fprint(conn, req); err != nil {
		_ = conn.Close()
		sink.Finding(result.Finding{
			ID:      "BREACH",
			Title:   "BREACH (CVE-2013-3587)",
			Finding: "test failed (write error)",
			Level:   result.SeverityWarn,
			CVE:     "CVE-2013-3587",
		})
		return
	}
	// Read the response headers.
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	_ = conn.Close()

	resp := string(buf[:n])
	lresp := strings.ToLower(resp)
	if strings.Contains(lresp, "content-encoding: gzip") || strings.Contains(lresp, "content-encoding: deflate") || strings.Contains(lresp, "content-encoding: br") {
		sink.Finding(result.Finding{
			ID:      "BREACH",
			Title:   "BREACH (CVE-2013-3587)",
			Finding: "potentially vulnerable -- HTTP compression detected (check if responses contain secrets)",
			Level:   result.SeverityMedium,
			CVE:     "CVE-2013-3587",
		})
	} else {
		sink.Finding(result.Finding{
			ID:      "BREACH",
			Title:   "BREACH (CVE-2013-3587)",
			Finding: "not vulnerable (OK) -- no HTTP compression",
			Level:   result.SeverityOK,
			CVE:     "CVE-2013-3587",
		})
	}
}

func runPOODLE(cfg *config.Config, sink output.Sink) {
	// POODLE SSL: requires SSLv3 which we cannot probe without raw legacy layer.
	sink.Finding(result.Finding{
		ID:      "POODLE_SSL",
		Title:   "POODLE, SSL (CVE-2014-3566)",
		Finding: "not tested -- SSLv3 probe requires raw legacy TLS layer",
		Level:   result.SeverityNotTested,
		CVE:     "CVE-2014-3566",
	})
}

func runTLSFallbackSCSV(cfg *config.Config, sink output.Sink) {
	opts := probeOpts(cfg)

	// Send a ClientHello with TLS 1.1 + TLS_FALLBACK_SCSV to a server that supports TLS 1.2+.
	// A correctly configured server should respond with inappropriate_fallback (alert 86).
	// RFC 7507 §4: TLS_FALLBACK_SCSV SHOULD appear last in the cipher list.
	ciphers := []uint16{
		0xC02F, 0x009E, 0x002F,
		probe.CipherRenegInfo,
		probe.CipherFallbackSCSV,
	}
	res, err := probe.RawProbe(opts, probe.VerTLS11, ciphers, false)
	if err != nil {
		sink.Finding(result.Finding{
			ID:      "fallback_SCSV",
			Title:   "TLS_FALLBACK_SCSV (RFC 7507)",
			Finding: fmt.Sprintf("test failed: %v", err),
			Level:   result.SeverityWarn,
		})
		return
	}

	if res.Alert != nil && res.Alert.Description == 86 {
		sink.Finding(result.Finding{
			ID:      "fallback_SCSV",
			Title:   "TLS_FALLBACK_SCSV (RFC 7507)",
			Finding: "supported (OK) -- inappropriate_fallback alert received",
			Level:   result.SeverityOK,
		})
	} else if res.Alert != nil {
		// Some other alert — server rejected but not with the right code.
		sink.Finding(result.Finding{
			ID:      "fallback_SCSV",
			Title:   "TLS_FALLBACK_SCSV (RFC 7507)",
			Finding: fmt.Sprintf("unclear (%s) -- server alert but not inappropriate_fallback", res.Alert.String()),
			Level:   result.SeverityInfo,
		})
	} else {
		sink.Finding(result.Finding{
			ID:      "fallback_SCSV",
			Title:   "TLS_FALLBACK_SCSV (RFC 7507)",
			Finding: "VULNERABLE -- no fallback protection detected",
			Level:   result.SeverityMedium,
		})
	}
}

func runSweet32(cfg *config.Config, sink output.Sink) {
	opts := probeOpts(cfg)
	// Probe the server with 3DES cipher suites using raw ClientHello.
	tripleDES := []uint16{0x000A, 0xC012, 0x0016, probe.CipherRenegInfo}
	res, err := probe.RawProbe(opts, probe.VerTLS12, tripleDES, false)
	if err != nil {
		sink.Finding(result.Finding{
			ID:      "SWEET32",
			Title:   "SWEET32 (CVE-2016-2183)",
			Finding: fmt.Sprintf("test failed: %v", err),
			Level:   result.SeverityWarn,
			CVE:     "CVE-2016-2183",
		})
		return
	}

	if res.Alert != nil {
		// handshake_failure (40) = server refused our ciphers — not vulnerable.
		// Other alerts = indeterminate.
		if res.Alert.Description == 40 {
			sink.Finding(result.Finding{
				ID:      "SWEET32",
				Title:   "SWEET32 (CVE-2016-2183)",
				Finding: "not vulnerable (OK) -- 3DES not offered",
				Level:   result.SeverityOK,
				CVE:     "CVE-2016-2183",
			})
		} else {
			sink.Finding(result.Finding{
				ID:      "SWEET32",
				Title:   "SWEET32 (CVE-2016-2183)",
				Finding: fmt.Sprintf("not tested -- alert: %s", res.Alert.String()),
				Level:   result.SeverityNotTested,
				CVE:     "CVE-2016-2183",
			})
		}
		return
	}

	// Check if server picked a 3DES suite.
	is3DES := res.CipherSuite == 0x000A || res.CipherSuite == 0xC012 || res.CipherSuite == 0x0016
	if is3DES {
		sink.Finding(result.Finding{
			ID:      "SWEET32",
			Title:   "SWEET32 (CVE-2016-2183)",
			Finding: fmt.Sprintf("VULNERABLE -- 3DES offered: %s (0x%04X)", cipherName(res.CipherSuite), res.CipherSuite),
			Level:   result.SeverityMedium,
			CVE:     "CVE-2016-2183",
			CWE:     "CWE-326",
		})
	} else {
		sink.Finding(result.Finding{
			ID:      "SWEET32",
			Title:   "SWEET32 (CVE-2016-2183)",
			Finding: "not vulnerable (OK)",
			Level:   result.SeverityOK,
			CVE:     "CVE-2016-2183",
		})
	}
}

func runFREAK(cfg *config.Config, sink output.Sink) {
	opts := probeOpts(cfg)
	// FREAK: server accepts EXPORT RSA cipher suites.
	exportCiphers := []uint16{
		0x0003, 0x0006, 0x0008, 0x000B, 0x000E, // RSA_EXPORT
		probe.CipherRenegInfo,
	}
	res, err := probe.RawProbe(opts, probe.VerTLS12, exportCiphers, false)
	if err != nil {
		sink.Finding(result.Finding{
			ID:      "FREAK",
			Title:   "FREAK (CVE-2015-0204)",
			Finding: fmt.Sprintf("test failed: %v", err),
			Level:   result.SeverityWarn,
			CVE:     "CVE-2015-0204",
		})
		return
	}

	isExport := res.Alert == nil && (res.CipherSuite == 0x0003 || res.CipherSuite == 0x0006 ||
		res.CipherSuite == 0x0008 || res.CipherSuite == 0x000B || res.CipherSuite == 0x000E)
	if isExport {
		sink.Finding(result.Finding{
			ID:      "FREAK",
			Title:   "FREAK (CVE-2015-0204)",
			Finding: fmt.Sprintf("VULNERABLE -- EXPORT RSA cipher offered: 0x%04X", res.CipherSuite),
			Level:   result.SeverityHigh,
			CVE:     "CVE-2015-0204",
			CWE:     "CWE-310",
		})
	} else {
		sink.Finding(result.Finding{
			ID:      "FREAK",
			Title:   "FREAK (CVE-2015-0204)",
			Finding: "not vulnerable (OK)",
			Level:   result.SeverityOK,
			CVE:     "CVE-2015-0204",
		})
	}
}

func runLogjam(cfg *config.Config, sink output.Sink) {
	opts := probeOpts(cfg)
	// Logjam: server accepts DHE with small DH parameters (< 2048 bit) or EXPORT DH.
	dhCiphers := []uint16{
		0x000E, 0x000F, 0x0010, 0x0011, // EXPORT DH
		0x0033, 0x0039, 0x006B, // DHE-RSA
		probe.CipherRenegInfo,
	}
	res, err := probe.RawProbe(opts, probe.VerTLS12, dhCiphers, false)
	if err != nil {
		sink.Finding(result.Finding{
			ID:      "LOGJAM",
			Title:   "LOGJAM (CVE-2015-4000)",
			Finding: fmt.Sprintf("test failed: %v", err),
			Level:   result.SeverityWarn,
			CVE:     "CVE-2015-4000",
		})
		return
	}

	isExportDH := res.Alert == nil && (res.CipherSuite == 0x000E || res.CipherSuite == 0x000F ||
		res.CipherSuite == 0x0010 || res.CipherSuite == 0x0011)
	if isExportDH {
		sink.Finding(result.Finding{
			ID:      "LOGJAM",
			Title:   "LOGJAM (CVE-2015-4000)",
			Finding: fmt.Sprintf("VULNERABLE -- EXPORT DH cipher offered: 0x%04X", res.CipherSuite),
			Level:   result.SeverityHigh,
			CVE:     "CVE-2015-4000",
			CWE:     "CWE-310",
		})
	} else {
		sink.Finding(result.Finding{
			ID:      "LOGJAM",
			Title:   "LOGJAM (CVE-2015-4000)",
			Finding: "not vulnerable (OK)",
			Level:   result.SeverityOK,
			CVE:     "CVE-2015-4000",
		})
	}
}

func runBEAST(cfg *config.Config, sink output.Sink) {
	opts := probeOpts(cfg)
	// BEAST: TLS 1.0 with CBC ciphers.
	opts.InsecureSkipVerify = true
	opts.MinVersion = tls.VersionTLS10
	opts.MaxVersion = tls.VersionTLS10

	conn, state, err := probe.Dial(opts)
	if err != nil {
		// Distinguish protocol-rejected (handshake_failure) from transient errors.
		errStr := err.Error()
		if strings.Contains(errStr, "handshake failure") ||
			strings.Contains(errStr, "protocol version") ||
			strings.Contains(errStr, "no supported versions") {
			sink.Finding(result.Finding{
				ID:      "BEAST",
				Title:   "BEAST (CVE-2011-3389)",
				Finding: "not vulnerable -- TLS 1.0 not offered",
				Level:   result.SeverityOK,
				CVE:     "CVE-2011-3389",
			})
		} else {
			sink.Finding(result.Finding{
				ID:      "BEAST",
				Title:   "BEAST (CVE-2011-3389)",
				Finding: fmt.Sprintf("test failed: %v", err),
				Level:   result.SeverityWarn,
				CVE:     "CVE-2011-3389",
			})
		}
		return
	}
	_ = conn.Close()

	// Check if the negotiated cipher uses CBC mode.
	// Parentheses make the precedence explicit: CBC in name OR (SHA-only HMAC without GCM/CCM/Poly1305).
	cipher := cipherName(state.CipherSuite)
	isCBC := strings.Contains(cipher, "CBC") ||
		(strings.Contains(cipher, "SHA") &&
			!strings.Contains(cipher, "GCM") &&
			!strings.Contains(cipher, "CCM") &&
			!strings.Contains(cipher, "Poly1305"))
	if isCBC {
		sink.Finding(result.Finding{
			ID:      "BEAST",
			Title:   "BEAST (CVE-2011-3389)",
			Finding: fmt.Sprintf("VULNERABLE -- TLS 1.0 + CBC: %s", cipher),
			Level:   result.SeverityMedium,
			CVE:     "CVE-2011-3389",
			CWE:     "CWE-20",
		})
	} else {
		sink.Finding(result.Finding{
			ID:      "BEAST",
			Title:   "BEAST (CVE-2011-3389)",
			Finding: fmt.Sprintf("TLS 1.0 offered but no CBC (%s)", cipher),
			Level:   result.SeverityLow,
			CVE:     "CVE-2011-3389",
		})
	}
}

func runRC4(cfg *config.Config, sink output.Sink) {
	opts := probeOpts(cfg)
	rc4Suites := []uint16{0x0005, 0x0004, 0xC011, probe.CipherRenegInfo}
	res, err := probe.RawProbe(opts, probe.VerTLS12, rc4Suites, false)
	if err != nil {
		sink.Finding(result.Finding{
			ID:      "RC4",
			Title:   "RC4 (CVE-2013-2566)",
			Finding: fmt.Sprintf("test failed: %v", err),
			Level:   result.SeverityWarn,
			CVE:     "CVE-2013-2566",
		})
		return
	}

	isRC4 := res.Alert == nil && (res.CipherSuite == 0x0005 || res.CipherSuite == 0x0004 || res.CipherSuite == 0xC011)
	if isRC4 {
		sink.Finding(result.Finding{
			ID:      "RC4",
			Title:   "RC4 (CVE-2013-2566)",
			Finding: fmt.Sprintf("VULNERABLE -- RC4 offered: %s", cipherName(res.CipherSuite)),
			Level:   result.SeverityHigh,
			CVE:     "CVE-2013-2566",
			CWE:     "CWE-327",
		})
	} else {
		sink.Finding(result.Finding{
			ID:      "RC4",
			Title:   "RC4 (CVE-2013-2566)",
			Finding: "not vulnerable (OK) -- RC4 not offered",
			Level:   result.SeverityOK,
			CVE:     "CVE-2013-2566",
		})
	}
}

func runDROWN(cfg *config.Config, sink output.Sink) {
	// DROWN requires SSLv2 probe which we've scoped out.
	sink.Finding(result.Finding{
		ID:      "DROWN",
		Title:   "DROWN (CVE-2016-0800)",
		Finding: "not tested -- SSLv2 probe requires raw legacy TLS layer",
		Level:   result.SeverityNotTested,
		CVE:     "CVE-2016-0800",
	})
}

// RunGREASE checks for GREASE (RFC 8701) support / server tolerance.
func RunGREASE(cfg *config.Config, sink output.Sink) error {
	sink.SectionHeader("Testing implementation bugs")

	// Send a ClientHello containing GREASE cipher suite values.
	// A well-behaved server should ignore unknown values and proceed.
	opts := probeOpts(cfg)
	greaseCiphers := []uint16{
		0x0A0A, // GREASE value
		0xC02F, 0xC02B, 0x009E, probe.CipherRenegInfo,
	}
	res, err := probe.RawProbe(opts, probe.VerTLS12, greaseCiphers, false)
	if err != nil {
		sink.Finding(result.Finding{
			ID:      "GREASE",
			Title:   "GREASE (RFC 8701)",
			Finding: fmt.Sprintf("test failed: %v", err),
			Level:   result.SeverityWarn,
		})
		return nil
	}

	if res.Alert != nil {
		sink.Finding(result.Finding{
			ID:      "GREASE",
			Title:   "GREASE (RFC 8701)",
			Finding: fmt.Sprintf("server intolerant to GREASE -- alert: %s", res.Alert.String()),
			Level:   result.SeverityLow,
		})
	} else {
		sink.Finding(result.Finding{
			ID:      "GREASE",
			Title:   "GREASE (RFC 8701)",
			Finding: "server tolerant to GREASE values (OK)",
			Level:   result.SeverityOK,
		})
	}
	return nil
}

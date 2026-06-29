// Package cipherdb holds the static IANA cipher suite table used for
// display/mapping and for raw-probe ClientHello construction.
package cipherdb

import "crypto/tls"

// Suite describes a single TLS cipher suite.
type Suite struct {
	ID      uint16
	IANA    string // RFC/IANA name, e.g. "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
	OpenSSL string // OpenSSL short name, e.g. "ECDHE-RSA-AES128-GCM-SHA256"
	KeyX    string // e.g. "ECDH", "DH", "RSA"
	Auth    string // e.g. "RSA", "ECDSA"
	Enc     string // e.g. "AESGCM(128)", "ChaCha20-Poly1305"
	Bits    int    // key bits
	// Flags
	Export     bool
	InsecureKX bool // static RSA key exchange (no forward secrecy)
}

// All is the complete static table. Only suites relevant to TLS 1.0–1.3 are
// included. SSLv2/SSLv3-only suites are omitted per the chosen scope.
//
// The table is ordered from strongest to weakest (matching testssl.sh's
// cipher_by_strength ordering).
var All = []Suite{
	// ── TLS 1.3 (AEAD-only; negotiated independently of cipher preference) ──
	{0x1301, "TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256", "any", "any", "AESGCM(128)", 128, false, false},
	{0x1302, "TLS_AES_256_GCM_SHA384", "TLS_AES_256_GCM_SHA384", "any", "any", "AESGCM(256)", 256, false, false},
	{0x1303, "TLS_CHACHA20_POLY1305_SHA256", "TLS_CHACHA20_POLY1305_SHA256", "any", "any", "ChaCha20(256)", 256, false, false},
	{0x1304, "TLS_AES_128_CCM_SHA256", "TLS_AES_128_CCM_SHA256", "any", "any", "AESCCM(128)", 128, false, false},
	{0x1305, "TLS_AES_128_CCM_8_SHA256", "TLS_AES_128_CCM_8_SHA256", "any", "any", "AESCCM8(128)", 128, false, false},

	// ── TLS 1.2 — ECDHE-ECDSA ────────────────────────────────────────────
	{0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDH", "ECDSA", "AESGCM(256)", 256, false, false},
	{0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDH", "ECDSA", "AESGCM(128)", 128, false, false},
	{0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDH", "ECDSA", "ChaCha20(256)", 256, false, false},
	{0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "ECDHE-ECDSA-AES256-SHA384", "ECDH", "ECDSA", "AES(256)", 256, false, false},
	{0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "ECDHE-ECDSA-AES128-SHA256", "ECDH", "ECDSA", "AES(128)", 128, false, false},
	{0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "ECDHE-ECDSA-AES256-SHA", "ECDH", "ECDSA", "AES(256)", 256, false, false},
	{0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "ECDHE-ECDSA-AES128-SHA", "ECDH", "ECDSA", "AES(128)", 128, false, false},

	// ── TLS 1.2 — ECDHE-RSA ──────────────────────────────────────────────
	{0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ECDHE-RSA-AES256-GCM-SHA384", "ECDH", "RSA", "AESGCM(256)", 256, false, false},
	{0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE-RSA-AES128-GCM-SHA256", "ECDH", "RSA", "AESGCM(128)", 128, false, false},
	{0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-RSA-CHACHA20-POLY1305", "ECDH", "RSA", "ChaCha20(256)", 256, false, false},
	{0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "ECDHE-RSA-AES256-SHA384", "ECDH", "RSA", "AES(256)", 256, false, false},
	{0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "ECDHE-RSA-AES128-SHA256", "ECDH", "RSA", "AES(128)", 128, false, false},
	{0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "ECDHE-RSA-AES256-SHA", "ECDH", "RSA", "AES(256)", 256, false, false},
	{0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE-RSA-AES128-SHA", "ECDH", "RSA", "AES(128)", 128, false, false},

	// ── TLS 1.2 — DHE-RSA ────────────────────────────────────────────────
	{0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "DHE-RSA-AES256-GCM-SHA384", "DH", "RSA", "AESGCM(256)", 256, false, false},
	{0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "DHE-RSA-AES128-GCM-SHA256", "DH", "RSA", "AESGCM(128)", 128, false, false},
	{0xCCAA, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "DHE-RSA-CHACHA20-POLY1305", "DH", "RSA", "ChaCha20(256)", 256, false, false},
	{0x006B, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", "DHE-RSA-AES256-SHA256", "DH", "RSA", "AES(256)", 256, false, false},
	{0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", "DHE-RSA-AES128-SHA256", "DH", "RSA", "AES(128)", 128, false, false},
	{0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "DHE-RSA-AES256-SHA", "DH", "RSA", "AES(256)", 256, false, false},
	{0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "DHE-RSA-AES128-SHA", "DH", "RSA", "AES(128)", 128, false, false},

	// ── TLS 1.2 — RSA (no forward secrecy) ──────────────────────────────
	{0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384", "AES256-GCM-SHA384", "RSA", "RSA", "AESGCM(256)", 256, false, true},
	{0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256", "AES128-GCM-SHA256", "RSA", "RSA", "AESGCM(128)", 128, false, true},
	{0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA", "AES256-SHA", "RSA", "RSA", "AES(256)", 256, false, true},
	{0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA", "AES128-SHA", "RSA", "RSA", "AES(128)", 128, false, true},
	{0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256", "AES256-SHA256", "RSA", "RSA", "AES(256)", 256, false, true},
	{0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256", "AES128-SHA256", "RSA", "RSA", "AES(128)", 128, false, true},

	// ── Legacy / weak (kept for detection of SWEET32 / RC4 / NULL) ──────
	{0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "DES-CBC3-SHA", "RSA", "RSA", "3DES(168)", 168, false, true},
	{0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "ECDHE-RSA-DES-CBC3-SHA", "ECDH", "RSA", "3DES(168)", 168, false, false},
	{0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", "EDH-RSA-DES-CBC3-SHA", "DH", "RSA", "3DES(168)", 168, false, false},
	{0x0005, "TLS_RSA_WITH_RC4_128_SHA", "RC4-SHA", "RSA", "RSA", "RC4(128)", 128, false, true},
	{0x0004, "TLS_RSA_WITH_RC4_128_MD5", "RC4-MD5", "RSA", "RSA", "RC4(128)", 128, false, true},
	{0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA", "ECDHE-RSA-RC4-SHA", "ECDH", "RSA", "RC4(128)", 128, false, false},
	{0x0000, "TLS_NULL_WITH_NULL_NULL", "NULL-NULL", "RSA", "NULL", "NULL", 0, false, true},
	{0x0001, "TLS_RSA_WITH_NULL_MD5", "NULL-MD5", "RSA", "RSA", "NULL", 0, false, true},
	{0x0002, "TLS_RSA_WITH_NULL_SHA", "NULL-SHA", "RSA", "RSA", "NULL", 0, false, true},
}

// ByID returns the Suite for the given IANA ID, or nil if not found.
func ByID(id uint16) *Suite {
	for i := range All {
		if All[i].ID == id {
			return &All[i]
		}
	}
	return nil
}

// ByOpenSSL finds a suite by OpenSSL name (case-insensitive).
func ByOpenSSL(name string) *Suite {
	for i := range All {
		if equalsIgnoreCase(All[i].OpenSSL, name) {
			return &All[i]
		}
	}
	return nil
}

// GoSupportedIDs returns the IDs of suites that Go's crypto/tls actually supports
// (determined by inspecting tls.CipherSuites + tls.InsecureCipherSuites).
func GoSupportedIDs() map[uint16]bool {
	m := make(map[uint16]bool)
	for _, cs := range tls.CipherSuites() {
		m[cs.ID] = true
	}
	for _, cs := range tls.InsecureCipherSuites() {
		m[cs.ID] = true
	}
	return m
}

// Sweet32IDs are cipher suite IDs that use 64-bit block ciphers (3DES, RC2, IDEA).
var Sweet32IDs = []uint16{0x000A, 0xC012, 0x0016, 0x0007, 0x0022, 0x0026, 0x002A}

// RC4IDs are cipher suite IDs that use RC4.
var RC4IDs = []uint16{0x0005, 0x0004, 0xC011, 0x0003, 0xC002, 0xC007}

// NULLEncIDs are cipher suite IDs with no encryption.
var NULLEncIDs = []uint16{0x0000, 0x0001, 0x0002, 0x002C, 0x002D, 0x002E}

func equalsIgnoreCase(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

package probe

// raw.go — minimal TLS record-layer probe.
//
// Used for checks that crypto/tls cannot perform:
//   - Offering specific legacy cipher suites (RC4, 3DES, NULL) to detect server acceptance
//   - Detecting TLS compression (CRIME)
//   - Heartbleed: sending a malformed HeartbeatRequest after partial handshake
//   - TLS Fallback SCSV: offering a downgraded version with the SCSV pseudo-suite
//
// This is intentionally minimal: we build one ClientHello, read the ServerHello,
// and stop. We never complete the handshake, which is sufficient for detection.

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

// TLS record content types.
const (
	recordAlert     = 21
	recordHandshake = 22
	recordAppData   = 23
	recordHeartbeat = 24
)

// TLS handshake message types.
const (
	msgClientHello = 1
	msgServerHello = 2
	msgCertificate = 11
)

// TLS versions.
const (
	VerSSL30 = 0x0300
	VerTLS10 = 0x0301
	VerTLS11 = 0x0302
	VerTLS12 = 0x0303
)

// Well-known cipher suite IDs used in raw probes.
const (
	CipherFallbackSCSV = 0x5600 // TLS_FALLBACK_SCSV
	CipherRenegInfo    = 0x00FF // TLS_EMPTY_RENEGOTIATION_INFO_SCSV
)

// RawResult is the parsed outcome of a raw ClientHello probe.
type RawResult struct {
	ServerVersion     uint16
	CipherSuite       uint16 // suite selected by server
	CompressionMethod byte   // 0=none, 1=zlib
	Alert             *RawAlert
}

type RawAlert struct {
	Level       uint8 // 1=warning 2=fatal
	Description uint8 // e.g. 40=handshake_failure 86=inappropriate_fallback
}

// AlertDesc maps alert description bytes to human names.
func (a *RawAlert) String() string {
	names := map[uint8]string{
		0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac",
		40: "handshake_failure", 42: "bad_certificate", 43: "unsupported_certificate",
		44: "certificate_revoked", 45: "certificate_expired", 47: "illegal_parameter",
		86: "inappropriate_fallback", 100: "no_renegotiation", 110: "unsupported_extension",
	}
	if n, ok := names[a.Description]; ok {
		return n
	}
	return fmt.Sprintf("alert_%d", a.Description)
}

// RawProbe sends a minimal ClientHello with the given cipher suites and TLS version,
// then reads the first server response (ServerHello or Alert).
// It never completes the handshake; the connection is always closed on return.
func RawProbe(opts Options, version uint16, ciphers []uint16, withCompression bool) (*RawResult, error) {
	conn, err := DialTCP(opts)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(opts.timeout()))

	hello := buildClientHello(opts.sni(), version, ciphers, withCompression)
	if _, err := conn.Write(hello); err != nil {
		return nil, fmt.Errorf("write ClientHello: %w", err)
	}

	return readServerResponse(conn)
}

// ── ClientHello builder ───────────────────────────────────────────────────────

func buildClientHello(sni string, version uint16, ciphers []uint16, withCompression bool) []byte {
	// Build the inner handshake body first, then wrap in a TLS record.
	body := clientHelloBody(sni, version, ciphers, withCompression)

	// Handshake header: type(1) + length(3)
	hs := make([]byte, 0, 4+len(body))
	hs = append(hs, msgClientHello)
	hs = append(hs, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	// TLS record header: type(1) + version(2) + length(2)
	rec := make([]byte, 0, 5+len(hs))
	rec = append(rec, recordHandshake)
	rec = append(rec, byte(version>>8), byte(version))
	rec = append(rec, byte(len(hs)>>8), byte(len(hs)))
	rec = append(rec, hs...)
	return rec
}

func clientHelloBody(sni string, version uint16, ciphers []uint16, withCompression bool) []byte {
	var b []byte

	// client_version
	b = appendU16(b, version)
	// random (32 bytes of zeros — fine for probing)
	b = append(b, make([]byte, 32)...)
	// session_id length = 0
	b = append(b, 0)
	// cipher_suites
	b = appendU16(b, uint16(len(ciphers)*2))
	for _, c := range ciphers {
		b = appendU16(b, c)
	}
	// compression_methods
	if withCompression {
		b = append(b, 2, 0x01, 0x00) // length=2: zlib + null
	} else {
		b = append(b, 1, 0x00) // length=1: null only
	}
	// extensions
	exts := buildExtensions(sni, version)
	b = appendU16(b, uint16(len(exts)))
	b = append(b, exts...)
	return b
}

func buildExtensions(sni string, version uint16) []byte {
	var b []byte

	// SNI extension (type 0x0000)
	if sni != "" {
		nameBytes := []byte(sni)
		// server_name_list entry: type(1) + length(2) + name
		entry := make([]byte, 0, 3+len(nameBytes))
		entry = append(entry, 0x00) // host_name type
		entry = appendU16(entry, uint16(len(nameBytes)))
		entry = append(entry, nameBytes...)
		// server_name_list: length(2) + entries
		snl := appendU16(nil, uint16(len(entry)))
		snl = append(snl, entry...)
		b = appendExt(b, 0x0000, snl)
	}

	// supported_versions extension (for TLS 1.3 signaling when needed)
	// heartbeat extension (type 0x000F) — required for Heartbleed detection
	b = appendExt(b, 0x000F, []byte{0x01}) // peer_allowed_to_send

	// renegotiation_info (empty RI)
	b = appendExt(b, 0xFF01, []byte{0x00})

	// elliptic_curves / supported_groups
	curves := []uint16{0x001D, 0x0017, 0x0018} // x25519, secp256r1, secp384r1
	curvesData := appendU16(nil, uint16(len(curves)*2))
	for _, c := range curves {
		curvesData = appendU16(curvesData, c)
	}
	b = appendExt(b, 0x000A, curvesData)

	// ec_point_formats (uncompressed)
	b = appendExt(b, 0x000B, []byte{0x01, 0x00})

	return b
}

func appendExt(b []byte, extType uint16, data []byte) []byte {
	b = appendU16(b, extType)
	b = appendU16(b, uint16(len(data)))
	b = append(b, data...)
	return b
}

// ── ServerHello / Alert reader ────────────────────────────────────────────────

func readServerResponse(conn net.Conn) (*RawResult, error) {
	// Read TLS records until we get a ServerHello or an Alert.
	for {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return nil, fmt.Errorf("read record header: %w", err)
		}
		recType := hdr[0]
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		// TLS max plaintext fragment is 16384 bytes (RFC 8446 §5.1).
		// Larger values indicate a non-TLS server or corrupt data.
		if recLen > 16384 {
			return nil, fmt.Errorf("oversized TLS record (%d bytes) — not a TLS server?", recLen)
		}

		payload := make([]byte, recLen)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return nil, fmt.Errorf("read record payload: %w", err)
		}

		switch recType {
		case recordAlert:
			if len(payload) < 2 {
				return nil, fmt.Errorf("truncated alert")
			}
			return &RawResult{Alert: &RawAlert{Level: payload[0], Description: payload[1]}}, nil

		case recordHandshake:
			res, err := parseHandshakeRecord(payload)
			if err != nil || res != nil {
				return res, err
			}
			// not a ServerHello — keep reading

		default:
			// skip unexpected record types
		}
	}
}

func parseHandshakeRecord(data []byte) (*RawResult, error) {
	for len(data) >= 4 {
		msgType := data[0]
		msgLen := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
		if 4+msgLen > len(data) {
			return nil, fmt.Errorf("truncated handshake message")
		}
		body := data[4 : 4+msgLen]

		if msgType == msgServerHello {
			return parseServerHello(body)
		}
		data = data[4+msgLen:]
	}
	return nil, nil
}

func parseServerHello(b []byte) (*RawResult, error) {
	// server_version(2) + random(32) + session_id_len(1) + ...
	if len(b) < 35 {
		return nil, fmt.Errorf("ServerHello too short")
	}
	res := &RawResult{}
	res.ServerVersion = binary.BigEndian.Uint16(b[0:2])
	sidLen := int(b[34])
	off := 35 + sidLen
	if off+3 > len(b) {
		return nil, fmt.Errorf("ServerHello truncated after session_id")
	}
	res.CipherSuite = binary.BigEndian.Uint16(b[off : off+2])
	res.CompressionMethod = b[off+2]
	return res, nil
}

// ── Heartbleed raw probe ──────────────────────────────────────────────────────

// HeartbleedProbe returns true if the server responds to a malformed
// HeartbeatRequest with a HeartbeatResponse that leaks data (CVE-2014-0160).
func HeartbleedProbe(opts Options) (bool, error) {
	conn, err := DialTCP(opts)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(opts.timeout()))

	// Send a ClientHello that advertises the heartbeat extension.
	ciphers := []uint16{
		0xC02B, 0xC02F, 0x009E, 0x009F, 0xC02C, 0xC030,
		0x0035, 0x002F, CipherRenegInfo,
	}
	hello := buildClientHello(opts.sni(), VerTLS12, ciphers, false)
	if _, err := conn.Write(hello); err != nil {
		return false, err
	}

	// Read until ServerHelloDone (type 14) or error.
	if err := readUntilServerHelloDone(conn); err != nil {
		return false, err
	}

	// Send a malformed HeartbeatRequest: payload_length claims 0x4000 bytes
	// but the actual payload is only 3 bytes.
	hb := buildMalformedHeartbeat()
	if _, err := conn.Write(hb); err != nil {
		return false, err
	}

	// If vulnerable, server responds with a HeartbeatResponse record;
	// otherwise it closes the connection or sends a fatal alert.
	hdr := make([]byte, 5)
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return false, nil // connection closed — not vulnerable
	}
	return hdr[0] == recordHeartbeat, nil
}

func readUntilServerHelloDone(conn net.Conn) error {
	for {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return err
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		payload := make([]byte, recLen)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return err
		}
		if hdr[0] != recordHandshake {
			continue
		}
		// Scan handshake messages in this record.
		data := payload
		for len(data) >= 4 {
			msgType := data[0]
			msgLen := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
			if msgType == 14 { // ServerHelloDone
				return nil
			}
			if 4+msgLen > len(data) {
				return nil // truncated
			}
			data = data[4+msgLen:]
		}
	}
}

func buildMalformedHeartbeat() []byte {
	// HeartbeatRequest: type=1(request), payload_length=0x4000, payload=3 bytes
	payload := []byte{0x01, 0x40, 0x00, 0x01, 0x02, 0x03}
	rec := []byte{recordHeartbeat, 0x03, 0x02} // TLS 1.1 record header
	rec = appendU16(rec, uint16(len(payload)))
	rec = append(rec, payload...)
	return rec
}

// ── utility ───────────────────────────────────────────────────────────────────

func appendU16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

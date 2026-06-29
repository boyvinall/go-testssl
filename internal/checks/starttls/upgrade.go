package starttls

import (
	"fmt"
	"net"
	"time"
)

// Negotiate performs the appropriate STARTTLS handshake for the given protocol,
// returning the plain connection ready for TLS upgrade.
func Negotiate(conn net.Conn, protocol string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	switch protocol {
	case "smtp", "lmtp":
		return SMTP(conn, timeout)
	case "imap":
		return IMAP(conn, timeout)
	case "pop3":
		return POP3(conn, timeout)
	case "ftp":
		return FTP(conn, timeout)
	default:
		return fmt.Errorf("unsupported STARTTLS protocol: %q", protocol)
	}
}

// FTP performs STARTTLS negotiation for FTP (RFC 4217).
func FTP(conn net.Conn, timeout time.Duration) error {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	buf := make([]byte, 512)

	// Read FTP greeting (220 ...).
	n, err := conn.Read(buf)
	if err != nil {
		return fmt.Errorf("FTP greeting: %w", err)
	}
	if len(buf[:n]) < 3 || string(buf[:3]) != "220" {
		return fmt.Errorf("unexpected FTP greeting: %q", string(buf[:n]))
	}

	// Send AUTH TLS.
	if _, err := fmt.Fprintf(conn, "AUTH TLS\r\n"); err != nil {
		return err
	}
	n, err = conn.Read(buf)
	if err != nil {
		return fmt.Errorf("FTP AUTH TLS: %w", err)
	}
	if len(buf[:n]) < 3 || string(buf[:3]) != "234" {
		return fmt.Errorf("FTP AUTH TLS failed: %q", string(buf[:n]))
	}

	return nil
}

// DefaultPort returns the default port for a STARTTLS protocol.
func DefaultPort(protocol string) int {
	switch protocol {
	case "smtp":
		return 25
	case "smtps":
		return 465
	case "imap":
		return 143
	case "imaps":
		return 993
	case "pop3":
		return 110
	case "pop3s":
		return 995
	case "ftp":
		return 21
	case "lmtp":
		return 24
	default:
		return 443
	}
}

// IsStartTLSPort returns whether the given port typically uses STARTTLS.
func IsStartTLSPort(port int) (string, bool) {
	m := map[int]string{
		25: "smtp", 587: "smtp", 143: "imap", 110: "pop3",
		21: "ftp", 24: "lmtp",
	}
	proto, ok := m[port]
	return proto, ok
}

// ConnectAndUpgrade opens a TCP connection, performs STARTTLS negotiation,
// and returns the upgraded net.Conn ready for crypto/tls wrapping.
func ConnectAndUpgrade(host, ip string, port int, protocol string, timeout time.Duration) (net.Conn, error) {
	h := host
	if ip != "" {
		h = ip
	}
	addr := net.JoinHostPort(h, fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	if err := Negotiate(conn, protocol, timeout); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("STARTTLS %s: %w", protocol, err)
	}
	return conn, nil
}

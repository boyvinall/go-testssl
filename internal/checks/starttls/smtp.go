// Package starttls implements STARTTLS negotiation for SMTP, IMAP, and POP3.
package starttls

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"time"
)

// SMTP performs STARTTLS negotiation for SMTP (RFC 3207).
// Returns the upgraded net.Conn ready for TLS, or an error.
func SMTP(conn net.Conn, timeout time.Duration) error {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	br := bufio.NewReader(conn)

	// Read the SMTP greeting.
	if err := readSMTPResponse(br, "220"); err != nil {
		return fmt.Errorf("SMTP greeting: %w", err)
	}

	// Send EHLO.
	if _, err := fmt.Fprintf(conn, "EHLO go-testssl\r\n"); err != nil {
		return err
	}
	if err := readSMTPResponse(br, "250"); err != nil {
		return fmt.Errorf("SMTP EHLO: %w", err)
	}

	// Send STARTTLS.
	if _, err := fmt.Fprintf(conn, "STARTTLS\r\n"); err != nil {
		return err
	}
	if err := readSMTPResponse(br, "220"); err != nil {
		return fmt.Errorf("SMTP STARTTLS: %w", err)
	}

	return nil
}

func readSMTPResponse(br *bufio.Reader, expectCode string) error {
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		line = strings.TrimRight(line, "\r\n")
		if len(line) < 3 {
			return fmt.Errorf("short SMTP line: %q", line)
		}
		code := line[:3]
		if len(line) > 3 && line[3] == '-' {
			continue // multi-line response, keep reading
		}
		if code != expectCode {
			return fmt.Errorf("expected %s, got %s: %q", expectCode, code, line)
		}
		return nil
	}
}

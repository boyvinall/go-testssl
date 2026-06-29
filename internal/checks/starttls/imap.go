package starttls

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"time"
)

// IMAP performs STARTTLS negotiation for IMAP (RFC 2595 / RFC 3501).
func IMAP(conn net.Conn, timeout time.Duration) error {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	br := bufio.NewReader(conn)

	// Read the IMAP greeting.
	line, err := br.ReadString('\n')
	if err != nil {
		return fmt.Errorf("IMAP greeting: %w", err)
	}
	if !strings.HasPrefix(line, "* OK") {
		return fmt.Errorf("unexpected IMAP greeting: %q", strings.TrimRight(line, "\r\n"))
	}

	// Send CAPABILITY to check STARTTLS support.
	if _, err := fmt.Fprintf(conn, "a001 CAPABILITY\r\n"); err != nil {
		return err
	}
	hasTLS := false
	for {
		line, err = br.ReadString('\n')
		if err != nil {
			return fmt.Errorf("IMAP CAPABILITY: %w", err)
		}
		if strings.Contains(line, "STARTTLS") {
			hasTLS = true
		}
		if strings.HasPrefix(line, "a001 ") {
			break
		}
	}
	if !hasTLS {
		return fmt.Errorf("server does not advertise STARTTLS capability")
	}

	// Send STARTTLS.
	if _, err := fmt.Fprintf(conn, "a002 STARTTLS\r\n"); err != nil {
		return err
	}
	line, err = br.ReadString('\n')
	if err != nil {
		return fmt.Errorf("IMAP STARTTLS response: %w", err)
	}
	if !strings.HasPrefix(line, "a002 OK") {
		return fmt.Errorf("IMAP STARTTLS failed: %q", strings.TrimRight(line, "\r\n"))
	}

	return nil
}

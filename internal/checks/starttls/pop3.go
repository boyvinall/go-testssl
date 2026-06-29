package starttls

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"time"
)

// POP3 performs STARTTLS negotiation for POP3 (RFC 2595).
func POP3(conn net.Conn, timeout time.Duration) error {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	br := bufio.NewReader(conn)

	// Read POP3 greeting.
	line, err := br.ReadString('\n')
	if err != nil {
		return fmt.Errorf("POP3 greeting: %w", err)
	}
	if !strings.HasPrefix(line, "+OK") {
		return fmt.Errorf("unexpected POP3 greeting: %q", strings.TrimRight(line, "\r\n"))
	}

	// Send STLS command.
	if _, err := fmt.Fprintf(conn, "STLS\r\n"); err != nil {
		return err
	}
	line, err = br.ReadString('\n')
	if err != nil {
		return fmt.Errorf("POP3 STLS response: %w", err)
	}
	if !strings.HasPrefix(line, "+OK") {
		return fmt.Errorf("POP3 STLS failed: %q", strings.TrimRight(line, "\r\n"))
	}

	return nil
}

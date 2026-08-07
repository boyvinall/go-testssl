// Package probe provides TLS connection helpers used by all check functions.
// Two modes:
//  1. crypto/tls-based  — reliable, modern, Go-managed handshake
//  2. raw TCP           — minimal ClientHello/ServerHello for legacy cipher probing
package probe

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"time"
)

const defaultTimeout = 10 * time.Second

// Options controls how a TLS connection is established.
type Options struct {
	Host                 string
	IP                   string // explicit IP (overrides DNS); empty = use Host
	Port                 int
	Timeout              time.Duration
	MinVersion           uint16 // tls.VersionTLS10 etc.
	MaxVersion           uint16
	CipherSuites         []uint16 // nil = let crypto/tls decide
	ServerName           string   // SNI; empty = use Host
	InsecureSkipVerify   bool
	RootCAs              *x509.CertPool
	ClientCert           *tls.Certificate
	RenegotiationSupport tls.RenegotiationSupport
}

func (o *Options) addr() string {
	host := o.Host
	if o.IP != "" {
		host = o.IP
	}
	return net.JoinHostPort(host, fmt.Sprintf("%d", o.Port))
}

// network returns "tcp4" or "tcp6" when the IP is known, otherwise "tcp".
// Using an explicit family prevents the OS from quietly choosing IPv4 when an IPv6
// address was requested (or vice-versa) on dual-stack systems.
func (o *Options) network() string {
	if o.IP != "" {
		if ip := net.ParseIP(o.IP); ip != nil {
			if ip.To4() == nil {
				return "tcp6"
			}
			return "tcp4"
		}
	}
	return "tcp"
}

func (o *Options) sni() string {
	if o.ServerName != "" {
		return o.ServerName
	}
	return o.Host
}

func (o *Options) timeout() time.Duration {
	if o.Timeout > 0 {
		return o.Timeout
	}
	return defaultTimeout
}

// Dial opens a TLS connection using crypto/tls and returns it together with
// the negotiated connection state. Callers must close the returned conn.
func Dial(opts Options) (*tls.Conn, *tls.ConnectionState, error) {
	tlsCfg := &tls.Config{
		ServerName:         opts.sni(),
		MinVersion:         opts.MinVersion,
		MaxVersion:         opts.MaxVersion,
		InsecureSkipVerify: opts.InsecureSkipVerify,
		RootCAs:            opts.RootCAs,
		Renegotiation:      opts.RenegotiationSupport,
	}
	if len(opts.CipherSuites) > 0 {
		tlsCfg.CipherSuites = opts.CipherSuites
	}
	if opts.ClientCert != nil {
		tlsCfg.Certificates = []tls.Certificate{*opts.ClientCert}
	}

	dialer := &net.Dialer{Timeout: opts.timeout()}
	conn, err := tls.DialWithDialer(dialer, opts.network(), opts.addr(), tlsCfg)
	if err != nil {
		return nil, nil, err
	}
	state := conn.ConnectionState()
	return conn, &state, nil
}

// DialTCP opens a plain TCP connection (used by the raw probe layer and STARTTLS).
func DialTCP(opts Options) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: opts.timeout()}
	return dialer.Dial(opts.network(), opts.addr())
}

// UpgradeTLS wraps an existing net.Conn in TLS (used after STARTTLS negotiation).
func UpgradeTLS(conn net.Conn, opts Options) (*tls.Conn, *tls.ConnectionState, error) {
	tlsCfg := &tls.Config{
		ServerName:         opts.sni(),
		MinVersion:         opts.MinVersion,
		MaxVersion:         opts.MaxVersion,
		InsecureSkipVerify: opts.InsecureSkipVerify,
		RootCAs:            opts.RootCAs,
	}
	if len(opts.CipherSuites) > 0 {
		tlsCfg.CipherSuites = opts.CipherSuites
	}
	if opts.ClientCert != nil {
		tlsCfg.Certificates = []tls.Certificate{*opts.ClientCert}
	}

	tlsConn := tls.Client(conn, tlsCfg)
	_ = tlsConn.SetDeadline(time.Now().Add(opts.timeout()))
	if err := tlsConn.Handshake(); err != nil {
		_ = tlsConn.Close()
		return nil, nil, err
	}
	state := tlsConn.ConnectionState()
	return tlsConn, &state, nil
}

// ProbeVersion attempts to connect using exactly the given TLS version range.
// Returns true if the handshake succeeded.
func ProbeVersion(opts Options, version uint16) (bool, *tls.ConnectionState, error) {
	o := opts
	o.MinVersion = version
	o.MaxVersion = version
	o.InsecureSkipVerify = true
	conn, state, err := Dial(o)
	if err != nil {
		return false, nil, err
	}
	_ = conn.Close()
	return true, state, nil
}

// ProbeCipher attempts a handshake restricted to a single cipher suite.
// Returns (negotiatedCipher, ok, error).
//
// For TLS 1.2 and earlier suites, MaxVersion is capped at TLS 1.2 because
// crypto/tls ignores CipherSuites for TLS 1.3 connections, which would
// cause all TLS 1.2 suites to be misreported as "not offered" on servers
// that prefer TLS 1.3.
func ProbeCipher(opts Options, cipher uint16) (uint16, bool, error) {
	o := opts
	o.CipherSuites = []uint16{cipher}
	o.InsecureSkipVerify = true
	if !isTLS13Suite(cipher) {
		o.MaxVersion = tls.VersionTLS12
	}
	conn, state, err := Dial(o)
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = conn.Close() }()
	return state.CipherSuite, state.CipherSuite == cipher, nil
}

// isTLS13Suite returns true if the cipher suite ID is a TLS 1.3 suite (0x13xx range).
func isTLS13Suite(id uint16) bool {
	return id >= 0x1301 && id <= 0x1305
}

// GetCertChain connects and returns the server's full certificate chain.
func GetCertChain(opts Options) ([]*x509.Certificate, *tls.ConnectionState, error) {
	o := opts
	o.InsecureSkipVerify = true // we'll verify manually
	conn, state, err := Dial(o)
	if err != nil {
		return nil, nil, err
	}
	_ = conn.Close()
	return state.PeerCertificates, state, nil
}

// ResolveIP resolves the first IPv4 address for a hostname.
func ResolveIP(host string) (string, error) {
	addrs, err := net.LookupHost(host)
	if err != nil {
		return "", err
	}
	for _, a := range addrs {
		if ip := net.ParseIP(a); ip != nil && ip.To4() != nil {
			return a, nil
		}
	}
	if len(addrs) > 0 {
		return addrs[0], nil
	}
	return "", fmt.Errorf("no addresses for %s", host)
}

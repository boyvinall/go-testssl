// Package scanner orchestrates a list of checks against one target.
// It imports result/ for shared types and output/ for the Sink interface;
// it does NOT import checks/ (that's done by main.go to avoid cycles).
package scanner

import (
	"fmt"
	"net"
	"time"

	"github.com/boyvinall/go-testssl/internal/output"
	"github.com/boyvinall/go-testssl/internal/result"
)

// CheckFn is the function signature every check must implement.
type CheckFn func(sink output.Sink) error

// Runner orchestrates a list of CheckFns for one target and collects results.
type Runner struct {
	target string
	ip     string
	port   int
	sink   output.Sink
	checks []CheckFn
}

// NewRunner creates a Runner.
func NewRunner(host string, port int, ip string, sink output.Sink) *Runner {
	return &Runner{
		target: fmt.Sprintf("%s:%d", host, port),
		ip:     ip,
		port:   port,
		sink:   sink,
	}
}

// Add appends a check.
func (r *Runner) Add(fn CheckFn) {
	r.checks = append(r.checks, fn)
}

// Run executes all registered checks and returns a ScanResult.
func (r *Runner) Run() (*result.ScanResult, error) {
	start := time.Now()
	res := &result.ScanResult{
		Target: r.target,
		IP:     r.ip,
		Port:   r.port,
	}

	capSink := &capturingSink{delegate: r.sink, result: res}
	for _, fn := range r.checks {
		if err := fn(capSink); err != nil {
			capSink.Finding(result.Finding{
				ID:      "check_error",
				Title:   "Check error",
				Finding: err.Error(),
				Level:   result.SeverityWarn,
			})
		}
	}

	res.ScanTime = time.Since(start)
	r.sink.Done(res)
	return res, nil
}

// ResolveIP resolves the first address for host, or returns host if it's already an IP.
func ResolveIP(host string) (string, error) {
	addrs, err := ResolveAllIPs(host, false, false)
	if err != nil {
		return "", err
	}
	return addrs[0], nil
}

// ResolveAllIPs resolves all addresses for host. If ipv4Only or ipv6Only is set,
// only addresses of that family are returned. Returns host unchanged if it is already an IP.
func ResolveAllIPs(host string, ipv4Only, ipv6Only bool) ([]string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []string{host}, nil
	}
	addrs, err := net.LookupHost(host)
	if err != nil {
		return nil, fmt.Errorf("DNS lookup failed for %s: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no addresses for %s", host)
	}
	if !ipv4Only && !ipv6Only {
		return addrs, nil
	}
	var filtered []string
	for _, a := range addrs {
		ip := net.ParseIP(a)
		isV4 := ip.To4() != nil
		if (ipv4Only && isV4) || (ipv6Only && !isV4) {
			filtered = append(filtered, a)
		}
	}
	if len(filtered) == 0 {
		family := "IPv4"
		if ipv6Only {
			family = "IPv6"
		}
		return nil, fmt.Errorf("no %s addresses for %s", family, host)
	}
	return filtered, nil
}

// capturingSink wraps a sink and records findings onto the ScanResult.
type capturingSink struct {
	delegate output.Sink
	result   *result.ScanResult
}

func (c *capturingSink) Banner(version string)                  { c.delegate.Banner(version) }
func (c *capturingSink) SectionHeader(name string)              { c.delegate.SectionHeader(name) }
func (c *capturingSink) Done(r *result.ScanResult)              { c.delegate.Done(r) }
func (c *capturingSink) Close() error                           { return c.delegate.Close() }
func (c *capturingSink) PrintTarget(h string, p int, ip string) { c.delegate.PrintTarget(h, p, ip) }
func (c *capturingSink) Finding(f result.Finding) {
	c.result.Findings = append(c.result.Findings, f)
	c.delegate.Finding(f)
}

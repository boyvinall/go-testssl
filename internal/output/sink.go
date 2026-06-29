package output

import (
	"github.com/boyvinall/go-testssl/internal/result"
)

// Sink is the output abstraction. Each formatter implements this interface
// so check code never needs to know whether results go to a terminal or a file.
type Sink interface {
	Banner(version string)
	SectionHeader(name string)
	Finding(f result.Finding)
	Done(r *result.ScanResult)
	Close() error
	// PrintTarget prints the scan target header line (host:port IP).
	// JSON/discard sinks are no-ops; TerminalSink prints the formatted line.
	PrintTarget(host string, port int, ip string)
}

// MultiSink fans out to multiple sinks (e.g. terminal + JSON file simultaneously).
type MultiSink []Sink

func (m MultiSink) Banner(version string)     { fanOut(m, func(s Sink) { s.Banner(version) }) }
func (m MultiSink) SectionHeader(name string) { fanOut(m, func(s Sink) { s.SectionHeader(name) }) }
func (m MultiSink) Finding(f result.Finding)  { fanOut(m, func(s Sink) { s.Finding(f) }) }
func (m MultiSink) Done(r *result.ScanResult) { fanOut(m, func(s Sink) { s.Done(r) }) }
func (m MultiSink) PrintTarget(host string, port int, ip string) {
	fanOut(m, func(s Sink) { s.PrintTarget(host, port, ip) })
}
func (m MultiSink) Close() error {
	var last error
	for _, s := range m {
		if err := s.Close(); err != nil {
			last = err
		}
	}
	return last
}

func fanOut(sinks []Sink, fn func(Sink)) {
	for _, s := range sinks {
		fn(s)
	}
}

// DiscardSink swallows all output — useful for testing.
type DiscardSink struct{}

func (DiscardSink) Banner(string)                   {}
func (DiscardSink) SectionHeader(string)            {}
func (DiscardSink) Finding(result.Finding)          {}
func (DiscardSink) Done(*result.ScanResult)         {}
func (DiscardSink) PrintTarget(string, int, string) {}
func (DiscardSink) Close() error                    { return nil }

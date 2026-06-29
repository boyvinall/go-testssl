// Package result defines the shared Finding, Severity, and ScanResult types.
// It has no imports from other internal packages, preventing import cycles.
package result

import "time"

// Severity mirrors testssl.sh's severity levels.
type Severity int

const (
	SeverityInfo      Severity = 0
	SeverityOK        Severity = 1
	SeverityLow       Severity = 2
	SeverityMedium    Severity = 3
	SeverityHigh      Severity = 4
	SeverityCritical  Severity = 5
	SeverityWarn      Severity = 6 // non-security warnings
	SeverityNotTested Severity = 7
)

func (s Severity) String() string {
	switch s {
	case SeverityInfo:
		return "INFO"
	case SeverityOK:
		return "OK"
	case SeverityLow:
		return "LOW"
	case SeverityMedium:
		return "MEDIUM"
	case SeverityHigh:
		return "HIGH"
	case SeverityCritical:
		return "CRITICAL"
	case SeverityWarn:
		return "WARN"
	case SeverityNotTested:
		return "NOT TESTED"
	default:
		return "UNKNOWN"
	}
}

// Finding is the universal result unit — one finding per check or sub-check.
type Finding struct {
	ID      string // machine-readable key, e.g. "heartbleed", "TLS_1_0"
	Title   string // human-readable label printed in the left column
	Finding string // detail text printed in the right column
	Level   Severity
	CVE     string // optional CVE identifier
	CWE     string // optional CWE identifier
}

// ScanResult collects all findings for one target.
type ScanResult struct {
	Target   string
	IP       string
	Port     int
	ScanTime time.Duration
	Findings []Finding
}

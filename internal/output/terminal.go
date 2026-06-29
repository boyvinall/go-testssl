package output

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/boyvinall/go-testssl/internal/result"
)

const (
	ansiReset      = "\033[0m"
	ansiBold       = "\033[1m"
	ansiRed        = "\033[31m"
	ansiGreen      = "\033[32m"
	ansiYellow     = "\033[33m"
	ansiBlue       = "\033[34m"
	ansiMagenta    = "\033[35m"
	ansiCyan       = "\033[36m"
	ansiGrey       = "\033[90m"
	ansiBoldRed    = "\033[1;31m"
	ansiBoldGreen  = "\033[1;32m"
	ansiBoldYellow = "\033[1;33m"
	ansiBoldBlue   = "\033[1;34m"
)

// TerminalSink writes colored output to a writer (defaults to os.Stdout).
type TerminalSink struct {
	w          io.Writer
	color      int  // 0=none 1=B/W 2=color 3=extra
	colorBlind bool // swap green↔blue
	wide       bool
	quiet      bool
}

// NewTerminalSink creates a terminal sink. color: 0-3, colorBlind swaps green/blue.
func NewTerminalSink(w io.Writer, color int, colorBlind, wide, quiet bool) *TerminalSink {
	if w == nil {
		w = os.Stdout
	}
	return &TerminalSink{w: w, color: color, colorBlind: colorBlind, wide: wide, quiet: quiet}
}

func (t *TerminalSink) Banner(version string) {
	if t.quiet {
		return
	}
	t.bold("#####################################################################\n")
	_, _ = fmt.Fprintf(t.w, "  go-testssl %s\n", version)
	t.bold("#####################################################################\n\n")
}

func (t *TerminalSink) SectionHeader(name string) {
	_, _ = fmt.Fprintf(t.w, "\n")
	t.bold(fmt.Sprintf(" %-35s", name))
	_, _ = fmt.Fprintf(t.w, "\n")
}

// titleWidth is the left-column width for finding titles.
const titleWidth = 36

func (t *TerminalSink) Finding(f result.Finding) {
	title := fmt.Sprintf(" %-*s", titleWidth, f.Title)
	detail := f.Finding

	switch t.color {
	case 0:
		_, _ = fmt.Fprintf(t.w, "%s%s\n", title, detail)
	default:
		colored := t.colorFor(f.Level)
		_, _ = fmt.Fprintf(t.w, "%s%s%s%s\n", title, colored, detail, ansiReset)
	}
}

func (t *TerminalSink) Done(result *result.ScanResult) {
	scanTime := result.ScanTime
	_, _ = fmt.Fprintf(t.w, "\n Done %s --%.0fs--\n\n", result.Target, scanTime.Seconds())
}

func (t *TerminalSink) Close() error { return nil }

// ── helpers ────────────────────────────────────────────────────────────────

func (t *TerminalSink) colorFor(s result.Severity) string {
	if t.color == 0 {
		return ""
	}
	green := ansiGreen
	blue := ansiBlue
	if t.colorBlind {
		green, blue = blue, green
	}
	switch s {
	case result.SeverityOK:
		return green
	case result.SeverityInfo:
		return blue
	case result.SeverityLow:
		return ansiCyan
	case result.SeverityMedium:
		return ansiYellow
	case result.SeverityHigh:
		return ansiRed
	case result.SeverityCritical:
		return ansiBoldRed
	case result.SeverityWarn:
		return ansiMagenta
	case result.SeverityNotTested:
		return ansiGrey
	default:
		return ""
	}
}

func (t *TerminalSink) bold(s string) {
	if t.color > 0 {
		_, _ = fmt.Fprintf(t.w, "%s%s%s", ansiBold, s, ansiReset)
	} else {
		_, _ = fmt.Fprint(t.w, s)
	}
}

// FormatDuration formats a duration like testssl.sh's scan-time output.
func FormatDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	m := int(d.Minutes())
	s := int(d.Seconds()) % 60
	return fmt.Sprintf("%dm%ds", m, s)
}

// Truncate clips a string for display in narrow columns.
func Truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-1] + "…"
}

// Join is a convenience for building finding detail strings.
func Join(parts []string, sep string) string {
	return strings.Join(parts, sep)
}

// SeverityTag returns the uppercase severity tag suitable for log/JSON output.
func SeverityTag(s result.Severity) string {
	return s.String()
}

// PrintTarget prints the target line at the start of a scan.
func (t *TerminalSink) PrintTarget(host string, port int, ip string) {
	t.bold(fmt.Sprintf(" Start %s", time.Now().Format("2006-01-02 15:04:05")))
	_, _ = fmt.Fprintf(t.w, "  -->> %s:%d (%s) <<--\n\n", host, port, ip)
}

package output

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/boyvinall/go-testssl/internal/result"
)

// ── Flat JSON ────────────────────────────────────────────────────────────────

// jsonFinding is the flat JSON record shape (one object per finding, newline-delimited).
type jsonFinding struct {
	ID       string `json:"id"`
	IP       string `json:"ip"`
	Port     int    `json:"port"`
	Severity string `json:"severity"`
	Finding  string `json:"finding"`
	CVE      string `json:"cve,omitempty"`
	CWE      string `json:"cwe,omitempty"`
}

// JSONSink writes flat newline-delimited JSON (one object per finding).
type JSONSink struct {
	w    io.Writer
	ip   string
	port int
	enc  *json.Encoder
}

func NewJSONSink(w io.Writer) *JSONSink {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return &JSONSink{w: w, enc: enc}
}

func (j *JSONSink) Banner(version string)           {}
func (j *JSONSink) SectionHeader(name string)       {}
func (j *JSONSink) PrintTarget(string, int, string) {}
func (j *JSONSink) Close() error                    { return nil }

func (j *JSONSink) Finding(f result.Finding) {
	_ = j.enc.Encode(jsonFinding{
		ID:       f.ID,
		IP:       j.ip,
		Port:     j.port,
		Severity: f.Level.String(),
		Finding:  f.Finding,
		CVE:      f.CVE,
		CWE:      f.CWE,
	})
}

func (j *JSONSink) Done(result *result.ScanResult) {
	_ = j.enc.Encode(map[string]any{
		"id":       "scanTime",
		"ip":       result.IP,
		"port":     result.Port,
		"severity": "INFO",
		"finding":  fmt.Sprintf("%.1fs", result.ScanTime.Seconds()),
	})
}

func (j *JSONSink) SetTarget(ip string, port int) {
	j.ip = ip
	j.port = port
}

// ── Pretty (structured) JSON ─────────────────────────────────────────────────

// prettyReport is the top-level structure for pretty JSON output.
type prettyReport struct {
	ScanTime time.Time       `json:"scanTime"`
	Target   string          `json:"target"`
	IP       string          `json:"ip"`
	Port     int             `json:"port"`
	Findings []prettyFinding `json:"findings"`
}

type prettyFinding struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Finding  string `json:"finding"`
	CVE      string `json:"cve,omitempty"`
	CWE      string `json:"cwe,omitempty"`
}

// PrettyJSONSink buffers findings and writes a single well-formatted JSON object on Close.
type PrettyJSONSink struct {
	w       io.Writer
	report  prettyReport
	started time.Time
}

func NewPrettyJSONSink(w io.Writer) *PrettyJSONSink {
	return &PrettyJSONSink{w: w, started: time.Now()}
}

func (p *PrettyJSONSink) Banner(version string)           {}
func (p *PrettyJSONSink) SectionHeader(name string)       {}
func (p *PrettyJSONSink) PrintTarget(string, int, string) {}

func (p *PrettyJSONSink) Finding(f result.Finding) {
	p.report.Findings = append(p.report.Findings, prettyFinding{
		ID:       f.ID,
		Title:    f.Title,
		Severity: f.Level.String(),
		Finding:  f.Finding,
		CVE:      f.CVE,
		CWE:      f.CWE,
	})
}

func (p *PrettyJSONSink) Done(result *result.ScanResult) {
	p.report.Target = result.Target
	p.report.IP = result.IP
	p.report.Port = result.Port
	p.report.ScanTime = p.started
}

func (p *PrettyJSONSink) Close() error {
	enc := json.NewEncoder(p.w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(p.report)
}

func (p *PrettyJSONSink) SetTarget(ip string, port int) {
	p.report.IP = ip
	p.report.Port = port
}

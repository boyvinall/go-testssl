package checks

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/boyvinall/go-testssl/internal/config"
	"github.com/boyvinall/go-testssl/internal/output"
	"github.com/boyvinall/go-testssl/internal/result"
)

// RunHeaders tests HTTP security headers.
// Corresponds to testssl.sh's run_http_header, run_hsts, run_security_headers, etc.
func RunHeaders(cfg *config.Config, sink output.Sink) error {
	sink.SectionHeader("Testing HTTP security headers")

	target := fmt.Sprintf("https://%s:%d/", cfg.Host, cfg.Port)
	u, err := url.Parse(target)
	if err != nil {
		return err
	}
	_ = u

	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				ServerName:         cfg.Host,
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // don't follow redirects
		},
	}

	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return err
	}
	if cfg.Sneaky {
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible)")
	} else {
		ua := cfg.UserAgent
		if ua == "" {
			ua = "go-testssl"
		}
		req.Header.Set("User-Agent", ua)
	}
	if cfg.BasicAuth != "" {
		parts := strings.SplitN(cfg.BasicAuth, ":", 2)
		if len(parts) == 2 {
			req.SetBasicAuth(parts[0], parts[1])
		}
	}
	if cfg.ReqHeader != "" {
		kv := strings.SplitN(cfg.ReqHeader, ":", 2)
		if len(kv) == 2 {
			req.Header.Set(strings.TrimSpace(kv[0]), strings.TrimSpace(kv[1]))
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		sink.Finding(result.Finding{
			ID:      "HTTP_status",
			Title:   "HTTP status code",
			Finding: fmt.Sprintf("Could not fetch: %v", err),
			Level:   result.SeverityWarn,
		})
		return nil
	}
	defer func() { _ = resp.Body.Close() }()

	sink.Finding(result.Finding{
		ID:      "HTTP_status",
		Title:   "HTTP status code",
		Finding: resp.Status,
		Level:   result.SeverityInfo,
	})

	// ── Server banner ─────────────────────────────────────────────────────
	if sv := resp.Header.Get("Server"); sv != "" {
		sink.Finding(result.Finding{
			ID:      "HTTP_server_banner",
			Title:   "Server banner",
			Finding: sv,
			Level:   result.SeverityInfo,
		})
	}

	// ── HSTS ──────────────────────────────────────────────────────────────
	hsts := resp.Header.Get("Strict-Transport-Security")
	if hsts == "" {
		sink.Finding(result.Finding{
			ID:      "HSTS",
			Title:   "HSTS",
			Finding: "not offered",
			Level:   result.SeverityMedium,
		})
	} else {
		maxAge := parseHSTSMaxAge(hsts)
		includeSubdomains := strings.Contains(strings.ToLower(hsts), "includesubdomains")
		preload := strings.Contains(strings.ToLower(hsts), "preload")

		level := result.SeverityOK
		detail := fmt.Sprintf("max-age=%d", maxAge)
		if maxAge < 15768000 { // < 6 months
			level = result.SeverityLow
			detail += " -- max-age too low"
		}
		if includeSubdomains {
			detail += ", includeSubDomains"
		}
		if preload {
			detail += ", preload"
		}
		sink.Finding(result.Finding{
			ID:      "HSTS",
			Title:   "HSTS",
			Finding: detail,
			Level:   level,
		})
	}

	// ── Security headers ──────────────────────────────────────────────────
	headers := []struct {
		header string
		id     string
		title  string
	}{
		{"X-Frame-Options", "X_Frame_Options", "X-Frame-Options"},
		{"X-Content-Type-Options", "X_Content_Type_Options", "X-Content-Type-Options"},
		{"X-XSS-Protection", "X_XSS_Protection", "X-XSS-Protection"},
		{"Content-Security-Policy", "CSP", "Content Security Policy (CSP)"},
		{"Referrer-Policy", "Referrer_Policy", "Referrer Policy"},
		{"Permissions-Policy", "Permissions_Policy", "Permissions Policy"},
	}

	for _, h := range headers {
		v := resp.Header.Get(h.header)
		if v == "" {
			sink.Finding(result.Finding{
				ID:      h.id,
				Title:   h.title,
				Finding: "not set",
				Level:   result.SeverityInfo,
			})
		} else {
			sink.Finding(result.Finding{
				ID:      h.id,
				Title:   h.title,
				Finding: output.Truncate(v, 120),
				Level:   result.SeverityOK,
			})
		}
	}

	// ── Cookies ───────────────────────────────────────────────────────────
	for _, cookie := range resp.Cookies() {
		flags := []string{}
		if cookie.Secure {
			flags = append(flags, "Secure")
		} else {
			flags = append(flags, "!Secure")
		}
		if cookie.HttpOnly {
			flags = append(flags, "HttpOnly")
		} else {
			flags = append(flags, "!HttpOnly")
		}
		if cookie.SameSite != http.SameSiteDefaultMode {
			flags = append(flags, sameSiteName(cookie.SameSite))
		}

		level := result.SeverityOK
		if !cookie.Secure {
			level = result.SeverityHigh
		} else if !cookie.HttpOnly {
			level = result.SeverityLow
		}

		sink.Finding(result.Finding{
			ID:      fmt.Sprintf("cookie_%s", cookie.Name),
			Title:   fmt.Sprintf("Cookie %s", output.Truncate(cookie.Name, 20)),
			Finding: strings.Join(flags, "; "),
			Level:   level,
		})
	}

	return nil
}

func sameSiteName(s http.SameSite) string {
	switch s {
	case http.SameSiteStrictMode:
		return "SameSite=Strict"
	case http.SameSiteLaxMode:
		return "SameSite=Lax"
	case http.SameSiteNoneMode:
		return "SameSite=None"
	default:
		return "SameSite=Default"
	}
}

func parseHSTSMaxAge(hsts string) int64 {
	for _, part := range strings.Split(hsts, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(strings.ToLower(part), "max-age=") {
			v := part[len("max-age="):]
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err == nil {
				return n
			}
		}
	}
	return 0
}

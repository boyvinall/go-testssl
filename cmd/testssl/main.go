package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/boyvinall/go-testssl/internal/checks"
	"github.com/boyvinall/go-testssl/internal/checks/starttls"
	"github.com/boyvinall/go-testssl/internal/config"
	"github.com/boyvinall/go-testssl/internal/output"
	"github.com/boyvinall/go-testssl/internal/scanner"
)

var version = "dev"

func main() {
	app := buildApp()
	if err := app.Run(context.Background(), os.Args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func buildApp() *cli.Command {
	return &cli.Command{
		Name:                  "go-testssl",
		Usage:                 "Test SSL/TLS security of a host",
		EnableShellCompletion: true,
		Version:               version,
		ArgsUsage:             "<host[:port]>",
		HideHelpCommand:       true,
		Flags:                 allFlags(),
		Action:                runScan,
	}
}

// ── Flag definitions ──────────────────────────────────────────────────────────

func allFlags() []cli.Flag {
	return []cli.Flag{
		// ── Connection / target ───────────────────────────────────────────
		&cli.StringFlag{Name: "ip", Usage: "test this IP instead of resolving host; 'one' = first DNS result"},
		&cli.BoolFlag{Name: "4", Usage: "scan IPv4 only"},
		&cli.BoolFlag{Name: "6", Usage: "scan IPv6 only"},
		&cli.StringFlag{Name: "nodns", Aliases: []string{"n"}, Usage: "DNS lookups: 'none' or 'min'"},
		&cli.IntFlag{Name: "socket-timeout", Usage: "TCP connect timeout in seconds"},
		&cli.IntFlag{Name: "connect-timeout", Usage: "alias for --socket-timeout"},
		&cli.StringFlag{Name: "proxy", Usage: "proxy host:port or 'auto'"},
		&cli.BoolFlag{Name: "sneaky", Usage: "use generic user-agent to leave fewer traces"},
		&cli.StringFlag{Name: "user-agent", Usage: "custom HTTP user-agent string"},
		&cli.BoolFlag{Name: "bugs", Usage: "enable OpenSSL -bugs workaround (F5 appliances)"},
		&cli.BoolFlag{Name: "assume-http", Aliases: []string{"assuming-http"}, Usage: "force HTTP checks even if protocol detection fails"},
		&cli.StringFlag{Name: "add-ca", Usage: "path to extra CA PEM file(s) or directory"},
		&cli.StringFlag{Name: "mtls", Usage: "path to client certificate PEM (mTLS)"},
		&cli.StringFlag{Name: "basicauth", Usage: "HTTP basic auth credentials user:pass"},
		&cli.StringFlag{Name: "reqheader", Usage: "additional HTTP request header (Header: value)"},
		&cli.StringFlag{Name: "mx", Usage: "test MX records for this domain (STARTTLS port 25)"},

		// ── STARTTLS ──────────────────────────────────────────────────────
		&cli.StringFlag{
			Name:    "starttls",
			Aliases: []string{"t"},
			Usage:   "STARTTLS protocol: smtp, imap, pop3, ftp, lmtp",
		},
		&cli.StringFlag{Name: "xmpphost", Usage: "domain for XMPP STARTTLS SNI"},

		// ── Mass testing ──────────────────────────────────────────────────
		&cli.StringFlag{Name: "file", Aliases: []string{"iL"}, Usage: "read one URI per line from <file>"},
		&cli.StringFlag{
			Name:  "mode",
			Value: "serial",
			Usage: "mass testing mode: serial or parallel",
		},
		&cli.BoolFlag{Name: "serial", Usage: "mass testing in serial mode (default)"},
		&cli.BoolFlag{Name: "parallel", Usage: "mass testing in parallel mode"},
		&cli.StringFlag{Name: "warnings", Usage: "batch: stop on error; off: skip warnings"},

		// ── Single check flags ─────────────────────────────────────────────
		&cli.BoolFlag{Name: "each-cipher", Aliases: []string{"e"}, Usage: "check each cipher suite individually"},
		&cli.BoolFlag{Name: "cipher-per-proto", Aliases: []string{"E"}, Usage: "check ciphers per protocol"},
		&cli.BoolFlag{Name: "std", Aliases: []string{"s", "standard", "categories"}, Usage: "test standard cipher categories"},
		&cli.BoolFlag{Name: "fs", Aliases: []string{"f", "nsa", "forward-secrecy"}, Usage: "check forward secrecy"},
		&cli.BoolFlag{Name: "protocols", Aliases: []string{"p"}, Usage: "check TLS/SSL protocols"},
		&cli.BoolFlag{Name: "grease", Aliases: []string{"g"}, Usage: "test GREASE tolerance"},
		&cli.BoolFlag{Name: "server-defaults", Aliases: []string{"S"}, Usage: "show server defaults and certificate"},
		&cli.BoolFlag{Name: "server-preference", Aliases: []string{"P"}, Usage: "show server cipher preference"},
		&cli.StringFlag{Name: "single-cipher", Aliases: []string{"x"}, Usage: "test ciphers matching <pattern>"},
		&cli.BoolFlag{Name: "header", Aliases: []string{"headers"}, Usage: "test HTTP security headers"},
		&cli.BoolFlag{Name: "client-simulation", Aliases: []string{"c"}, Usage: "simulate client TLS handshakes (future)"},
		&cli.BoolFlag{Name: "full", Aliases: []string{"9"}, Usage: "run all checks (excluding -e)"},

		// ── Vulnerability checks ───────────────────────────────────────────
		&cli.BoolFlag{Name: "vulnerable", Aliases: []string{"U", "vulnerabilities"}, Usage: "run all vulnerability checks"},
		&cli.BoolFlag{Name: "heartbleed", Aliases: []string{"H"}, Usage: "Heartbleed (CVE-2014-0160)"},
		&cli.BoolFlag{Name: "ccs", Aliases: []string{"I", "ccs-injection"}, Usage: "CCS injection (CVE-2014-0224)"},
		&cli.BoolFlag{Name: "ticketbleed", Aliases: []string{"T"}, Usage: "Ticketbleed (BigIP)"},
		&cli.BoolFlag{Name: "opossum", Aliases: []string{"OP"}, Usage: "Opossum vulnerability"},
		&cli.BoolFlag{Name: "robot", Aliases: []string{"BB"}, Usage: "ROBOT (Bleichenbacher)"},
		&cli.BoolFlag{Name: "renegotiation", Aliases: []string{"R"}, Usage: "renegotiation vulnerabilities"},
		&cli.BoolFlag{Name: "crime", Aliases: []string{"C", "compression"}, Usage: "CRIME (TLS compression)"},
		&cli.BoolFlag{Name: "breach", Aliases: []string{"B"}, Usage: "BREACH (HTTP compression)"},
		&cli.BoolFlag{Name: "poodle", Aliases: []string{"O"}, Usage: "POODLE SSL (CVE-2014-3566)"},
		&cli.BoolFlag{Name: "tls-fallback", Aliases: []string{"Z"}, Usage: "TLS_FALLBACK_SCSV (RFC 7507)"},
		&cli.BoolFlag{Name: "sweet32", Aliases: []string{"W"}, Usage: "SWEET32 (3DES block cipher)"},
		&cli.BoolFlag{Name: "freak", Aliases: []string{"F"}, Usage: "FREAK (EXPORT RSA ciphers)"},
		&cli.BoolFlag{Name: "logjam", Aliases: []string{"J"}, Usage: "LOGJAM (EXPORT DH)"},
		&cli.BoolFlag{Name: "drown", Aliases: []string{"D"}, Usage: "DROWN (SSLv2 cross-protocol)"},
		&cli.BoolFlag{Name: "beast", Aliases: []string{"A"}, Usage: "BEAST (TLS 1.0 CBC)"},
		&cli.BoolFlag{Name: "lucky13", Aliases: []string{"L"}, Usage: "LUCKY13 padding oracle"},
		&cli.BoolFlag{Name: "winshock", Aliases: []string{"WS"}, Usage: "Winshock (MS15-034)"},
		&cli.BoolFlag{Name: "rc4", Aliases: []string{"appelbaum"}, Usage: "RC4 cipher detection"},
		&cli.BoolFlag{Name: "starttls-injection", Aliases: []string{"SI"}, Usage: "STARTTLS injection"},
		&cli.BoolFlag{Name: "ids-friendly", Usage: "skip checks that may trigger IDS"},

		// ── Output display ────────────────────────────────────────────────
		&cli.BoolFlag{Name: "quiet", Aliases: []string{"q"}, Usage: "suppress the banner"},
		&cli.BoolFlag{Name: "wide", Usage: "wide output with cipher details"},
		&cli.BoolFlag{Name: "show-each", Usage: "show all ciphers, not just accepted ones"},
		&cli.IntFlag{Name: "color", Value: 2, Usage: "color output: 0=none 1=B/W 2=color 3=extra"},
		&cli.BoolFlag{Name: "colorblind", Usage: "swap green and blue in output"},
		&cli.IntFlag{Name: "debug", Usage: "debug level 0-6"},
		&cli.StringFlag{Name: "mapping", Value: "openssl", Usage: "cipher name mapping: openssl|iana|no-openssl|no-iana"},
		&cli.BoolFlag{Name: "hints", Usage: "show additional hints in findings"},
		&cli.StringFlag{Name: "severity", Usage: "minimum severity to report: LOW|MEDIUM|HIGH|CRITICAL"},
		&cli.BoolFlag{Name: "disable-rating", Aliases: []string{"no-rating"}, Usage: "disable rating output"},
		&cli.BoolFlag{Name: "rating-only", Usage: "run only checks required for rating"},

		// ── File output ────────────────────────────────────────────────────
		&cli.BoolFlag{Name: "log", Aliases: []string{"logging"}, Usage: "log stdout to file"},
		&cli.StringFlag{Name: "logfile", Aliases: []string{"oL"}, Usage: "log output to this file"},
		&cli.BoolFlag{Name: "json", Usage: "output flat JSON to auto-named file"},
		&cli.StringFlag{Name: "jsonfile", Aliases: []string{"oj"}, Usage: "output flat JSON to this file"},
		&cli.BoolFlag{Name: "json-pretty", Usage: "output structured JSON to auto-named file"},
		&cli.StringFlag{Name: "jsonfile-pretty", Aliases: []string{"oJ"}, Usage: "output structured JSON to this file"},
		&cli.StringFlag{Name: "outfile", Aliases: []string{"oa"}, Usage: "output LOG+JSON to <fname>"},
		&cli.StringFlag{Name: "outFile", Aliases: []string{"oA"}, Usage: "output LOG+prettyJSON to <fname>"},
		&cli.BoolFlag{Name: "append", Usage: "append to existing output files"},
		&cli.BoolFlag{Name: "overwrite", Usage: "overwrite existing output files"},
		&cli.StringFlag{Name: "outprefix", Usage: "prefix for auto-named output files"},

		// ── Phone-out ──────────────────────────────────────────────────────
		&cli.BoolFlag{Name: "phone-out", Usage: "allow CRL/OCSP/HSTS preload API calls"},
	}
}

// ── Main action ───────────────────────────────────────────────────────────────

func runScan(ctx context.Context, cmd *cli.Command) error {
	cfg := buildConfig(cmd)

	if cmd.NArg() == 0 && cfg.InputFile == "" {
		return cli.ShowAppHelp(cmd)
	}
	if cmd.NArg() > 0 {
		if err := parseURI(cmd.Args().First(), cfg); err != nil {
			return err
		}
	}

	// ── Build sink ────────────────────────────────────────────────────────
	termSink := output.NewTerminalSink(os.Stdout, cfg.Color, cfg.ColorBlind, cfg.Wide, cfg.Quiet)
	var sinks output.MultiSink
	sinks = append(sinks, termSink)

	if cfg.DoJSON || cfg.JSONFile != "" {
		fname := cfg.JSONFile
		if fname == "" {
			fname = autoFileName(cfg.Host, cfg.Port, ".json")
		}
		f, err := openOutputFile(fname, cfg.Append)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		js := output.NewJSONSink(f)
		js.SetTarget(cfg.IP, cfg.Port)
		sinks = append(sinks, js)
	}
	if cfg.DoPrettyJSON || cfg.PrettyJSONFile != "" {
		fname := cfg.PrettyJSONFile
		if fname == "" {
			fname = autoFileName(cfg.Host, cfg.Port, ".json")
		}
		f, err := openOutputFile(fname, cfg.Append)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		sinks = append(sinks, output.NewPrettyJSONSink(f))
	}

	var sink output.Sink = sinks
	if len(sinks) == 1 {
		sink = sinks[0]
	}

	sink.Banner(version)

	if cfg.InputFile != "" {
		return runMassTesting(ctx, cfg, sink)
	}
	return scanTarget(cfg, sink)
}

func scanTarget(cfg *config.Config, sink output.Sink) error {
	if cfg.IP != "" && cfg.IP != "one" {
		// Explicit IP: scan exactly that address.
		sink.PrintTarget(cfg.Host, cfg.Port, cfg.IP)
		run := scanner.NewRunner(cfg.Host, cfg.Port, cfg.IP, sink)
		addChecks(cfg, run)
		_, err := run.Run()
		return err
	}

	if cfg.IP == "one" {
		// --ip one: use first DNS result only, respecting -4/-6 family filter.
		ips, err := scanner.ResolveAllIPs(cfg.Host, cfg.IPv4Only, cfg.IPv6Only)
		if err != nil {
			return err
		}
		ip := ips[0]
		cfg.IP = ip
		sink.PrintTarget(cfg.Host, cfg.Port, ip)
		run := scanner.NewRunner(cfg.Host, cfg.Port, ip, sink)
		addChecks(cfg, run)
		_, err = run.Run()
		return err
	}

	// No --ip: resolve all addresses and scan each one.
	ips, err := scanner.ResolveAllIPs(cfg.Host, cfg.IPv4Only, cfg.IPv6Only)
	if err != nil {
		return err
	}
	for _, ip := range ips {
		c := *cfg
		c.IP = ip
		sink.PrintTarget(c.Host, c.Port, ip)
		run := scanner.NewRunner(c.Host, c.Port, ip, sink)
		addChecks(&c, run)
		if _, err := run.Run(); err != nil {
			return err
		}
	}
	return nil
}

func addChecks(cfg *config.Config, r *scanner.Runner) {
	noSpecific := !cfg.DoProtocols && !cfg.DoCipherLists && !cfg.DoAllCiphers &&
		!cfg.DoCipherPerProto && !cfg.DoServerDefaults && !cfg.DoServerPreference &&
		!cfg.DoForwardSecrecy && !cfg.DoHeader && !cfg.DoVulnerabilities &&
		!cfg.DoGREASE && cfg.SingleCipher == "" && !anyVulnEnabled(cfg)

	if noSpecific || cfg.DoFull {
		cfg.SetScanningDefaults()
	}

	if cfg.DoProtocols {
		r.Add(func(sink output.Sink) error { return checks.RunProtocols(cfg, sink) })
	}
	if cfg.DoCipherLists {
		r.Add(func(sink output.Sink) error { return checks.RunCipherLists(cfg, sink) })
	}
	if cfg.DoAllCiphers {
		r.Add(func(sink output.Sink) error { return checks.RunAllCiphers(cfg, sink) })
	}
	if cfg.DoCipherPerProto {
		r.Add(func(sink output.Sink) error { return checks.RunCipherPerProto(cfg, sink) })
	}
	if cfg.DoServerDefaults {
		r.Add(func(sink output.Sink) error { return checks.RunServerDefaults(cfg, sink) })
	}
	if cfg.DoServerPreference {
		r.Add(func(sink output.Sink) error { return checks.RunServerPreference(cfg, sink) })
	}
	if cfg.DoForwardSecrecy {
		r.Add(func(sink output.Sink) error { return checks.RunForwardSecrecy(cfg, sink) })
	}
	if cfg.DoHeader {
		r.Add(func(sink output.Sink) error { return checks.RunHeaders(cfg, sink) })
	}
	if cfg.DoVulnerabilities || anyVulnEnabled(cfg) {
		r.Add(func(sink output.Sink) error { return checks.RunVulnerabilities(cfg, sink) })
	}
	if cfg.DoGREASE {
		r.Add(func(sink output.Sink) error { return checks.RunGREASE(cfg, sink) })
	}
	if cfg.SingleCipher != "" {
		r.Add(func(sink output.Sink) error { return checks.RunSingleCipher(cfg, sink, cfg.SingleCipher) })
	}
}

func anyVulnEnabled(cfg *config.Config) bool {
	return cfg.DoHeartbleed || cfg.DoCCSInjection || cfg.DoRenego ||
		cfg.DoCrime || cfg.DoBreach || cfg.DoSSLPoodle || cfg.DoTLSFallback ||
		cfg.DoSweet32 || cfg.DoFreak || cfg.DoLogjam || cfg.DoBeast || cfg.DoRC4 || cfg.DoDrown
}

// ── Config builder ────────────────────────────────────────────────────────────

func buildConfig(cmd *cli.Command) *config.Config {
	cfg := config.DefaultConfig()

	cfg.IP = cmd.String("ip")
	cfg.IPv4Only = cmd.Bool("4")
	cfg.IPv6Only = cmd.Bool("6")
	cfg.NoDNS = cmd.String("nodns")
	cfg.SocketTimeout = cmd.Int("socket-timeout")
	if cmd.Int("connect-timeout") > 0 {
		cfg.SocketTimeout = cmd.Int("connect-timeout")
	}
	cfg.ProxyAddr = cmd.String("proxy")
	cfg.Sneaky = cmd.Bool("sneaky")
	cfg.UserAgent = cmd.String("user-agent")
	cfg.Bugs = cmd.Bool("bugs")
	cfg.AssumeHTTP = cmd.Bool("assume-http")
	cfg.AddCA = cmd.String("add-ca")
	cfg.MTLS = cmd.String("mtls")
	cfg.BasicAuth = cmd.String("basicauth")
	cfg.ReqHeader = cmd.String("reqheader")

	if proto := cmd.String("starttls"); proto != "" {
		cfg.StartTLS = true
		cfg.StartTLSProtocol = proto
		if cfg.Port == 443 {
			cfg.Port = starttls.DefaultPort(proto)
		}
	}
	cfg.XMPPHost = cmd.String("xmpphost")

	cfg.InputFile = cmd.String("file")
	cfg.MassTestingMode = cmd.String("mode")
	if cmd.Bool("parallel") {
		cfg.MassTestingMode = "parallel"
	}
	cfg.Warnings = cmd.String("warnings")

	cfg.DoProtocols = cmd.Bool("protocols")
	cfg.DoCipherLists = cmd.Bool("std")
	cfg.DoAllCiphers = cmd.Bool("each-cipher")
	cfg.DoCipherPerProto = cmd.Bool("cipher-per-proto")
	cfg.DoServerDefaults = cmd.Bool("server-defaults")
	cfg.DoServerPreference = cmd.Bool("server-preference")
	cfg.DoForwardSecrecy = cmd.Bool("fs")
	cfg.DoHeader = cmd.Bool("header")
	cfg.DoGREASE = cmd.Bool("grease")
	cfg.SingleCipher = cmd.String("single-cipher")
	cfg.DoFull = cmd.Bool("full")

	cfg.DoVulnerabilities = cmd.Bool("vulnerable")
	cfg.IDSFriendly = cmd.Bool("ids-friendly")
	offensive := !cfg.IDSFriendly
	cfg.DoHeartbleed = cmd.Bool("heartbleed") || (cfg.DoVulnerabilities && offensive)
	cfg.DoCCSInjection = cmd.Bool("ccs") || (cfg.DoVulnerabilities && offensive)
	cfg.DoTicketbleed = cmd.Bool("ticketbleed")
	cfg.DoOpossum = cmd.Bool("opossum")
	cfg.DoRobot = cmd.Bool("robot")
	cfg.DoRenego = cmd.Bool("renegotiation") || cfg.DoVulnerabilities
	cfg.DoCrime = cmd.Bool("crime") || cfg.DoVulnerabilities
	cfg.DoBreach = cmd.Bool("breach") || cfg.DoVulnerabilities
	cfg.DoSSLPoodle = cmd.Bool("poodle") || cfg.DoVulnerabilities
	cfg.DoTLSFallback = cmd.Bool("tls-fallback") || cfg.DoVulnerabilities
	cfg.DoSweet32 = cmd.Bool("sweet32") || cfg.DoVulnerabilities
	cfg.DoFreak = cmd.Bool("freak") || cfg.DoVulnerabilities
	cfg.DoLogjam = cmd.Bool("logjam") || cfg.DoVulnerabilities
	cfg.DoDrown = cmd.Bool("drown") || cfg.DoVulnerabilities
	cfg.DoBeast = cmd.Bool("beast") || cfg.DoVulnerabilities
	cfg.DoLucky13 = cmd.Bool("lucky13")
	cfg.DoWinshock = cmd.Bool("winshock")
	cfg.DoRC4 = cmd.Bool("rc4") || cfg.DoVulnerabilities

	cfg.Quiet = cmd.Bool("quiet")
	cfg.Wide = cmd.Bool("wide")
	cfg.ShowEach = cmd.Bool("show-each")
	cfg.Color = cmd.Int("color")
	cfg.ColorBlind = cmd.Bool("colorblind")
	cfg.Debug = cmd.Int("debug")
	cfg.Mapping = cmd.String("mapping")
	cfg.Hints = cmd.Bool("hints")
	cfg.Severity = cmd.String("severity")
	cfg.DisableRating = cmd.Bool("disable-rating")

	cfg.DoLogging = cmd.Bool("log")
	cfg.LogFile = cmd.String("logfile")
	cfg.DoJSON = cmd.Bool("json")
	cfg.JSONFile = cmd.String("jsonfile")
	cfg.DoPrettyJSON = cmd.Bool("json-pretty")
	cfg.PrettyJSONFile = cmd.String("jsonfile-pretty")
	cfg.Append = cmd.Bool("append")
	cfg.Overwrite = cmd.Bool("overwrite")
	cfg.OutPrefix = cmd.String("outprefix")

	cfg.PhoneOut = cmd.Bool("phone-out")
	cfg.RatingOnly = cmd.Bool("rating-only")

	return cfg
}

// ── URI parsing ───────────────────────────────────────────────────────────────

func parseURI(uri string, cfg *config.Config) error {
	for _, prefix := range []string{"https://", "http://", "ftp://", "smtp://", "imap://"} {
		if strings.HasPrefix(uri, prefix) {
			uri = strings.TrimPrefix(uri, prefix)
			break
		}
	}
	if idx := strings.Index(uri, "/"); idx >= 0 {
		uri = uri[:idx]
	}
	if strings.HasPrefix(uri, "[") {
		end := strings.Index(uri, "]")
		if end < 0 {
			return fmt.Errorf("invalid IPv6 address in URI: %s", uri)
		}
		cfg.Host = uri[1:end]
		rest := uri[end+1:]
		if strings.HasPrefix(rest, ":") {
			p, err := strconv.Atoi(rest[1:])
			if err != nil {
				return fmt.Errorf("invalid port: %s", rest[1:])
			}
			cfg.Port = p
		}
	} else if strings.Contains(uri, ":") {
		parts := strings.SplitN(uri, ":", 2)
		cfg.Host = parts[0]
		p, err := strconv.Atoi(parts[1])
		if err != nil {
			return fmt.Errorf("invalid port: %s", parts[1])
		}
		cfg.Port = p
	} else {
		cfg.Host = uri
	}
	return nil
}

// ── Mass testing ──────────────────────────────────────────────────────────────

func runMassTesting(ctx context.Context, cfg *config.Config, sink output.Sink) error {
	data, err := os.ReadFile(cfg.InputFile)
	if err != nil {
		return fmt.Errorf("reading input file %s: %w", cfg.InputFile, err)
	}
	var targets []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			targets = append(targets, line)
		}
	}

	if cfg.MassTestingMode == "parallel" {
		return runParallel(ctx, cfg, sink, targets)
	}
	return runSerial(ctx, cfg, sink, targets)
}

func runSerial(_ context.Context, baseCfg *config.Config, sink output.Sink, targets []string) error {
	for _, target := range targets {
		cfg := *baseCfg
		if err := parseURI(target, &cfg); err != nil {
			fmt.Fprintf(os.Stderr, "skipping %q: %v\n", target, err)
			continue
		}
		if err := scanTarget(&cfg, sink); err != nil {
			if baseCfg.Warnings == "batch" {
				return err
			}
			fmt.Fprintf(os.Stderr, "error scanning %s: %v\n", target, err)
		}
	}
	return nil
}

func runParallel(_ context.Context, baseCfg *config.Config, sink output.Sink, targets []string) error {
	type result struct{ err error }
	results := make(chan result, len(targets))
	for _, target := range targets {
		go func(t string) {
			cfg := *baseCfg
			if err := parseURI(t, &cfg); err != nil {
				results <- result{err}
				return
			}
			results <- result{scanTarget(&cfg, sink)}
		}(target)
	}
	var lastErr error
	for range targets {
		if r := <-results; r.err != nil {
			lastErr = r.err
			if baseCfg.Warnings == "batch" {
				return lastErr
			}
		}
	}
	return lastErr
}

// ── Utility ───────────────────────────────────────────────────────────────────

func autoFileName(host string, port int, ext string) string {
	return fmt.Sprintf("%s-p%d%s%s", host, port, time.Now().Format("20060102-1504"), ext)
}

func openOutputFile(path string, appendMode bool) (*os.File, error) {
	flags := os.O_CREATE | os.O_WRONLY
	if appendMode {
		flags |= os.O_APPEND
	} else {
		flags |= os.O_TRUNC
	}
	return os.OpenFile(path, flags, 0644)
}

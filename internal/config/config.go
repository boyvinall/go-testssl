package config

// Config holds all runtime options parsed from the command line.
// Fields map 1-to-1 with testssl.sh's environment variables and CLI flags.
type Config struct {
	// ── Target ──────────────────────────────────────────────────────────────
	Host string
	Port int
	IP   string // --ip: specific IP to test, "one" = first DNS result

	// ── Connection ──────────────────────────────────────────────────────────
	IPv4Only       bool
	IPv6Only       bool
	SocketTimeout  int    // seconds
	ConnectTimeout int    // seconds
	ProxyAddr      string // host:port or "auto"
	NoDNS          string // "none" | "min" | ""
	Sneaky         bool
	UserAgent      string
	Bugs           bool // -bugs equiv for some F5 appliances

	// ── STARTTLS ─────────────────────────────────────────────────────────────
	StartTLS         bool
	StartTLSProtocol string // smtp, imap, pop3, ftp, …
	XMPPHost         string

	// ── MX testing ───────────────────────────────────────────────────────────
	MXAllIPs bool

	// ── Mass testing ─────────────────────────────────────────────────────────
	InputFile       string // --file / -iL
	MassTestingMode string // "serial" | "parallel"
	Warnings        string // "batch" | "off"

	// ── Which checks to run ──────────────────────────────────────────────────
	DoAllCiphers       bool // -e
	DoCipherPerProto   bool // -E
	DoCipherMatch      bool // -x
	SingleCipher       string
	DoCipherLists      bool // -s
	DoForwardSecrecy   bool // -f
	DoProtocols        bool // -p
	DoGREASE           bool // -g
	DoServerDefaults   bool // -S
	DoServerPreference bool // -P
	DoHeader           bool // -h
	DoClientSim        bool // -c (reserved; not implemented in this phase)
	DoVulnerabilities  bool // -U master flag
	DoFull             bool // -9

	// ── Individual vulnerability checks ──────────────────────────────────────
	DoHeartbleed     bool // -H
	DoCCSInjection   bool // -I
	DoTicketbleed    bool // -T  (reserved)
	DoOpossum        bool // --OP (reserved)
	DoRobot          bool // --BB (reserved)
	DoRenego         bool // -R
	DoCrime          bool // -C
	DoBreach         bool // -B
	DoSSLPoodle      bool // -O  (requires SSLv3; no-op without raw layer)
	DoTLSFallback    bool // -Z
	DoSweet32        bool // -W
	DoFreak          bool // -F
	DoLogjam         bool // -J
	DoDrown          bool // -D
	DoBeast          bool // -A
	DoLucky13        bool // -L  (reserved)
	DoWinshock       bool // -WS (reserved)
	DoRC4            bool // --rc4
	DoStartTLSInject bool // --SI (reserved)
	DoRating         bool // implicit unless --disable-rating

	// ── Output display ───────────────────────────────────────────────────────
	Quiet         bool
	Wide          bool
	ShowEach      bool
	Color         int // 0-3
	ColorBlind    bool
	Debug         int    // 0-6
	Mapping       string // "openssl" | "iana" | "no-openssl" | "no-iana"
	Hints         bool
	Severity      string // "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
	DisableRating bool
	AssumeHTTP    bool

	// ── File output ──────────────────────────────────────────────────────────
	DoLogging      bool
	LogFile        string
	DoJSON         bool
	JSONFile       string
	DoPrettyJSON   bool
	PrettyJSONFile string
	DoCSV          bool
	CSVFile        string
	DoHTML         bool
	HTMLFile       string
	Append         bool
	Overwrite      bool
	OutPrefix      string

	// ── Misc ────────────────────────────────────────────────────────────────
	PhoneOut    bool   // allow CRL / OCSP / HSTS preload API calls
	AddCA       string // path(s) to extra CA files/dir
	MTLS        string // path to client cert PEM
	BasicAuth   string // user:pass
	ReqHeader   string // custom HTTP header
	RatingOnly  bool
	IDSFriendly bool // skip checks that may trigger IDS
}

// DefaultConfig returns a Config with testssl.sh's default values.
func DefaultConfig() *Config {
	return &Config{
		Port:            443,
		Color:           2,
		MassTestingMode: "serial",
		Mapping:         "openssl",
		DoRating:        true,
	}
}

// SetScanningDefaults enables the comprehensive "run everything" mode (-9 / default URI scan).
func (c *Config) SetScanningDefaults() {
	c.DoProtocols = true
	c.DoCipherLists = true
	c.DoServerDefaults = true
	c.DoServerPreference = true
	c.DoHeader = true
	c.DoForwardSecrecy = true
	c.DoVulnerabilities = true
	c.DoHeartbleed = true
	c.DoCCSInjection = true
	c.DoRenego = true
	c.DoCrime = true
	c.DoBreach = true
	c.DoSSLPoodle = true
	c.DoTLSFallback = true
	c.DoSweet32 = true
	c.DoFreak = true
	c.DoLogjam = true
	c.DoBeast = true
	c.DoRC4 = true
}

# go-testssl

A Go implementation of [testssl.sh](https://github.com/testssl/testssl.sh) — a tool for spotting weak SSL/TLS encryption, misconfigured ciphers, expired certificates, and known vulnerabilities. The aim of this project is to replicate `testssl.sh`'s command-line interface and check output using Go's standard library (`crypto/tls`, `net`, `crypto/x509`) with no subprocess calls to `openssl` — and in so doing run significantly faster.

## Design decisions

| Decision | Why |
| -------- | --- |
| TLS 1.0–1.3 only; no SSLv2/SSLv3 | `crypto/tls` dropped legacy protocol support. Probing SSLv2/SSLv3 requires a raw record-layer implementation whose maintenance cost exceeds the benefit for a tool targeting modern deployments. |
| Cipher enumeration via `crypto/tls` (~30 suites), not the full IANA registry | Enumerating all 500+ IANA cipher IDs would require crafting arbitrary raw ClientHellos. The `crypto/tls` suite list covers every cipher in active use; raw probes fill the gap for known-weak legacy ciphers (EXPORT, RC4, 3DES). |
| Vulnerability checks: Heartbleed, BEAST, CRIME, BREACH, Renegotiation, TLS Fallback SCSV, Sweet32, RC4, FREAK, Logjam | Highest real-world hit rate. ROBOT, Ticketbleed, Lucky13, and Winshock are deferred — they require either complex timing oracles or vendor-specific probes that aren't broadly useful. |
| Dependencies: `golang.org/x/crypto` and `golang.org/x/net` only | Official Go extension modules maintained by the Go team, not third-party risk. All other dependencies are stdlib. |
| STARTTLS: SMTP, IMAP, POP3 (and FTP) | Covers the overwhelming majority of real deployments. XMPP and LMTP are parsed but not implemented. |
| Output: terminal (colored) + JSON; no CSV or HTML | These two formats handle the primary use cases — interactive inspection and machine-readable pipeline integration. CSV and HTML are deferred. |
| No client simulation | Maintaining a browser/client fingerprint database is a significant ongoing effort with limited diagnostic value compared to the protocol and cipher checks. |

## Installation

```bash
go install github.com/boyvinall/go-testssl@latest
```

Or build from source:

```bash
git clone https://github.com/boyvinall/go-testssl
cd go-testssl
make build          # output: bin/go-testssl
```

## Usage

```plaintext
go-testssl [options] <host[:port]>
```

Port defaults to `443`. Scheme prefixes (`https://`, `http://`, `smtp://`, etc.) are stripped automatically.

### Examples

```bash
# Full default scan (protocols + ciphers + cert + headers + all vulns)
go-testssl example.com

# Specific checks only
go-testssl -p example.com                  # protocols
go-testssl -S example.com                  # server defaults + certificate
go-testssl -U example.com                  # all vulnerability checks
go-testssl --heartbleed example.com        # single vuln check
go-testssl -s example.com                  # cipher categories
go-testssl -f example.com                  # forward secrecy
go-testssl --header example.com            # HTTP security headers

# Output to JSON
go-testssl --jsonfile results.json example.com
go-testssl --json-pretty example.com       # auto-named <host>-p<port><timestamp>.json

# STARTTLS
go-testssl -t smtp mail.example.com        # port 25 (default for smtp)
go-testssl -t imap mail.example.com:143
go-testssl -t pop3 mail.example.com

# Mass testing
go-testssl --file hosts.txt                # one host:port per line, serial
go-testssl --file hosts.txt --parallel     # parallel

# Color / display
go-testssl --color 0 example.com           # no color (for piping)
go-testssl --quiet example.com             # suppress banner
go-testssl --wide example.com              # wide cipher detail rows
```

## Flags

### Connection

| Flag | Description |
|------|-------------|
| `--ip <ip>` | Test this IP instead of resolving host; `one` = first DNS result |
| `-4` / `-6` | IPv4-only / IPv6-only |
| `-n`, `--nodns <min\|none>` | DNS lookup strategy |
| `--socket-timeout <s>` | TCP connect timeout in seconds |
| `--proxy <host:port\|auto>` | Proxy (not yet implemented) |
| `--sneaky` | Use generic user-agent string |
| `--user-agent <str>` | Custom HTTP user-agent |
| `--add-ca <path>` | Extra CA certificate file(s) or directory |
| `--mtls <file>` | Client certificate PEM for mTLS |
| `--basicauth <user:pass>` | HTTP basic auth |
| `--reqheader <Header: value>` | Extra HTTP request header |

### STARTTLS

| Flag | Description |
|------|-------------|
| `-t`, `--starttls <proto>` | STARTTLS protocol: `smtp`, `imap`, `pop3`, `ftp`, `lmtp` |
| `--xmpphost <domain>` | XMPP STARTTLS domain (future) |
| `--mx <domain>` | Test MX records (future) |

### Mass testing

| Flag | Description |
|------|-------------|
| `--file`, `-iL <file>` | Read one URI per line |
| `--mode <serial\|parallel>` | Testing mode |
| `--parallel` | Shortcut for `--mode parallel` |
| `--warnings <batch\|off>` | `batch` stops on first error; `off` continues |

### Single checks

| Flag | Description |
|------|-------------|
| `-e`, `--each-cipher` | Enumerate each cipher individually |
| `-E`, `--cipher-per-proto` | Ciphers per TLS version |
| `-s`, `--std` | Standard cipher categories by strength |
| `-f`, `--fs` | Forward secrecy |
| `-p`, `--protocols` | Protocol versions |
| `-g`, `--grease` | GREASE tolerance |
| `-S`, `--server-defaults` | Certificate + server defaults |
| `-P`, `--server-preference` | Server cipher order |
| `-x`, `--single-cipher <pattern>` | Test ciphers matching pattern |
| `--header` | HTTP security headers |
| `-9`, `--full` | Run all checks (excluding `-e`) |

### Vulnerability checks

| Flag | Vulnerability | CVE |
|------|--------------|-----|
| `-U`, `--vulnerable` | Run all applicable vuln checks | — |
| `-H`, `--heartbleed` | Heartbleed | CVE-2014-0160 |
| `-I`, `--ccs` | CCS Injection *(stub)* | CVE-2014-0224 |
| `-T`, `--ticketbleed` | Ticketbleed *(stub)* | — |
| `-R`, `--renegotiation` | Insecure Renegotiation | — |
| `-C`, `--crime` | CRIME (TLS compression) | CVE-2012-4929 |
| `-B`, `--breach` | BREACH (HTTP compression) | CVE-2013-3587 |
| `-O`, `--poodle` | POODLE SSL *(stub — needs SSLv3)* | CVE-2014-3566 |
| `-Z`, `--tls-fallback` | TLS\_FALLBACK\_SCSV | RFC 7507 |
| `-W`, `--sweet32` | SWEET32 (3DES) | CVE-2016-2183 |
| `-F`, `--freak` | FREAK (EXPORT RSA) | CVE-2015-0204 |
| `-J`, `--logjam` | LOGJAM (EXPORT DH) | CVE-2015-4000 |
| `-D`, `--drown` | DROWN *(stub — needs SSLv2)* | CVE-2016-0800 |
| `-A`, `--beast` | BEAST (TLS 1.0 CBC) | CVE-2011-3389 |
| `-L`, `--lucky13` | LUCKY13 *(stub)* | — |
| `-WS`, `--winshock` | Winshock *(stub)* | — |
| `--rc4` | RC4 ciphers | CVE-2013-2566 |
| `--robot` | ROBOT *(stub)* | — |
| `--ids-friendly` | Skip checks that may trigger IDS |  |

### Output display

| Flag | Description |
|------|-------------|
| `-q`, `--quiet` | Suppress banner |
| `--wide` | Wide cipher detail rows |
| `--show-each` | Show all ciphers, not just accepted ones |
| `--color <0-3>` | `0`=none `1`=B/W `2`=color (default) `3`=extra |
| `--colorblind` | Swap green and blue |
| `--mapping <openssl\|iana\|no-openssl\|no-iana>` | Cipher name format |
| `--severity <LOW\|MEDIUM\|HIGH\|CRITICAL>` | Minimum severity to display |
| `--hints` | Extra hints in findings |
| `--disable-rating` | Skip rating output |

### File output

| Flag | Description |
|------|-------------|
| `--json` | Flat newline-delimited JSON (auto-named) |
| `--jsonfile <file>`, `-oj` | Flat JSON to specified file |
| `--json-pretty` | Structured JSON (auto-named) |
| `--jsonfile-pretty <file>`, `-oJ` | Structured JSON to specified file |
| `--append` | Append to existing output files |
| `--outprefix <prefix>` | Prefix for auto-named output files |
| `--phone-out` | Allow CRL / OCSP / HSTS preload API calls |

## What is implemented

| Area | Status |
|------|--------|
| TLS 1.0 / 1.1 / 1.2 / 1.3 protocol detection | ✅ |
| ALPN negotiation | ✅ |
| Cipher category scan (NULL, EXPORT, LOW, 3DES, CBC, AEAD) | ✅ |
| Per-cipher enumeration (`-e`) | ✅ via `crypto/tls` supported suites |
| Per-protocol cipher list (`-E`) | ✅ |
| Forward secrecy / ECDHE detection | ✅ |
| Server cipher preference | ✅ |
| Certificate: subject, SANs, issuer, expiry, key type/size, signature algorithm, fingerprint | ✅ |
| Certificate chain validation (system trust store) | ✅ |
| OCSP stapling detection | ✅ |
| HTTP security headers (HSTS, X-Frame-Options, CSP, …) | ✅ |
| Cookie flags (Secure, HttpOnly, SameSite) | ✅ |
| Heartbleed (raw TLS heartbeat probe) | ✅ |
| Renegotiation (RFC 5746) | ✅ |
| CRIME (TLS compression via raw ClientHello) | ✅ |
| BREACH (HTTP compression) | ✅ |
| TLS\_FALLBACK\_SCSV (raw probe) | ✅ |
| SWEET32 / 3DES detection (raw probe) | ✅ |
| FREAK / EXPORT RSA (raw probe) | ✅ |
| LOGJAM / EXPORT DH (raw probe) | ✅ |
| BEAST (TLS 1.0 + CBC) | ✅ |
| RC4 cipher detection (raw probe) | ✅ |
| GREASE tolerance (raw probe) | ✅ |
| STARTTLS: SMTP, IMAP, POP3, FTP | ✅ |
| Flat JSON output | ✅ |
| Structured (pretty) JSON output | ✅ |
| Colored terminal output (ANSI) | ✅ |
| Mass testing from file (serial + parallel) | ✅ |

## What is not yet implemented

| Area | Reason / Notes |
|------|---------------|
| SSLv2 / SSLv3 detection | Requires raw legacy TLS record layer; `crypto/tls` dropped support |
| POODLE (CVE-2014-3566) | Requires SSLv3 probe |
| DROWN (CVE-2016-0800) | Requires SSLv2 probe |
| CCS Injection (CVE-2014-0224) | Requires completing the TLS handshake past ServerHello to inject ChangeCipherSpec |
| ROBOT / Bleichenbacher | Complex oracle timing attack — deferred |
| Ticketbleed | BigIP-specific; deferred |
| Lucky13 / Winshock | Deferred |
| Full 500+ IANA cipher enumeration | Would need raw ClientHello with arbitrary cipher IDs; current scope uses `crypto/tls` suites only |
| Client simulation (−c) | Large fingerprint database; deferred |
| CSV / HTML output | Only terminal + JSON implemented |
| Proxy support | Flag is parsed but not wired to dial |
| MX record scanning | Flag is parsed but not implemented |
| HSTS preload list check | Requires `--phone-out` + external API |
| OCSP / CRL revocation check | Requires `--phone-out` |
| Rating output | Display framework present; scoring not implemented |

## Architecture

```plaintext
internal/
  result/          — Finding, Severity, ScanResult types (no internal deps → no import cycles)
  config/          — Config struct (all CLI flags as fields)
  output/          — Sink interface, TerminalSink, JSONSink, PrettyJSONSink, MultiSink
  probe/
    tls.go         — crypto/tls helpers: Dial, ProbeVersion, ProbeCipher, GetCertChain
    raw.go         — raw TCP + minimal TLS record layer (ClientHello builder, ServerHello parser,
                     Heartbleed probe, TLS Fallback SCSV, legacy cipher probing)
  cipherdb/        — static IANA cipher suite table (name, key-exchange, auth, encryption, bits)
  scanner/         — Runner: registers CheckFns and collects results; does NOT import checks/
  checks/
    protocols.go   — run_protocols equivalent
    ciphers.go     — run_cipherlists, run_allciphers, run_cipher_per_proto
    certificate.go — run_server_defaults, run_server_preference, run_fs
    headers.go     — run_http_header, run_hsts, run_security_headers, run_cookie_flags
    vulns.go       — all vulnerability checks
    starttls/      — SMTP, IMAP, POP3, FTP negotiation
```

`main.go` wires CLI flags → Config, builds the Sink, resolves the target IP, and registers checks onto the Runner. The `scanner` package never imports `checks` — this avoids an import cycle while keeping the runner generic.

## Differences from testssl.sh

| testssl.sh | go-testssl |
|------------|------------|
| Uses OpenSSL binary for most checks | Pure Go — no subprocess |
| Raw bash sockets for legacy protocol checks | Raw TCP + `encoding/binary` for ClientHello/ServerHello |
| Supports SSLv2/SSLv3 detection | Not supported (crypto/tls dropped these) |
| ~500 cipher suites via OpenSSL | ~30 suites via `crypto/tls` + raw probes for legacy ciphers |
| Parallel mass testing via child processes | Goroutines |
| Slow: spawns OpenSSL subprocess per check | Fast: in-process checks; no subprocess overhead |
| 5 output formats (log, JSON flat, JSON pretty, CSV, HTML) | Terminal + JSON (CSV/HTML deferred) |
| External CRL/OCSP/HSTS preload checks | Deferred (`--phone-out` flag present) |

# tls-check

A small, self-contained, single-binary tool to inspect the TLS setup of live systems. Think `openssl s_client`, but with readable output, opinionated risk assessment and sensible defaults.

```sh
tls-check example.com
tls-check --full mail.example.com:587
tls-check --json --offline 10.0.0.5:8443 --sni internal.example.com
```

## What it tells you

`tls-check` connects to the target, performs a TLS handshake and reports everything worth knowing about the connection and certificate — highlighting every risk or problem with a severity level.

### Quick mode (default)

One handshake against one IP address:

- **Connection** – resolved addresses (A/AAAA), the IP actually used, TCP connect and handshake timing, STARTTLS protocol (if any)
- **Handshake** – negotiated TLS version, cipher suite, key exchange group (incl. post-quantum hybrid `X25519MLKEM768`), ALPN protocol, stapled OCSP response, SCTs
- **Certificate chain** – subject, SANs, issuer, serial, SHA-256 fingerprints, key type and size, signature algorithm, validity period and remaining lifetime, hostname match, chain order, missing intermediates, self-signed certificates
- **Trust** – validated against both the operating system's trust store and the bundled Mozilla root set; any disagreement between the two is reported
- **Revocation** – the stapled OCSP response (signature, validity period and status checked); online, the certificate's OCSP responder is queried when nothing usable is stapled, and its CRL (`http://` distribution points; signature, validity period and scope checked) is downloaded when OCSP gives no answer (e.g. Let's Encrypt certificates name no OCSP responder)

### Full mode (`--full`)

Everything from quick mode, plus:

- **Protocol versions** – which of SSLv2, SSLv3, TLS 1.0, 1.1, 1.2 and 1.3 the server accepts
- **Cipher suites** – full enumeration per protocol version, server preference order, forward secrecy, weak/insecure suites (NULL, EXPORT, RC4, 3DES, …)
- **Key exchange groups** and **signature algorithms** the server supports
- **Legacy risks derived from configuration** – DROWN (SSLv2), POODLE (SSLv3), BEAST (CBC in TLS 1.0), SWEET32 (64-bit block ciphers), FREAK/Logjam (export/weak DH), CRIME (TLS compression), insecure renegotiation
- **Downgrade protection** – whether the server refuses a fallback to a lower protocol version signalled with `TLS_FALLBACK_SCSV` (RFC 7507), and whether its answer carries the TLS 1.3 downgrade sentinel
- **Heartbleed** – a non-destructive active probe: offers the heartbeat extension and sends a heartbeat request claiming more payload than it carries; a server answering it leaks memory (CVE-2014-0160)
- **ROBOT** – a non-destructive Bleichenbacher oracle check (as the ROBOT authors' `robot-detect`): offers only RSA key exchange and sends five `ClientKeyExchange` messages with valid and differently broken PKCS#1 padding, each on its own connection, without and with `ChangeCipherSpec`/`Finished`; a server reacting differently (alert, closed, reset, timeout) — confirmed by a repetition — is an oracle (strong or weak)
- **CCS injection** (CVE-2014-0224) – with the highest supported of TLS 1.0–1.2, two `ChangeCipherSpec` records right after the server's `ServerHelloDone`, before any key exchange (as `testssl.sh`): a server answering the second with `bad_record_mac`/`decryption_failed` accepted the first; nothing is decrypted
- **Ticketbleed** (CVE-2016-9244, F5 BIG-IP) – with TLS 1.2: a complete handshake (certificate not verified) obtains a session ticket, which a second hello offers with a 16-byte session ID; a server resuming the session must echo it as sent, a vulnerable one pads it to 32 bytes from its memory (only length and prefix are compared, the leaked bytes are dropped). Needs a TLS 1.2 suite rustls speaks (ECDHE with AES-GCM or ChaCha20); otherwise the probe fails and the scan is marked incomplete
- **All IP addresses** – every resolved address is checked and inconsistencies (different certificates or configurations behind one name) are reported
- **HSTS** – for HTTP targets, one `HEAD` request evaluates the `Strict-Transport-Security` header
- **Grade** – an overall letter grade (A+ … F), only shown in full mode since quick mode cannot see legacy protocol support

Legacy protocols and ciphers are detected by a built-in raw handshake prober, so no OpenSSL installation is needed and nothing is ever downgraded on your machine.

### Online mode (default) vs. `--offline`

The target host is always contacted. `--offline` guarantees that **no other** host is contacted (apart from the DNS resolver needed to find the target). Online mode additionally performs third-party lookups:

| Check | Online | Offline |
|---|---|---|
| Revocation | OCSP query to the responder, CRL download as fallback | stapled OCSP response only |
| Missing intermediates | fetched via AIA (`caIssuers`) to complete the chain | reported as missing |
| Certificate Transparency | SCTs (embedded, stapled OCSP response, TLS extension) counted, their logs looked up in the CT log list (Google's, downloaded via HTTPS) and checked against Chrome's CT policy | SCTs counted |
| CAA records | DNS lookup (climbing to the closest ancestor with records), checked against the actual issuer (identified via CCADB's CAA identifiers, downloaded via HTTPS when the records restrict issuance) | skipped |
| DANE / TLSA | DNS lookup of `_<port>._tcp.<host>`, DNSSEC validated locally (root trust anchor, via the system resolver), checked against the presented chain | skipped |

## Usage

```
tls-check [<options>] <hostname>[:<port>]
tls-check --list-checks [--quick | --full] [--offline] [--json]
```

The port defaults to `443`. IPv6 literals are written in brackets: `[2001:db8::1]:443`. Internationalized hostnames (`bücher.de`, also for `--sni`) are converted to their punycode form (`xn--bcher-kva.de`, IDNA/UTS 46), which is used for DNS, SNI, certificate verification and in the report.

### Options

| Option | Description |
|---|---|
| `--quick` | One handshake, one IP (default) |
| `--full` | Full enumeration of versions, ciphers, groups; all IPs; HSTS; grade |
| `--online` | Allow third-party lookups: OCSP, CRL, AIA, CT, CAA, DANE (default) |
| `--offline` | Only contact the target host |
| `--json` | Machine-readable JSON output instead of human-readable text |
| `--all-ips` | Check all resolved IPs concurrently and report each one plus differences between them (implied by `--full`, unless `--ip` pins one address; `-4`/`-6` still filter); an address that fails is a `WARN`, the check fails only if every address fails. Differences are compared by the negotiated version, cipher suite and leaf certificate; in full mode by the protocol versions and cipher suites the scans found each address to support (unknown results are no difference) |
| `-4`, `--ipv4` / `-6`, `--ipv6` | Only use IPv4 / IPv6 addresses (not combinable with each other or with `--ip`) |
| `--ip <addr>` | Connect to this IP instead of resolving the hostname (hostname is still used for SNI and validation); not combinable with `--all-ips` |
| `--sni <name>` | Send this server name instead of the hostname; the certificate is then verified against it |
| `--no-sni` | Do not send SNI (useful to see the default certificate); the certificate is still verified against the hostname |
| `--starttls <proto>` | Upgrade via STARTTLS: `smtp`, `imap`, `pop3`, `ftp`, `xmpp`, `ldap`, `postgres` |
| `--no-starttls` | Force direct TLS even on well-known STARTTLS ports |
| `--starttls-ehlo <name>` | Client name sent in the SMTP `EHLO` command (default `localhost`) |
| `--alpn <list>` | Comma-separated ALPN protocols to offer, `--alpn ''` for none (default `h2,http/1.1` on the HTTPS ports 443 and 8443, none otherwise) |
| `--client-cert <pem>` | Client certificate (chain, leaf first) for mutual TLS, sent only if the server requests one; the output always shows whether the server requested a client certificate and which CAs it accepts |
| `--client-key <pem>` | Unencrypted private key (PKCS#8, PKCS#1 or SEC1) for `--client-cert` |
| `--ca-file <pem>` | Validate against these roots only, instead of the system and Mozilla stores |
| `--timeout <dur>` | Timeout per DNS query, connection attempt and handshake, e.g. `5s`, `500ms` (default `10s`); the additional raw handshakes (probes) are bounded per step: connection attempt, STARTTLS dialog and the server's answer to each hello. Waiting for a free connection (`--max-connections`) does not count |
| `--max-connections <n>` | Connections open to the target at the same time, across all IPs and probes (default `5`) |
| `--warn-days <n>` | Warn when the certificate expires in fewer than `n` days (overrides the relative default) |
| `--crit-days <n>` | Critical when the certificate expires in fewer than `n` days (default `3`, or ⅙ of the lifetime for short-lived certificates) |
| `--no-color` | Disable colored output (also honors `NO_COLOR` and is automatic when not a terminal) |
| `--progress` | Show live progress (running phases and connections per address) on stderr even when stderr is not a terminal; it is then printed as plain lines, one per change, at most once a second (default: shown only when stderr is a terminal, also with `--json`, and cleared before the report is written) |
| `--no-progress` | Never show live progress |
| `--list-checks` | List every check (finding ID) with its severities, modes and conditions instead of checking a target (no target given, exit code `0`); `--quick`/`--full` and `--offline` filter, `--json` prints JSON; other options are ignored. See [Findings and severities](#findings-and-severities) |

### STARTTLS

STARTTLS is selected automatically for well-known ports and can always be overridden with `--starttls <proto>` or `--no-starttls`:

| Port | Protocol |
|---|---|
| 21 | `ftp` |
| 25, 587 | `smtp` |
| 110 | `pop3` |
| 143 | `imap` |
| 389 | `ldap` |
| 5222 | `xmpp` |
| 5432 | `postgres` |

Ports with implicit TLS (443, 465, 993, 995, 636, …) use direct TLS. For XMPP, the stream is opened to the `--sni` name if given, otherwise to the target host.

A server that does not offer the upgrade (capability not advertised, upgrade command refused, IMAP `PREAUTH`, LDAP error result, PostgreSQL `N`) is a `CRIT` finding `starttls.not_offered`; the address is listed as failed (`"status": "failed"`, error kind `starttls`) as there is no handshake to check. Any other STARTTLS failure (timeout, unexpected reply, data injected after the go-ahead) means the check failed (exit code `3`).

### Examples

```sh
# Is my web server OK?
tls-check example.com

# Thorough audit including legacy protocols, all IPs, HSTS and a grade
tls-check --full example.com

# Mail server submission port (STARTTLS detected automatically)
tls-check mail.example.com:587

# Test one specific backend behind a load balancer
tls-check --ip 192.0.2.10 example.com

# What does the server present without SNI?
tls-check --no-sni example.com

# mTLS endpoint with a private CA, no third-party lookups
tls-check --offline --ca-file ca.pem --client-cert me.pem --client-key me.key api.internal:8443

# Monitoring / CI
tls-check --json example.com | jq '.findings[]?, .endpoints[]?.findings[]? | select(.severity != "ok")'
```

## Findings and severities

Every check produces a finding with one of four severities:

| Severity | Meaning |
|---|---|
| `OK` | Check passed |
| `INFO` | Noteworthy, no risk |
| `WARN` | Weakness or upcoming problem that should be fixed |
| `CRIT` | Broken or insecure — clients will fail or are at risk |

Examples of findings:

| Finding | Severity | IDs |
|---|---|---|
| Certificate expired, not yet valid, hostname mismatch, untrusted chain, expired or not yet valid intermediate certificate sent | `CRIT` | `cert.expired`, `cert.not_yet_valid`, `cert.hostname_mismatch`, `cert.untrusted`, `cert.intermediate_expired`, `cert.intermediate_not_yet_valid` |
| Missing intermediate certificate (chain does not validate as sent) | `CRIT` | `cert.chain_incomplete` |
| Certificate revoked | `CRIT` | `cert.revoked` |
| Certificate expires in fewer than 3 days (⅙ of the lifetime if that is less, e.g. for 6-day certificates) | `CRIT` | `cert.expires_soon` |
| Less than ⅓ of the certificate's total lifetime remaining | `WARN` | `cert.expires_soon` |
| SSLv2 enabled (DROWN), SSLv3 enabled, NULL/EXPORT/anonymous/RC4/DES cipher suites, DH parameters ≤ 1024 bit, TLS compression (CRIME), no secure renegotiation (RFC 5746) (full mode) | `CRIT` | `proto.sslv2`, `proto.sslv3`, `cipher.insecure`, `kx.weak_dh`, `tls.compression`, `tls.insecure_renegotiation` |
| TLS 1.0 / 1.1 enabled, 3DES or other 64-bit block ciphers, cipher suites without forward secrecy, CBC suites with SSLv3/TLS 1.0 (BEAST), DH parameters < 2048 bit (full mode) | `WARN` | `proto.legacy_tls`, `cipher.block64`, `cipher.no_forward_secrecy`, `cipher.beast`, `kx.weak_dh` |
| TLS 1.3 not supported (full mode) | `WARN` | `proto.no_tls13` |
| `TLS_FALLBACK_SCSV` not supported: a lower protocol version is accepted although the client signals a fallback (full mode; `INFO` if the answer carries the TLS 1.3 downgrade sentinel, which protects TLS 1.3 clients) | `WARN` | `proto.no_fallback_scsv` |
| Heartbleed: the server answers an over-long heartbeat request with data from its memory (full mode) | `CRIT` | `tls.heartbleed` |
| ROBOT: the server reacts differently to RSA key exchange messages with valid and invalid padding, a Bleichenbacher oracle (full mode) | `CRIT` | `tls.robot` |
| CCS injection: the server accepts a `ChangeCipherSpec` before the key exchange (full mode) | `CRIT` | `tls.ccs_injection` |
| Ticketbleed: resuming a session from its ticket, the server pads the session ID from its memory (full mode) | `CRIT` | `tls.ticketbleed` |
| Handshake signature schemes with MD5/SHA-1/SHA-224 accepted (full mode; `INFO` if the server prefers stronger ones) | `WARN` | `sig.weak_scheme` |
| No post-quantum hybrid key exchange (`X25519MLKEM768`) | `WARN` | `kx.no_pq` |
| RSA/DSA key < 2048 bit, EC key < 256 bit, SHA-1/MD5/MD2 signature on a non-root certificate, self-signed leaf certificate (`INFO` if it is installed as a trust anchor), certificate that cannot be parsed | `CRIT` | `cert.weak_key`, `cert.weak_signature`, `cert.self_signed`, `cert.unparseable` |
| Server on a STARTTLS port does not offer STARTTLS | `CRIT` | `starttls.not_offered` |
| TLS handshake with a current TLS library fails (full mode; outside full mode the check fails with exit code `3`) | `CRIT` | `tls.handshake_failed` |
| With `--all-ips`: an address cannot be checked while others can, addresses negotiate different protocol versions | `WARN` | `ip.failed`, `ip.version_mismatch` |
| Handshake signature does not verify against the leaf certificate's key (server uses a key that does not belong to its certificate) | `CRIT` | `tls.bad_signature` |
| Missing intermediate certificate that could be fetched via AIA (online mode), wrong chain order, certificate sent that does not belong to the chain | `WARN` | `cert.chain_incomplete`, `cert.chain_order`, `cert.chain_extra` |
| EC key on a curve other than P-256, P-384 or P-521 | `WARN` | `cert.uncommon_curve` |
| SCTs do not satisfy Chrome's CT policy (publicly trusted certificates, online mode), SCT list cannot be parsed | `WARN` | `ct.policy_not_met`, `ct.malformed` |
| Trusted by the system store but not by Mozilla (or vice versa) | `WARN` | `cert.trust_mismatch` |
| CAA record does not permit the actual issuer | `WARN` | `caa.not_permitted` |
| DANE/TLSA records do not match the chain (DNSSEC-secure records; `WARN` otherwise), DNSSEC validation of the TLSA records fails (bogus) | `CRIT` | `dane.mismatch`, `dane.bogus` |
| TLSA records not DNSSEC-secure (unsigned zone, or the status cannot be determined because the resolver does not pass DNSSEC records) | `WARN` | `dane.insecure` |
| No or invalid HSTS header, or `max-age` below 6 months (full mode, HTTP only) | `WARN` | `hsts.missing`, `hsts.invalid`, `hsts.short_max_age` |
| OCSP response invalid (stapled or from the responder), responder does not know the certificate, downloaded CRL invalid | `WARN` | `ocsp.invalid`, `ocsp.unknown`, `crl.invalid` |
| No stapled OCSP response (certificate names a responder), OCSP responder unreachable, CRL download failed, no SCTs (publicly trusted certificates, online mode), SCT from a log not in the CT log list, CT log list download failed, CAA lookup or CCADB download failed, issuer not in CCADB's CAA identifiers, TLSA lookup failed, only unusable TLSA records | `INFO` | `ocsp.not_stapled`, `ocsp.query_failed`, `crl.fetch_failed`, `ct.no_scts`, `ct.unknown_log`, `ct.log_list_failed`, `caa.lookup_failed`, `caa.identifiers_failed`, `caa.unknown_issuer`, `dane.lookup_failed`, `dane.unusable` |
| Root certificate or a duplicate certificate sent, system trust store unavailable, one address family's DNS query failed, some addresses unreachable before one connected, addresses with different cipher suites or leaf certificates (`--all-ips`), incomplete scan (full mode), HSTS request failed (full mode) | `INFO` | `cert.root_sent`, `cert.chain_duplicate`, `cert.system_store_unavailable`, `dns.partial_failure`, `tcp.unreachable_address`, `ip.cipher_mismatch`, `ip.leaf_mismatch`, `scan.incomplete`, `hsts.request_failed` |

Each finding carries a stable machine-readable ID (e.g. `cert.expired`, `kx.no_pq`) shown in the human output and in the `id` field of the JSON output. `tls-check --list-checks` lists all of them, grouped by area, with their possible severities, the modes they can occur in (`QUICK`, `FULL`), whether they need third-party lookups (`ONLINE`) and further conditions (e.g. HTTP targets, STARTTLS, `--all-ips`); `--quick`/`--full` and `--offline` restrict the list to the checks that can occur in that mode, `--json` prints it as JSON with each finding's description and grade caps ([`schema/catalog.schema.json`](schema/catalog.schema.json)).

### JSON output

`--json` prints the complete report as one pretty-printed JSON document on stdout (never colored); the exit code is the same as without `--json`. If the check cannot be performed (exit code `3`), stdout carries `{"schema_version": 1, "target": …, "error": {"kind": "dns"|"connect"|"starttls"|"handshake"|"trust_store"|"client_cert"|"runtime", "message": "<message>"}}` instead and the message is also printed to stderr. Usage errors (exit code `4`) print nothing on stdout.

The report lists the target's `addresses` and one entry per checked address in `endpoints` (only the address connected to, or every address with `--all-ips` or `--full`): `{"status": "checked", "peer", "connect_time_ms", "handshake", "chain", "trust", "aia_fetched", "revocation", "ct", "dane", "scan", "hsts", "findings"}` (`chain` as sent; `aia_fetched`: `[{"url", "subject"}]`, the certificates downloaded via AIA that completed the chain, which `trust` was then validated with; `revocation`: `{"status": "good"|"revoked"|"unknown", "source": "ocsp_stapled"|"ocsp_responder"|"crl"|null, "ocsp_responder", "crl_distribution_point", "this_update", "next_update", "revoked_at", "revocation_reason", "detail"}`; `ct`: `{"scts": [{"source": "embedded"|"ocsp_stapled"|"tls_extension", "log_id", "timestamp", "log": {"description", "operator", "state"}|null}], "policy_met": true|false|null, "detail", "extension_detail"}`, `policy_met` only for publicly trusted certificates checked online, `detail` saying why the logs were not looked up, `extension_detail` why the SCTs of the TLS extension are unknown (requested in a separate handshake, as the main one does not ask for them); `dane`: `{"matched", "record"}` with the first matching TLSA record, `null` if not evaluated; `scan`: full mode only, otherwise `null`, `{"versions": [{"version", "support": "supported"|"not_supported"|"unknown", "detail", "cipher_specs", "cipher_suites", "groups", "dh_bits", "signature_schemes", "renegotiation": {"secure", "compression_method", "detail"}}], "fallback_scsv": {"version", "supported", "downgrade_sentinel", "detail"}, "heartbleed": {"version", "vulnerable", "heartbeat", "detail"}, "robot": {"version", "vulnerable", "rsa_key_exchange", "strong_oracle", "shortened_flow", "detail"}, "ccs_injection": {"version", "vulnerable", "reaction", "detail"}, "ticketbleed": {"version", "vulnerable", "session_ticket", "detail"}}` per probed version (`SSLv2` … TLS 1.3; `cipher_specs` only for a supported `SSLv2`: `[{"id", "name"}]`, the 3-byte cipher specs its `SERVER-HELLO` offered, which replace the enumerations), the enumerations `{"values": [<code point>], "preference": "server"|"client"|"mixed"|null, "incomplete"}` or `null` where not probed; `fallback_scsv` offers the second-highest supported version with `TLS_FALLBACK_SCSV` (`null` with fewer than two supported versions; `supported` `null` if the probe failed, see `detail`; `downgrade_sentinel` only when the fallback was accepted); `heartbleed` is probed with the highest supported of TLS 1.0–1.2 (`null` if none is supported; `heartbeat` whether the server negotiated the heartbeat extension — without it no request is sent; `vulnerable` `null` if the probe failed, see `detail`); `robot` likewise (`rsa_key_exchange` whether the server accepted an RSA key exchange suite — without it nothing is tested; `strong_oracle` and `shortened_flow` only for an oracle: strong (it also tells invalid blocks starting with `00 02` apart) or weak, and whether it only showed without `ChangeCipherSpec`/`Finished`); `ccs_injection` likewise (`reaction` the server's answer to the early `ChangeCipherSpec` records, e.g. `fatal alert unexpected_message (10)`); `ticketbleed` with TLS 1.2 (`null` without it; `session_ticket` whether the server issued a ticket — without one nothing is resumed); `hsts`: full mode, HTTP targets only (no STARTTLS, and port 443/8443 or an HTTP protocol negotiated via ALPN), otherwise `null`, `{"status", "header", "max_age", "include_subdomains", "preload", "detail"}` from one `HEAD /` request over a separate connection offering ALPN `http/1.1` (redirects not followed; `status` the HTTP status, `null` if the request failed; `header` the first `Strict-Transport-Security` header as sent; `max_age` in seconds, `null` without a valid header; `detail` why the request failed or the header is invalid)) or `{"status": "failed", "peer", "error": {"kind", "message"}, "scan"}` (an unreachable or failing address with `--all-ips`, a server not offering STARTTLS, or in full mode a failed handshake — then a `CRIT` finding `tls.handshake_failed` with `scan` showing what the server accepts instead). Certificates in `chain` carry `subject_key_id`/`authority_key_id` (colon-separated hex, `null` if absent). The top-level `caa` (`null` for IP targets) is `{"name", "owner", "records": [{"critical", "tag", "value"}], "issuers": [{"issuer", "key_id", "wildcard", "domains", "permitted": true|false|null, "permitted_by"}], "detail"}`: `owner` is where the relevant records were found (`null`: none, any CA may issue), `issuers` the distinct issuers of the publicly trusted leaves when the records restrict issuance, `domains` their CAA domains according to CCADB, `detail` why the records were not looked up or the issuers not judged. The top-level `dane` (`null` for IP targets) is `{"name", "dnssec": "secure"|"insecure"|"bogus"|"indeterminate"|null, "records": [{"usage", "selector", "matching_type", "data"}], "detail"}` (`data` lowercase hex, `dnssec` `null` when not looked up). Findings about one endpoint's handshake and certificates are in its `findings`; the top-level `findings` hold the rest (DNS, skipped or failed addresses, trust stores, differences between addresses, CAA, DANE except mismatches). The exit code reflects all of them.

Both documents start with `schema_version` (currently `1`), which is incremented on incompatible changes; new fields and new finding IDs do not change it. The formats are described by JSON Schemas (draft 2020-12) generated from the code: [`schema/report.schema.json`](schema/report.schema.json) and [`schema/error.schema.json`](schema/error.schema.json) (finding IDs with their descriptions included). Durations are fractional milliseconds (`connect_time_ms`, `handshake_time_ms`), timestamps RFC 3339 strings, TLS code points `{"id": <decimal>, "name": …}`.

## Grade (full mode only)

The grade starts at `A` and is capped by the worst finding of any checked address (each finding caps once, however many addresses it occurs on):

| Grade | Condition |
|---|---|
| `A+` | No `WARN`/`CRIT` findings and HSTS with `max-age` ≥ 6 months on every address (HTTP targets only) |
| `A` | No `WARN`/`CRIT` findings |
| `A-` | Only "modern best practice" warnings: no TLS 1.3, no post-quantum key exchange, missing, invalid or short HSTS |
| `B` | Any other `WARN` finding, i.e. weak but not broken: cipher suites without forward secrecy, 64-bit block ciphers, chain problems, … |
| `C` | TLS 1.0 or 1.1 enabled |
| `F` | Any `CRIT` finding |

`INFO` findings do not cap the grade, except that a failed HSTS request rules out `A+`; neither do TLSA records whose DNSSEC status could not be determined (`dane.insecure` when the resolver does not pass DNSSEC records). The human output ends with a `Grade` section: the grade, the capping findings (worst first) and whether it rests on an incomplete scan. The JSON report has the grade in `grade` (`null` outside full mode) and the capping findings in `grade_caps` (`[{"id", "grade"}]`, worst first).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Only `OK`/`INFO` findings |
| `1` | At least one `WARN` finding |
| `2` | At least one `CRIT` finding |
| `3` | The check could not be performed (DNS failure, connection refused, timeout, handshake failure — except in full mode, where a failed handshake is a `CRIT` finding; with `--all-ips` only if every address fails) |
| `4` | Invalid usage |

## Installation

Pre-built static binaries for macOS (arm64, x86_64) and Linux (x86_64, arm64, musl) are available on the releases page. Or build from source:

```sh
cargo install --path crates/cli
```

`tls-check --version` shows the package version and the commit it was built from (`tls-check 0.1.0 (c2d92130190b)`); builds outside a git checkout (e.g. from a source tarball) show the package version only, unless the commit is passed in via the `TLS_CHECK_COMMIT` environment variable at build time.

## Development

All tasks run through [`just`](https://github.com/casey/just); CI uses the same recipes. Requires `cargo-deny`, `cargo-about` and `cargo-tarpaulin`.

| Command | Description |
|---|---|
| `just build` | Debug build |
| `just build-release` | Release build |
| `just fmt` | Format code |
| `just fmt-check` | Verify formatting without changing files |
| `just lint` | Clippy, warnings as errors |
| `just deny` | License, advisory, ban and source checks |
| `just test` | Run tests |
| `just test-live` | Run only the tests that need live hosts (ignored by default) |
| `just test-containers` | Run the tests against real STARTTLS and legacy TLS servers in containers (`tests/containers/`, needs docker compose) |
| `just test-all` | `test`, `test-live` and `test-containers` |
| `just schema` | Regenerate the JSON Schemas in `schema/` from the model |
| `just snapshots` | Rewrite the `insta` snapshots from the current output (review with `git diff`) |
| `just coverage` | Coverage via tarpaulin, fails below 90 % |
| `just third-party-licenses` | Regenerate `THIRD-PARTY-LICENSES.txt` from `Cargo.lock` with [`cargo-about`](https://github.com/EmbarkStudios/cargo-about) — after every dependency change |
| `just third-party-licenses-check` | Fail if `THIRD-PARTY-LICENSES.txt` is out of date (needs `cargo-about`) |
| `just check` | Format check, lint, deny, third-party license check, test and coverage — run before pushing |
| `just dist <target>` | Release archive for one target in `target/dist/` (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `aarch64-apple-darwin`, `x86_64-apple-darwin`); the static Linux binaries are cross-compiled with [`cargo-zigbuild`](https://github.com/rust-cross/cargo-zigbuild) and need `zig` |
| `just dist-check <target>` | Smoke-test a `dist` archive (README, license files and third-party notices, static linking, `--version` incl. the commit hash, a live check of `example.com`; Linux binaries run in a container, needs docker) |
| `just dist-all` | `dist` and `dist-check` for every target (macOS host) |
| `just checksums` | Write and verify `target/dist/SHA256SUMS` over the archives there |
| `just release-check-tag <tag>` | Fail unless the tag (e.g. `v0.1.0`) matches the package version |
| `just release-notes <tag>` | Print the `CHANGELOG.md` section of a tag (used as release notes) |
| `just lint-workflows` | `actionlint` and `zizmor` over the GitHub Actions workflows |

Releases: bump the version in `Cargo.toml`, turn `## [Unreleased]` in `CHANGELOG.md` into `## [<version>] - <date>` (`just check` fails until it is), refresh the Mozilla roots and notices (`cargo update -p webpki-roots && just third-party-licenses`), commit, then push a tag `v<version>`; the `Release` workflow checks that the tag matches the version and has a `CHANGELOG.md` section, builds and checks all four archives and publishes a GitHub release with them, `SHA256SUMS` and that section as notes.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option. Both texts are included in the release archives.

The release binary statically links third-party crates and bundles the Mozilla root certificate list (via `webpki-roots`, under CDLA-Permissive-2.0); their licenses are listed in [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt), which is included in the release archives too.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

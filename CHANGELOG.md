# Changelog

All notable changes to this project are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/) and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.0] - 2026-12-12

### Added
- Live progress on stderr (running phases and connections per address), shown when stderr is a terminal and cleared before the report; `--progress` forces it as plain lines, `--no-progress` turns it off
- `--list-checks`: lists every check (finding ID) grouped by area with its severities, modes and conditions, without a target; `--quick`/`--full` and `--offline` filter, `--json` prints it as JSON (schema `schema/catalog.schema.json`)
- Full mode probes SSLv2 with an SSLv2-format hello: an `SSLv2` row in Protocols, the offered cipher specs (`cipher_specs` in the JSON `scan`) and a `CRIT` finding `proto.sslv2` (DROWN)
- Full mode checks `TLS_FALLBACK_SCSV` (RFC 7507) with the second-highest supported version: a `Fallback` row in Protocols, `fallback_scsv` in the JSON `scan` and a finding `proto.no_fallback_scsv` (`WARN`, `INFO` when the TLS 1.3 downgrade sentinel still protects TLS 1.3 clients; caps the grade at A-)
- Full mode probes Heartbleed (CVE-2014-0160) non-destructively with the highest supported of TLS 1.0–1.2: a `Heartbleed` row in Protocols, `heartbleed` in the JSON `scan` and a `CRIT` finding `tls.heartbleed`
- Full mode checks for ROBOT (Bleichenbacher oracle) with the highest supported of TLS 1.0–1.2: five `ClientKeyExchange` messages with valid and broken PKCS#1 padding over RSA key exchange, with and without `ChangeCipherSpec`/`Finished`; a `ROBOT` row in Protocols, `robot` in the JSON `scan` and a `CRIT` finding `tls.robot` (strong or weak oracle)
- Full mode probes CCS injection (CVE-2014-0224) with the highest supported of TLS 1.0–1.2 (two early `ChangeCipherSpec` records) and Ticketbleed (CVE-2016-9244) with TLS 1.2 (resuming the server's own session ticket with a 16-byte session ID): `CCS inject` and `Ticketbleed` rows in Protocols, `ccs_injection` and `ticketbleed` in the JSON `scan` and `CRIT` findings `tls.ccs_injection` and `tls.ticketbleed`
- Engine progress events (`Options::progress`) for phases and connections
- Check catalog with one entry per finding ID; the README findings table has an IDs column

### Changed
- The grade cap rule lives in the check catalog; the engine keeps only the DANE/DNSSEC exception

### Security
- serde_json 1.0.157 (fixes RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659) and serde 1.0.230 (replaces yanked 1.0.229)

## [0.2.0] - 2026-12-06

### Changed
- The release workflow publishes the GitHub release directly on a version tag instead of creating a draft

## [0.1.1] - 2026-12-06

### Added
- License texts (`LICENSE-MIT`, `LICENSE-APACHE`, dual `MIT OR Apache-2.0`) in the repository and in every release archive
- Third-party license notices (`THIRD-PARTY-LICENSES.txt`, generated with `cargo-about`: every crate in the release binary, incl. the Mozilla root list's CDLA-Permissive-2.0) in the repository and in every release archive

### Changed
- `--version` shows the commit hash: `tls-check <version> (<12-hex commit>)`
- Release binaries built with `opt-level = "s"`: about 30 % smaller (4.4–5.1 MB)
- README reviewed against the actual behavior (options, STARTTLS ports, findings, JSON error kinds, development recipes)
- Release notes of the draft GitHub release come from the tag's `CHANGELOG.md` section; a tag without a section fails before the builds start

## [0.1.0] - 2026-12-06

### Added
- Initial release of `tls-check`, a TLS configuration checker CLI with sectioned, colored human output and `--json` output (versioned format with generated JSON Schemas)
- Quick-run checks: DNS resolution (A/AAAA), TCP connect, TLS handshake capture, and a `kx.no_pq` warning when no post-quantum group is negotiated
- Certificate checks: chain parsing (unparseable certificates kept as placeholders instead of failing the check), hostname match, expiry (`--warn-days`/`--crit-days`), key and signature strength, chain structure rules, and trust validation against the system store, Mozilla roots or `--ca-file`
- `tls.bad_signature` critical finding when the handshake signature fails
- Full mode (`--full`) with raw TLS probing per endpoint:
  - Protocol version enumeration (SSLv3 to TLS 1.3)
  - Cipher suites with server preference detection
  - Supported groups with DH prime size
  - Signature schemes
  - Secure renegotiation and TLS compression detection
  - SCTs from the TLS extension
  - Config-derived risk findings
  - HSTS check for HTTP targets
  - Comparison of scans across all addresses
- Overall grade for full-mode reports, with the capping findings listed in the human output
- Online checks: OCSP revocation (stapled or responder query) with CRL fallback, missing intermediates completed via AIA, SCT count checked against the CT log list, CAA records checked against the issuer via CCADB, and DANE/TLSA records matched against the chain with DNSSEC validation
- STARTTLS support for SMTP, IMAP, POP3, FTP, XMPP, LDAP and PostgreSQL, auto-selected by well-known port (`--starttls`/`--no-starttls`), with a `starttls.not_offered` critical finding
- Connection options: `--sni`/`--no-sni`, `--ip`, `-4`/`-6`, `--all-ips`, `--alpn` (default `h2,http/1.1` on HTTPS ports), `--client-cert`/`--client-key` for mTLS, `--timeout` per DNS query, and `--max-connections`
- `--offline` mode that blocks third-party network access
- Happy Eyeballs (RFC 8305) connection racing
- Internationalized hostnames converted to punycode
- Static release archives for Linux musl (x86_64, arm64) and macOS (arm64, x86_64), plus a GitHub release workflow that publishes a draft release with SHA256SUMS on a version tag

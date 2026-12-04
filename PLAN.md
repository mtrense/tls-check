# Implementation plan

Each milestone ends in a demonstrable state; the "Demo" line describes how to show it.

## Decisions

- **Language/packaging**: Rust, single static binary; macOS (arm64, x86_64) and Linux musl (x86_64, arm64). Windows best-effort, not a release target.
- **TLS engine**: `rustls` (aws-lc-rs provider, needed for `X25519MLKEM768`) for the real handshake and certificate retrieval; a hand-written raw ClientHello prober (send ClientHello, parse ServerHello/alert, never complete the handshake) for enumerating protocol versions, cipher suites and groups in full mode, including legacy ones rustls cannot speak.
- **Trust**: validate against both the OS store (`rustls-native-certs`) and bundled Mozilla roots (`webpki-roots`); report disagreement. `--ca-file` replaces both.
- **Offline**: only the target host (and the DNS resolver) is contacted. Online adds OCSP, CRL, AIA, CT log list, CAA, DANE.
- **Output**: colored human output (auto-disabled when not a TTY / `NO_COLOR`) and `--json`.
- **Severity**: `OK`/`INFO`/`WARN`/`CRIT` per finding; exit code 0/1/2 by worst severity, 3 = check failed, 4 = usage.
- **Grade**: A+ … F, only in `--full`.
- **Expiry**: `WARN` when < ⅓ of total lifetime remains, `CRIT` < 3 days; `--warn-days`/`--crit-days` override.
- **No post-quantum key exchange**: `WARN`.
- **Multiple IPs**: quick checks the first IP that connects; `--full` and `--all-ips` check all; `-4`/`-6` filter; `--ip` pins.
- **STARTTLS**: auto-selected by well-known port, `--starttls`/`--no-starttls` override.
- **HSTS**: evaluated in `--full` for HTTP targets.
- **Active vulnerability probes** (Heartbleed, ROBOT, …): deferred to a later milestone; v1 derives risks from configuration only.

## Proposed crates

`clap` (CLI), `tokio` (async I/O, parallel probing), `rustls` + `tokio-rustls` (handshake), `rustls-native-certs`, `webpki-roots`, `x509-parser` (certificate details), `hickory-resolver` (A/AAAA/CAA/TLSA), `reqwest` with rustls (OCSP/CRL/AIA/HSTS), `serde` + `serde_json`, `owo-colors` (+ `supports-color`), `humantime` (durations), `thiserror`/`anyhow`. Test: `rcgen` (test certificates), `insta` (snapshot tests).

## M0 – Project skeleton

- [ ] `cargo new tls-check`, edition 2024, MSRV pinned in `Cargo.toml`
- [ ] CLI definition with `clap` covering every option from the README (unimplemented ones return "not yet implemented")
- [ ] Target parsing: `host`, `host:port`, `[v6]:port`, bare IPv4/IPv6 literals, default port 443
- [ ] Exit code handling (0–4), usage errors mapped to 4
- [ ] Core data model: `Report` (connection, handshake, chain, findings) and `Finding { id, severity, title, detail }`
- [ ] CI: `cargo fmt --check`, `clippy -D warnings`, `cargo test` on macOS and Linux

Demo: `tls-check --help`, `tls-check foo:bar` exits 4 with a clear message.

## M1 – Quick handshake

- [ ] DNS resolution (A + AAAA) via `hickory-resolver`, list all addresses
- [ ] TCP connect with timeout to the first reachable address, measure connect time
- [ ] rustls handshake with a permissive "capture everything" verifier (validation is done separately in M2 so broken certs are still reported)
- [ ] Record negotiated version, cipher suite, key exchange group, ALPN, stapled OCSP presence, SCT presence, handshake time
- [ ] Offer `X25519MLKEM768` first; finding `WARN` when not negotiated
- [ ] Human renderer: sectioned output (Connection / Handshake / Certificate / Findings), colors, TTY detection, `NO_COLOR`, `--no-color`
- [ ] Map connect/DNS/handshake errors to exit code 3 with readable messages

Demo: `tls-check example.com` shows connection and handshake details; `tls-check 127.0.0.1:1` exits 3.

## M2 – Certificate analysis and trust

- [ ] Parse chain with `x509-parser`: subject, SANs, issuer, serial, fingerprints, key type/size, signature algorithm, validity
- [ ] Hostname match (incl. wildcards, IP SANs), finding `CRIT` on mismatch
- [ ] Expiry rules: expired / not yet valid → `CRIT`; < 3 days → `CRIT`; < ⅓ lifetime → `WARN`; `--warn-days`/`--crit-days` overrides
- [ ] Key and signature rules: RSA < 2048, SHA-1 on non-root, weak EC curves
- [ ] Chain structure: order, missing intermediates, self-signed leaf, unnecessary root sent
- [ ] Validation against OS store and Mozilla roots separately; report both results and disagreement; `--ca-file` replaces both
- [ ] Severity aggregation → exit codes 0/1/2
- [ ] Test fixtures: local rustls test server with `rcgen`-generated chains (expired, wrong host, self-signed, missing intermediate, SHA-1, small key)

Demo: `tls-check expired.badssl.com`, `wrong.host.badssl.com`, `self-signed.badssl.com`, `incomplete-chain.badssl.com` each produce the expected `CRIT`/`WARN` and exit code.

## M3 – JSON output

- [ ] `--json` renderer serializing the full `Report`, findings with stable string IDs (e.g. `cert.expired`, `kx.no_pq`)
- [ ] Document the JSON schema (versioned field `schema_version`)
- [ ] Snapshot tests (`insta`) for human and JSON output against local fixtures

Demo: `tls-check --json example.com | jq .findings`.

## M4 – Connection options

- [ ] `--sni <name>` and `--no-sni`
- [ ] `--ip <addr>` (hostname still used for SNI and validation)
- [ ] `-4` / `-6` address family filters
- [ ] `--all-ips`: check every address, report per-IP results and inconsistencies (different leaf certificate, version, cipher)
- [ ] `--alpn <list>`, default `h2,http/1.1` for HTTPS ports, none otherwise
- [ ] `--client-cert` / `--client-key` for mTLS; report whether the server requested a client certificate and which CAs it accepts
- [ ] `--timeout <dur>` applied to DNS, connect and handshake

Demo: `tls-check --all-ips` on a multi-IP host; `tls-check --no-sni <ip>` shows the default certificate; `client.badssl.com` with and without a client certificate.

## M5 – STARTTLS

- [ ] STARTTLS abstraction: plaintext pre-handshake dialog returning the upgraded stream
- [ ] Protocols: SMTP (EHLO/STARTTLS), IMAP, POP3 (STLS), FTP (AUTH TLS), XMPP, LDAP (StartTLS extended op), PostgreSQL (SSLRequest)
- [ ] Auto-selection by well-known port, `--starttls` / `--no-starttls` override
- [ ] Finding when the server does not offer STARTTLS (`CRIT`)
- [ ] Integration tests against containerized servers (e.g. Postfix, Dovecot, PostgreSQL)

Demo: `tls-check smtp.gmail.com:587`, `tls-check imap.gmail.com:143`.

## M6 – Online checks

- [ ] Enforce `--offline`: a single network gate so no non-target connection can happen when offline (tested)
- [ ] OCSP: evaluate stapled response (offline + online); query the responder when online and nothing is stapled
- [ ] CRL: download and check when OCSP is unavailable (many CAs dropped OCSP)
- [ ] AIA: fetch missing intermediates via `caIssuers`, re-validate, report "chain completed via AIA" as `WARN`
- [ ] CT: count SCTs (embedded, stapled, TLS extension); online: check log IDs against the known log list
- [ ] CAA: look up records (walking up the tree), check whether the issuer is permitted
- [ ] DANE/TLSA: look up `_<port>._tcp.<host>`, match against the chain (DNSSEC status reported)

Demo: `tls-check revoked.badssl.com` → `CRIT` online, `INFO` (unknown) with `--offline`; CAA output for a well-known domain.

## M7 – Full scan: raw prober

- [ ] ClientHello builder: arbitrary record/handshake version, cipher list, extensions (SNI, supported_groups, signature_algorithms, supported_versions, key_share, ec_point_formats, renegotiation_info, compression)
- [ ] ServerHello / HelloRetryRequest / alert parser (incl. SSLv3)
- [ ] Cipher suite registry (IANA IDs, names, kx/auth/enc/mac properties, weakness classification)
- [ ] Protocol version enumeration: SSLv3, TLS 1.0, 1.1, 1.2, 1.3
- [ ] Cipher suite enumeration per version (iterative removal of the accepted suite), server preference detection
- [ ] Supported groups enumeration (incl. `X25519MLKEM768`, finite-field DHE groups and DH parameter size)
- [ ] Signature algorithm enumeration
- [ ] Secure renegotiation and TLS compression detection
- [ ] Bounded parallelism and per-probe timeout so a full scan stays fast and polite
- [ ] Test against local legacy servers (OpenSSL with legacy config in a container)

Demo: `tls-check --full tls-v1-0.badssl.com:1010`, `rc4.badssl.com`, `3des.badssl.com` list the expected versions/ciphers.

## M8 – Full mode: assessment and grade

- [ ] Config-derived risk findings: POODLE, BEAST, SWEET32, FREAK, Logjam, CRIME, insecure renegotiation, no forward secrecy, no TLS 1.3
- [ ] `--full` implies `--all-ips`; per-IP consistency findings
- [ ] HSTS: single `HEAD /` for HTTP targets (ALPN or HTTPS port), parse `max-age`, `includeSubDomains`, `preload`
- [ ] Grade calculation as documented in the README, with the reason for the cap shown
- [ ] Grade in human and JSON output (full mode only)

Demo: `tls-check --full example.com` shows a grade with explanation; a legacy fixture shows `C`/`F`.

## M9 – Release

- [ ] Static builds: Linux musl x86_64/arm64 (aws-lc-rs cross-compilation verified), macOS arm64/x86_64
- [ ] GitHub Actions release workflow on tag, checksums attached
- [ ] Binary size and startup check; `--version` with commit hash
- [ ] README review against actual behavior

Demo: download a release binary on a clean Linux box and run `tls-check --full example.com`.

## M10 – Later: active vulnerability probes

- [ ] SSLv2 detection (SSLv2-format ClientHello) → DROWN risk
- [ ] TLS_FALLBACK_SCSV support
- [ ] Heartbleed (non-destructive heartbeat probe)
- [ ] ROBOT (Bleichenbacher oracle check)
- [ ] Ticketbleed, CCS injection

Demo: findings against known-vulnerable containerized servers.

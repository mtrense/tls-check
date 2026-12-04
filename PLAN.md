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

## Third-party dependencies

`clap` (CLI), `tokio` (async I/O, parallel probing), `rustls` + `tokio-rustls` (handshake), `rustls-native-certs`, `webpki-roots`, `x509-parser` (certificate details), `hickory-resolver` (A/AAAA/CAA/TLSA), `reqwest` with rustls (OCSP/CRL/AIA/HSTS), `serde` + `serde_json`, `owo-colors` (+ `supports-color`), `thiserror`/`anyhow`. (`humantime` was dropped in M0: flagged unmaintained by RustSec (RUSTSEC-2026-0542); `--timeout` uses a small own parser.) `time` (validity timestamps in `model`, already pulled in by `x509-parser`) and `aws-lc-rs` (certificate fingerprints, already pulled in by rustls) are used directly since M2. `schemars` (JSON Schema of the `--json` output, generated from the model) since M3. Test: `rcgen` (test certificates), `insta` (snapshot tests).

## Workspace layout

Cargo workspace with a virtual root manifest; all crates live in `crates/`, share `version`/`edition`/`rust-version`/`license` via `[workspace.package]`, dependency versions via `[workspace.dependencies]` and lint settings via `[workspace.lints]`. Only `tls-check` produces a binary; all library crates are `publish = false`. The result is still a single binary.

| Crate | Path | Responsibility | Key deps |
|---|---|---|---|
| `tls-check` | `crates/cli` | Binary: CLI parsing, option validation, human and JSON rendering, exit codes | `clap`, `owo-colors`, `supports-color`, `serde_json` |
| `tls-check-engine` | `crates/engine` | Orchestration of quick/full/online runs, multi-IP handling, cross-cutting findings (per-IP consistency, config-derived risks), grading | `tokio` |
| `tls-check-model` | `crates/model` | Shared data types: `Target`, `Report`, `Finding`, `Severity`, `Grade`, cipher suite/group/version registry; serde derives, JSON Schema, no I/O | `serde`, `schemars` |
| `tls-check-net` | `crates/net` | Target host I/O: DNS (A/AAAA), TCP connect, timeouts, STARTTLS dialogs, rustls handshake capture, HSTS `HEAD` request; the network policy gate enforcing `--offline` | `tokio`, `tokio-rustls`, `rustls`, `hickory-resolver` |
| `tls-check-cert` | `crates/cert` | Pure certificate analysis: parsing, hostname match, expiry/key/signature rules, chain structure, validation against OS/Mozilla/custom roots | `x509-parser`, `rustls-webpki`, `webpki-roots`, `rustls-native-certs` |
| `tls-check-probe` | `crates/probe` | Raw wire protocol: ClientHello builder, ServerHello/HRR/alert parser, version/cipher/group/sigalg enumeration | `tokio` |
| `tls-check-online` | `crates/online` | Third-party lookups: OCSP, CRL, AIA, CT log list, CAA, DANE/TLSA; every connection obtained through the `net` gate | `reqwest`, `hickory-resolver` |
| `tls-check-testkit` | `crates/testkit` | Dev-only: `rcgen` certificate fixtures, in-process rustls test servers, fake STARTTLS servers, raw-socket servers replaying canned ServerHellos | `rcgen`, `tokio-rustls` |

Rationale:

- `model` has no I/O and no heavy deps, so every crate can share types without pulling in `tokio` or `rustls`.
- `cert` and the parser half of `probe` are pure and deterministic — easy to unit-test to high coverage, independent of the network.
- `online` is isolated so `--offline` is structurally enforceable: it only gets sockets/HTTP clients via the `net` gate, and the engine does not call it at all when offline.
- Domain crates return facts plus their own findings (rules live next to the data they judge); `engine` only adds cross-cutting findings and the grade.
- `cli` contains no TLS logic, so rendering is snapshot-testable against hand-built `Report`s.

```mermaid
graph TD
  cli[tls-check] --> engine[tls-check-engine]
  cli --> model[tls-check-model]
  engine --> net[tls-check-net]
  engine --> cert[tls-check-cert]
  engine --> probe[tls-check-probe]
  engine --> online[tls-check-online]
  engine --> model
  net --> model
  cert --> model
  probe --> model
  online --> net
  online --> cert
  online --> model
  testkit[tls-check-testkit] -.dev-dependency.-> net
  testkit -.dev-dependency.-> engine
  testkit -.dev-dependency.-> probe
```

## Tooling

- [`just`](https://github.com/casey/just) as the single entry point for all developer and CI tasks (see M0)
- `cargo deny` for license, advisory, ban and source checks
- `cargo tarpaulin` for coverage, enforced at ≥ 90 %

## M0 – Project skeleton

- [x] Workspace: virtual root `Cargo.toml` with `[workspace.package]` (edition 2024, pinned MSRV, license), `[workspace.dependencies]`, `[workspace.lints]` (e.g. `unsafe_code = "forbid"`, clippy pedantic selection); all crates from the layout above created as stubs
- [x] `cli`: CLI definition with `clap` covering every option from the README (unimplemented ones return "not yet implemented")
- [x] `model`: target parsing: `host`, `host:port`, `[v6]:port`, bare IPv4/IPv6 literals, default port 443
- [x] `cli`: exit code handling (0–4), usage errors mapped to 4
- [x] `model`: `Report` (connection, handshake, chain, findings), `Finding { id, severity, title, detail }`, `Severity`, `Grade`
- [x] `cargo deny` setup: workspace-wide `deny.toml` with license allow-list, advisories (RustSec), banned/duplicate crates, allowed sources (crates.io only)
- [x] `cargo tarpaulin` setup: `tarpaulin.toml` (LLVM engine so it works on macOS and Linux), HTML + Lcov reports to `target/coverage/`, `--workspace`, `testkit` excluded from coverage, tests that need live hosts excluded from the coverage run
- [x] `Justfile` with the common commands:
  - [x] `just build` – `cargo build --workspace`
  - [x] `just build-release` – `cargo build --release -p tls-check`
  - [x] `just fmt` – `cargo fmt --all` (plus `just fmt-check` for `cargo fmt --all --check`, used by `check` and CI)
  - [x] `just lint` – `cargo clippy --workspace --all-targets --all-features -- -D warnings`
  - [x] `just deny` – `cargo deny check`
  - [x] `just test` – `cargo test --workspace`
  - [x] `just coverage` – `cargo tarpaulin --workspace --fail-under 90`
  - [x] `just check` – `fmt-check`, `lint`, `deny`, `test`, `coverage` in that order, stopping at the first failure
- [x] CI (GitHub Actions) on macOS and Linux calling only `just` recipes (`just check`), installing `just`, `cargo-deny` and `cargo-tarpaulin` via pinned versions; no build logic duplicated in workflow YAML

Notes / deviations:

- Toolchain pinned via `rust-toolchain.toml` (`1.100`, with clippy, rustfmt, llvm-tools); CI installs it through rustup from that file. `rustfmt.toml` sets `max_width = 110`.
- Clippy: `pedantic` with `must_use_candidate` allowed; additionally `dbg_macro`, `todo`, `unwrap_used`, `print_stdout`, `print_stderr` warn (unwrap/expect/print allowed in tests via `clippy.toml`). `cli::run` writes to injected `Write` handles instead of printing directly.
- Stub crates have no internal dependencies yet (cargo warns about unused dependencies); the dependency graph above is wired up as crates start using each other. `[workspace.dependencies]` currently lists only `tls-check-model`.
- Valid invocations print "checking <target> is not yet implemented" and exit 3 (check could not be performed).
- `--warn-days` must be greater than `--crit-days` (usage error otherwise); `--ip` conflicts with `--all-ips`, `-4`, `-6`.
- Hostnames: ASCII only, lowercased, trailing dot removed, labels may contain `_`; internationalized names are rejected with a hint to use punycode (see M4).
- Live-network tests must be `#[ignore]`d; `just test-live` runs them, `just test`/`just coverage` skip them.
- CI workflow written (actions pinned to commit SHAs, tools pinned: just 1.59.0, cargo-deny 0.22.3, cargo-tarpaulin 0.37.6); green on ubuntu-latest and macos-latest since the first push (`6ae717f`).
- `deny.toml`: `multiple-versions = "deny"`, `openssl`/`openssl-sys`/`native-tls` banned, crates.io only.

Demo: `tls-check --help`, `tls-check foo:bar` exits 4 with a clear message; `just check` passes locally and in CI.

## M1 – Quick handshake

- [x] `net`: DNS resolution (A + AAAA) via `hickory-resolver`, list all addresses
- [x] `net`/`engine`: surface a partial DNS failure (one family's query failed while the other returned addresses) as an `INFO` finding; `resolve()` currently drops it silently
- [x] `net`: TCP connect with timeout to the first reachable address, measure connect time (`net::resolve` already returns addresses deduplicated and interleaved IPv6-first per RFC 8305, so trying them in order alternates families)
- [ ] `net`: optional Happy Eyeballs (RFC 8305: start the next address after ~250 ms instead of waiting for the full timeout) if the sequential fallback in `net::connect` turns out too slow with broken IPv6 (since M4, `-4` is a workaround for broken IPv6: it skips the AAAA query and all IPv6 addresses)
- [x] `net`: rustls handshake with a permissive "capture everything" verifier (validation is done separately in M2 so broken certs are still reported)
- [x] `net`: record negotiated version, cipher suite, key exchange group, ALPN, stapled OCSP presence, SCT presence, handshake time (SCTs: not available from rustls, see notes)
- [x] `net`: offer `X25519MLKEM768` first; finding `WARN` when not negotiated
- [x] `engine`: quick-run pipeline (resolve → connect → handshake → report); replace the "not yet implemented" branch in `cli::run` (`crates/cli/src/lib.rs`) with the engine call and map `Report::worst_severity()` via `Exit::from_worst_severity`; append `Resolution::findings()` (`dns.partial_failure`) and `Negotiated::findings()` (`kx.no_pq`) to `Report::findings` and use `Resolution::addresses` for `Connection::addresses`; call `net::connect(&addresses, port, timeout)` with `--timeout`, use `Connected::{peer, connect_time}` for `Connection` and append `Connected::findings()` (`tcp.unreachable_address`); hand `Connected::stream` to `net::handshake(stream, &target.host, timeout)`; build `model::Handshake` from `Handshaken::negotiated` via `version_name()`, `cipher_suite_name()`, `group_name()`, `alpn_name()`, `ocsp_response.is_some()`, `handshake_time`; `sct_count` stays `None` until M2/M6 count embedded/stapled SCTs
- [x] Wire the internal crate dependencies (`cli → engine → net/…`) and add them to `[workspace.dependencies]` as they are first used (`cli → engine → net → model` done; `cert`/`probe`/`online` get wired in M2/M6/M7 when first used)
- [x] `cargo deny`: rustls/aws-lc-rs/hickory/tokio likely introduce duplicate crate versions; add targeted `[bans] skip` entries with a reason rather than relaxing `multiple-versions` (done along with the DNS work, see notes; `cargo deny check` green)
- [x] `model`: `Handshake` fields are plain strings for now (version, cipher suite, group); switch to registry types once M7 adds them, or keep strings and add IDs (`net::Negotiated` keeps the rustls code points, so IDs are available); `sct_count: usize` cannot distinguish "0 SCTs" from "not counted yet" — consider `Option<usize>` or filling it in M2 (decided: keep names and add IDs via `model::CodePoint`, `sct_count: Option<usize>`, see notes)
- [x] `cli`: human renderer: sectioned output (Connection / Handshake / Certificate / Findings), colors, TTY detection, `NO_COLOR`, `--no-color`; show SCT count once `Handshake::sct_count` is `Some`
- [x] `cli`: map connect/DNS/handshake errors to exit code 3 with readable messages (`net::DnsError` already has `Display` messages prefixed `DNS:`; NXDOMAIN, no A/AAAA, query failure and resolver config errors are distinct variants; `net::ConnectError` has messages prefixed `connect:` listing every failed address with its reason; `net::HandshakeError` messages are prefixed `TLS handshake:`)

Notes:

- DNS (`crates/net/src/dns.rs`): `Lookup` trait (A/AAAA queries) with `SystemResolver` (hickory, OS config + hosts file) and test fakes; `resolve(&lookup, &host)` returns IP literals unqueried, queries A and AAAA concurrently, succeeds if either family yields addresses. Error precedence when nothing was found: any query failure → `Failed`, else NXDOMAIN → `NxDomain`, else `NoAddresses`.
- `resolve()` returns `Resolution { addresses, partial_failure }`; `Resolution::findings()` yields `dns.partial_failure` (`INFO`, title e.g. "AAAA lookup failed, only IPv4 addresses checked", detail with the resolver error). Only `LookupError::Failed` counts as partial failure; NXDOMAIN/NODATA on one family while the other answers is not reported. Following "domain crates return their own findings", the rule lives in `net`; the engine only collects it.
- TCP (`crates/net/src/tcp.rs`): `connect(&[IpAddr], port, timeout)` tries addresses sequentially in the given order, each attempt with its own `timeout` (worst case `n × timeout`); `connect_time` measures only the successful attempt (`tokio::time::Instant`, so tests use paused time). Failed attempts before the successful one are kept in `Connected::failed_attempts` and yield one `tcp.unreachable_address` `INFO` finding ("2 of 3 addresses unreachable", detail lists address + reason). All failing → `ConnectError::AllFailed` (attempts in order), empty list → `ConnectError::NoAddresses`. Internally generic over the dialer (`connect_with`) so timeouts/refusals are tested with fakes; two loopback tests use real sockets.
- No Happy Eyeballs racing (RFC 8305 connection attempt delay) — sequential fallback is simpler and deterministic; a broken IPv6 path costs one full timeout. Revisit if that proves annoying (see open tasks).
- Loopback tests bind local ports, which the Claude Code sandbox forbids (EPERM) — another reason `just check` runs unsandboxed there.
- TLS (`crates/net/src/tls.rs`): `handshake(stream, &Host, timeout)` is generic over `AsyncRead + AsyncWrite`, so tests run over `tokio::io::duplex` (no port binding, works sandboxed). Fresh `ClientConfig` per handshake (aws-lc-rs provider, TLS 1.3 + 1.2, resumption disabled, no ALPN yet). `Host::Name` is sent as SNI, `Host::Ip` sends none. Returns `Handshaken { stream, chain, signature }`: `chain` = `peer_certificates()` as sent (leaf first, unvalidated).
- Permissive verifier (`CaptureVerifier`): accepts every certificate, but still *checks* the handshake signature (TLS 1.3 `CertificateVerify` / TLS 1.2 `ServerKeyExchange`) and records the result as `SignatureCheck::{NotPresent, Verified, Failed(rustls::Error)}` instead of aborting. Reason: webpki's algorithms reject e.g. RSA < 2048 bit, which would otherwise make such servers unreportable. No finding for `Failed` yet (see M2).
- `HandshakeError::{InvalidServerName, Timeout, Tls(rustls::Error), Io}`; tokio-rustls' `io::Error` wrapping a `rustls::Error` is unwrapped into `Tls`. Only `PartialEq` (no `Eq`), as `rustls::Error` is not `Eq`.
- `testkit`: `self_signed`, `expired`, `with_intermediate` (`[leaf, intermediate]`), `mismatched_key` identities via `rcgen` (aws-lc-rs backend, ECDSA P-256); `server_config(identity, versions)` serves the identity without rustls' key/cert match check; `serve(config)` runs a rustls server on a duplex stream and reports SNI + version; `serve_bytes` fakes a non-TLS server. No `cargo deny` skips were needed for rustls/aws-lc-rs/rcgen.
- Names are not made fully qualified: single-label names go through the system search list (hickory `ndots` handling), same as other tools on the host.
- hickory pulled in duplicate `syn`/`windows-sys`/`windows-link` versions (Android/Windows-only subtrees); targeted `[bans] skip` entries with reasons added to `deny.toml`.
- `SystemResolver::new()` fails inside the Claude Code macOS sandbox ("failed to access System Configuration dynamic store"); `net` tests (`localhost_from_hosts_file`) and `just check` must run unsandboxed there. Not an issue for CI or normal use.

- Negotiated parameters (`crates/net/src/tls.rs`): `Handshaken::negotiated: Negotiated { version, cipher_suite, group, alpn, ocsp_response, handshake_time }` with rustls wire types (`ProtocolVersion`, `CipherSuite`, `NamedGroup`, re-exported from `net`) so unknown code points survive; display helpers `version_name()` (`TLSv1.3`), `cipher_suite_name()` (IANA, rustls' `TLS13_` prefix mapped to `TLS_`), `group_name()` (rustls names, e.g. `X25519MLKEM768`, `secp256r1`), `alpn_name()` (text if printable ASCII); unknown values as hex (`0x1234`). `ocsp_response` holds the raw stapled bytes (unparsed) for M6. `handshake_time` = `ClientHello` sent → handshake complete (tokio `Instant`, tested with paused time).
- SCTs: rustls 0.23 (client) neither requests nor exposes SCTs from the TLS `signed_certificate_timestamp` extension (support was removed in 0.22), so `net` records none. SCTs can only come from the certificate extension (embedded) and the stapled OCSP response — counting moves to `cert`/M6. TLS-extension SCTs would need the raw prober (M7).
- `testkit::Identity` gained `ocsp: Option<Vec<u8>>`, stapled by `server_config`. Observed: rustls' TLS 1.2 server picked `secp384r1` over `X25519` against our client — server-side preference, tests only assert "not a PQ group" for TLS 1.2.
- PQ key exchange (`crates/net/src/tls.rs`): `Negotiated::findings()` yields `kx.no_pq` (`WARN`, "No post-quantum key exchange") unless the group is ML-KEM based (`X25519MLKEM768`, `secp256r1MLKEM768`, `SecP384r1MLKEM1024` = `0x11ed` (unnamed in rustls), pure `MLKEM512/768/1024`); obsolete Kyber drafts count as not PQ. Detail names the negotiated group (or "RSA key exchange") and version; for TLS 1.2 it says PQ needs TLS 1.3. The client's offer order is asserted end-to-end (`offers_x25519mlkem768_first`), no reordering code needed.
- `testkit::serve` now uses `LazyConfigAcceptor` and records the client's `supported_groups` in `Served::offered_groups` (usable later for asserting other ClientHello contents, e.g. ALPN in M4); `testkit::server_config_with_groups(identity, versions, &[NamedGroup])` restricts the server's groups.
- Happy Eyeballs task left open on purpose: it is conditional ("if the sequential fallback turns out too slow").
- Engine (`crates/engine/src/lib.rs`): `quick(&Target, &Options) -> Result<Report, CheckError>` plus `quick_blocking` (fresh current-thread tokio runtime, so `cli` needs no tokio). Internally `quick_with(lookup, connector, …)` generic over `net::Lookup` and a private `Connector` trait (`Tcp` → `net::connect`; tests use a fake returning `Connected<DuplexStream>` from `testkit::serve`). Findings order: `dns.*`, `tcp.*`, `kx.*`. `Options { timeout }` only. `CheckError::{Runtime, Dns, Connect, Handshake}`, `Display` delegates to the `net` messages (already prefixed `DNS:`/`connect:`/`TLS handshake:`).
- After the handshake the engine drops the TLS stream without sending `close_notify` (servers see a reset/broken pipe; harmless, revisit if a polite shutdown matters, e.g. for `--full` probing many connections).
- `cli::run` delegates to `run_with(…, check)` with the check injected, so exit-code/error mapping is tested without network. Errors print `error: <message>` to stderr, exit 3.
- `model::CodePoint { id: u16, name: String }` (`crates/model/src/report.rs`): IANA code point plus display name (hex if unnamed), `Display` = name, JSON `{"id": 772, "name": "TLSv1.3"}` (id decimal). `Handshake::{version, cipher_suite}: CodePoint`, `key_exchange_group: Option<CodePoint>`; the engine fills the ids via `u16::from(rustls wire type)`. Placeholder until the M7 registry types exist. `Handshake::sct_count: Option<usize>`, `None` = not counted (the renderer does not show SCTs yet).
- Options parsed but not implemented yet make the run fail with `error: <option> is not yet implemented` (exit 3) before any network access: `Args::unimplemented_option()` in `crates/cli/src/args.rs` lists `--full`, `--json`, `--all-ips`, `-4`, `-6`, `--ip`, `--sni`, `--no-sni`, `--starttls`, `--no-starttls`, `--alpn`, `--client-cert`, `--ca-file`; remove each entry (and its test case) when implementing it. `--quick`, `--online`, `--offline` (nothing but the target is contacted yet), `--timeout`, `--no-color`, `--warn-days`/`--crit-days` are accepted (the latter two have no effect until M2).

- Human renderer (`crates/cli/src/render.rs`, `render::human(report, color, out)`): bold section headings, rows `  <label padded to 12> <value>`; Connection and Findings always shown, Handshake only with a handshake, Certificate only with a non-empty chain (`#<i> Subject` / `Issuer` per certificate, placeholder until M2), `SCTs` row only when `sct_count` is `Some`, handshake time labeled `Time`. Findings as `  <SEV padded to 4>  <title> (<id>)` plus indented detail; colors: OK green, INFO cyan, WARN yellow, CRIT bold red, id dimmed, values unstyled. Severity is padded *before* styling so columns stay aligned. Findings are rendered in report order (not sorted by severity).
- Color decision: `cli::run` asks `supports-color` for stdout (TTY, `NO_COLOR` set and not `0`, `TERM=dumb`; `FORCE_COLOR`/`CLICOLOR_FORCE` force colors and win over `NO_COLOR` — the crate's behavior, accepted), `--no-color` always disables; `run_with` gets the terminal result injected (`terminal_color: bool`). Deps `owo-colors` 4 and `supports-color` 3 (pulls `is_ci`), no `cargo deny` changes needed.
- `model::Severity`/`Grade` `Display` now use `f.pad`, so width/alignment format specs work (previously `{:<4}` was ignored).

Demo: `tls-check example.com` shows connection and handshake details (colored on a terminal, plain with `--no-color`, `NO_COLOR=1` or when piped); `tls-check 127.0.0.1:1` exits 3.

## M2 – Certificate analysis and trust

- [x] `model`: `Certificate` is a placeholder (subject, issuer only) — extend with the fields below; `Report::chain` is still empty: the engine (`quick_with`) discards `Handshaken::chain` and `Handshaken::signature` — fill the chain from there (`Handshaken::signature` is still discarded, see the `SignatureCheck::Failed` task below)
- [x] `cert`: parse chain with `x509-parser`: subject, SANs, issuer, serial, fingerprints, key type/size, signature algorithm, validity (extend the Certificate section of `cli::render::human`, which currently prints only `#<i> Subject`/`Issuer` rows per chain entry and is hidden while the chain is empty)
- [x] `cert`: hostname match (incl. wildcards, IP SANs), finding `CRIT` on mismatch (SAN-only, no CN fallback, see notes)
- [x] `cert`: expiry rules: expired / not yet valid → `CRIT`; < 3 days → `CRIT`; < ⅓ lifetime → `WARN`; `--warn-days`/`--crit-days` overrides (passed via `engine::Options::expiry`; "now" injected, see notes)
- [x] `cert`: key and signature rules: RSA < 2048, SHA-1 on non-root, weak EC curves (severities decided, see notes)
- [x] `cert`: chain structure: order, missing intermediates, self-signed leaf, unnecessary root sent (missing intermediates moved to the trust task, decided; expired intermediates also left to the trust task; see notes)
- [x] `cert`: validation against OS store and Mozilla roots separately; report both results and disagreement; `--ca-file` replaces both (decisions on missing intermediates, self-signed leaf, expired intermediates: see notes)
- [x] `cert`/`engine`: finding for `net::SignatureCheck::Failed` (server's handshake signature does not verify against the leaf key → `CRIT`; distinguish an unsupported algorithm/key size such as RSA < 2048, which the key-size rule already reports, from a genuinely bad signature via the `rustls::Error` variant) (done, distinguished by the leaf key instead of the error variant, see notes)
- [x] `engine` + `cli`: severity aggregation → exit codes 0/1/2 (already wired in M1: `cli::run_with` maps `Report::worst_severity()` via `Exit::from_worst_severity`, tested; this task reduces to checking that the M2 findings flow through) (verified end-to-end with binary tests, see notes)
- [x] `cert`/`engine`: unparseable certificates currently yield `cert.unparseable` (`CRIT`, title names the index as sent) and are left out of `Report::chain`, so rendered `#<i>` indexes shift after such an entry; decide whether to keep a placeholder entry instead (`ParsedChain::leaf()` already guards rules that need the leaf; the chain-structure and trust rules work on the DER anyway) (decided: placeholder entry, see notes)
- [x] `testkit`: local rustls test server with `rcgen`-generated chains (expired, wrong host, self-signed, missing intermediate, SHA-1, small key) (SHA-1 via DER patching, see notes)

Notes:

- Model (`crates/model/src/report.rs`): `Certificate { subject, subject_alt_names: Vec<AltName>, issuer, serial, fingerprints: Fingerprints { sha256, sha1 }, public_key: PublicKey { algorithm, bits: Option<u32>, curve: Option<String> }, signature_algorithm, validity: Validity { not_before, not_after } }`. `subject`/`issuer` as RFC 4514-style strings from `x509-parser` (`CN=example.com, O=Example`); serial colon-separated lowercase hex (openssl `-text` style), fingerprints colon-separated uppercase hex (openssl `-fingerprint` style); `AltName::{Dns, Ip, Email, Uri, Other}` serialized `{"type": "dns", "value": …}` like `Host`; `Validity` uses `time::OffsetDateTime`, serialized RFC 3339 (`time` was already in the tree via `x509-parser`; `model` now depends on it).
- `cert::parse(der)` / `cert::parse_chain(&[impl AsRef<[u8]>]) -> ParsedChain { certificates, findings }` (`crates/cert/src/parse.rs`): trailing bytes after the DER are an error. Key algorithm names `RSA`, `RSASSA-PSS`, `EC`, `Ed25519`, `Ed448`, `DSA`, else dotted OID; EC curves `secp256r1/384r1/521r1/256k1` with sizes from the curve (x509-parser reports the point length, e.g. 528 for P-521); Ed25519/Ed448 sizes fixed (256/456). Signature algorithm via the `oid-registry` short name (`Ed25519`/`Ed448` mapped by hand, missing there), else dotted OID. Fingerprints via `aws-lc-rs` digest (same backend as rustls, no new crate).
- Engine: `cert.*` findings come after `kx.*`; `Report::chain` = parsed chain as sent.
- Human renderer: per certificate `Subject`, `SANs` (only if any), `Issuer`, `Serial`, `Valid` (`2026-01-01 00:00:00 UTC to …`), `Key`, `Signature`, `SHA-256`; SHA-1 fingerprint only in the model/JSON. No "days left" in the output (would make rendering depend on the clock) — the expiry findings cover it.
- Hostname match (`crates/cert/src/hostname.rs`): `cert::check_hostname(&Host, &Certificate) -> Option<Finding>` yields `cert.hostname_mismatch` (`CRIT`, "Certificate is not valid for <host>", detail lists the DNS/IP SANs, or says there are none and that clients do not fall back to the CN). Decision: SANs only, no CN fallback (like browsers and webpki), so the model needs no separate CN field. DNS: case-insensitive, trailing dot in the SAN ignored; wildcard only as the whole leftmost label with ≥ 2 further labels (`*.com` never matches), matching exactly one non-empty label; partial (`f*.`) and nested wildcards never match. IP targets only match IP SANs (IPv4-mapped IPv6 ≠ IPv4), DNS targets never match IP SANs. No OK finding on a match.
- `ParsedChain::leaf_parsed` / `ParsedChain::leaf()`: the leaf only if the first certificate sent was parseable, so leaf rules never judge an intermediate that moved to `certificates[0]`. Engine: `cert.hostname_mismatch` follows `cert.unparseable`.
- Expiry (`crates/cert/src/expiry.rs`): `cert::check_expiry(&leaf, ExpiryThresholds { warn_days, crit_days }, now) -> Option<Finding>`, leaf only (intermediates are left to the chain/trust tasks). `cert.expired` / `cert.not_yet_valid` (`CRIT`, title with a coarse span "expired 10 days ago", detail the validity period); bounds inclusive (RFC 5280). `cert.expires_soon`: `CRIT` below the critical threshold, else `WARN` below the warning threshold; detail names the threshold that was crossed. Decision (asked): default `CRIT` = min(3 days, ⅙ of the lifetime), so short-lived certificates (Let's Encrypt 160 h) are not critical before their regular renewal at ⅓; an explicit `--crit-days` is always absolute and has no cap; `--warn-days` replaces the ⅓ rule (also downwards). `--crit-days` is therefore `Option<u32>` in `Args` (help text documents the default); `validate()` still compares `--warn-days` against 3 when `--crit-days` is absent. README updated accordingly.
- Engine: `Options::expiry: ExpiryThresholds` (re-exported from `cert` as `engine::ExpiryThresholds`); `quick_with` takes `now: OffsetDateTime` (`quick` passes `OffsetDateTime::now_utc()`); `cert.expired`/`cert.not_yet_valid`/`cert.expires_soon` follow `cert.hostname_mismatch`. rcgen's default validity (1975 to 4096) keeps all other test certificates free of expiry findings. `engine` now depends on `time`.
- Key/signature strength (`crates/cert/src/strength.rs`): `cert::check_strength(&ParsedChain) -> Vec<Finding>`, in chain order. Decision (asked, "browser-aligned"): `cert.weak_key` (`CRIT`) for RSA/RSASSA-PSS/DSA < 2048 bit and EC < 256 bit; `cert.uncommon_curve` (`WARN`) for EC curves other than P-256/P-384/P-521 (secp256k1, brainpool, unknown OID, no named curve); `cert.weak_signature` (`CRIT`) for SHA-1/MD5/MD2 signatures. Scope: every certificate sent except self-signed non-leaf ones (sent roots); a self-signed leaf gets key findings but no signature finding. Titles name the role ("Leaf"/"Intermediate certificate …"), details start with `Subject: …`. Unknown key sizes / algorithms are not judged. Weak signatures are matched by name, but the names are derived from the OIDs via `parse::oid_name` (so they cannot drift); `oid_name` now maps `ecdsa-with-SHA1` by hand and the registry includes the x509 set (`dsa-with-sha1`). `parse` knows more curves: secp192r1, secp224r1, brainpoolP256/384/512r1 (with sizes). Engine: `cert.weak_key`/`cert.uncommon_curve`/`cert.weak_signature` follow the expiry findings.
- `deny.toml`: `synstructure@0.13` skip added (x509-parser's `asn1-rs-derive` still on syn 2), `syn@2` reason extended.
- Chain structure (`crates/cert/src/structure.rs`): `cert::check_structure(&[impl AsRef<[u8]>]) -> Vec<Finding>` on the DER as sent (engine passes `Handshaken::chain`; findings follow the strength findings). Decisions (asked): `cert.self_signed` (`CRIT`, leaf self-signed; the trust task will suppress its generic "untrusted" finding then), `cert.chain_order` (`WARN`, once: a certificate of the chain is sent before every certificate it issues; detail lists the order sent), `cert.chain_extra` (`WARN` per certificate that issues neither the leaf nor any other certificate of the chain), `cert.chain_duplicate` (`INFO` per repeated DER, "#2 is sent twice (same as #1)"), `cert.root_sent` (`INFO` per self-signed non-leaf certificate that belongs to the chain; an unrelated root is `chain_extra` instead). "Issues" = issuer's DER subject equals the DER issuer and, if both present, SKI = AKI; no signature check. "Belongs to the chain" = connected to the leaf through issuer links, so cross-signed alternatives (same name and key, other issuer) are not extra. Missing intermediates are not judged here (need the anchors, see trust task). Unparseable entries are skipped; with an unparseable leaf nothing is reported. Indexes `#i` as sent.
- `model::Certificate::self_signed: bool` (same definition: DER subject = DER issuer and, if both present, AKI = SKI); `cert::check_strength` uses it instead of comparing the subject/issuer strings. Shown in JSON only, not in the human output.
- Trust (`crates/cert/src/trust.rs`): `TrustStore` (`new(kind, &[CertificateDer])`, `mozilla()` = `webpki-roots`, `system()` = `rustls-native-certs` (honors `SSL_CERT_FILE`/`SSL_CERT_DIR`; unusable certificates skipped; error if none usable), `from_pem_file(path)` for `--ca-file`, strict: unreadable/invalid PEM, no certificates or a certificate unusable as anchor → `TrustStoreError`). `TrustStores::load(ca_file)`: `--ca-file` → `[Custom]` only, else `[System, Mozilla]`; an unusable system store yields `cert.system_store_unavailable` (`INFO`) and only Mozilla is used. `check_trust(&chain_der, &stores, now) -> TrustCheck { results, findings }` runs `rustls-webpki` `verify_for_usage` (aws-lc-rs `ALL_VERIFICATION_ALGS`, `KeyUsage::server_auth`, no revocation, no hostname) per store with the sent certificates after the leaf as intermediates (any order). Time = `now` clamped into the leaf's validity, so an expired leaf (`cert.expired`) is not reported as untrusted too. Model: `Report::trust: Vec<TrustResult { store: TrustStoreKind (system|mozilla|custom), trusted, anchor (subject of the anchor reached), error (readable reason) }>`; human output: `Trust` rows at the end of the Certificate section (`system store: trusted (CN=…)` / `Mozilla roots: not trusted (no path to a trusted root)`).
- Handshake signature (`crates/engine/src/signature.rs`, cross-cutting `net` + `cert`, so it lives in `engine`): `tls.bad_signature` (`CRIT`) for `SignatureCheck::Failed`. Finding: the `rustls::Error` variant cannot tell RSA < 2048 from a wrong signature (webpki/aws-lc-rs reject small RSA keys with `InvalidSignatureForPublicKey` → `BadSignature`); a legacy re-verify is not possible either (aws-lc-rs has no RSA-PSS verifier < 2048 bit, needed for TLS 1.3, and cannot sign with < 2048-bit keys, so it would be untestable). Decision (asked, "key-based"): no finding if the leaf key is weak (`cert::is_weak_key`, the size rule behind `cert.weak_key`, now public) or the leaf is unparseable (`cert.unparseable` covers it); otherwise title/detail by variant: `BadSignature` → "does not verify against the leaf certificate's key" (key probably does not belong to the certificate), `UnsupportedSignatureAlgorithm*` → "cannot be verified with the leaf certificate's key" (scheme unusable with the key type/curve), anything else → rustls message. Engine order: after `kx.*`, before `cert.*`. `engine` now depends on `rustls` (was dev-only). Integration test: `testkit::mismatched_key` over TLS 1.2; the `UnsupportedSignatureAlgorithmForPublicKey` path is unit-tested with a constructed error only.
- Trust findings (decisions asked): `cert.trust_mismatch` (`WARN`, some stores trust, others not; title "Trusted by the Mozilla roots but not by the system store"). If no store trusts: nothing extra for a self-signed leaf (`cert.self_signed` stays the one `CRIT`) or when every store fails only on validity (`cert.intermediate_expired` covers it); `cert.chain_incomplete` (`CRIT`, "Issuer certificate missing from the chain") when every store reports `UnknownIssuer`, the topmost certificate reached from the leaf via the sent certificates (`structure::chain_top`) is not self-signed and its issuer DN is no anchor subject in any store — this cannot be told apart from a private CA whose root is not sent, the detail says so; M6 AIA downgrades it to `WARN` once the fetched intermediate validates; otherwise `cert.untrusted` (`CRIT`, detail lists the reason per store, prefixed "Chain ends in the root …, which is not trusted" when the chain ends in a sent self-signed root). `relax_self_signed`: a trusted self-signed leaf (installed as anchor, e.g. via `--ca-file`) turns `cert.self_signed` into `INFO` ("trusted as an anchor", detail names the stores).
- Validity of the other certificates sent (`cert::check_chain_validity(&ParsedChain, now)`, decision asked: always `CRIT`): `cert.intermediate_expired` / `cert.intermediate_not_yet_valid` per certificate after the leaf (roots too, title "Root certificate …" for self-signed ones), even if a valid path exists without it (e.g. `expired.badssl.com` sends the expired AddTrust cross-sign of COMODO RSA). Edge case accepted: a not-yet-valid leaf is validated at its `not_before`, an intermediate expiring before that makes the path fail on validity without a `check_chain_validity` finding (the leaf's `cert.not_yet_valid` is `CRIT` anyway).
- Engine: `Options::ca_file: Option<PathBuf>`; `quick()` loads the stores before any network access (`CheckError::TrustStore`, exit 3, message `--ca-file <path>: …`); `quick_with` takes `&TrustStores`. Findings order after `cert.chain_*`/`cert.root_sent`: `cert.intermediate_*`, `cert.system_store_unavailable`, `cert.trust_mismatch`/`cert.chain_incomplete`/`cert.untrusted`. `--ca-file` removed from `Args::unimplemented_option`.
- `testkit`: `Identity::root` (the issuing test root, `None` for self-signed), `Pki::expired_intermediate`, `pem(der)`, `temp_file(name, content)`. The engine's loopback test now passes the test root via `--ca-file`.
- Deps: `rustls-webpki` (same version as rustls), `rustls-pki-types` (`std`, PEM parsing), `webpki-roots`, `rustls-native-certs` in `cert`. `webpki-roots` is `CDLA-Permissive-2.0` (data license of the Mozilla root list): crate-scoped license exception in `deny.toml`; the license text must ship with release artifacts (see M9). README severity table updated (missing intermediate `CRIT` as sent, `WARN` when completed via AIA; expired intermediate `CRIT`).
- `testkit`: `expired` and `small_rsa_key` leaves are now issued by an intermediate (chain `[leaf, intermediate]`), so only `self_signed`/`mismatched_key` trigger `cert.self_signed`; `testkit::Pki::new(names)` exposes `root`, `intermediate`, `leaf` and `identity(&[&cert, …])`. Engine tests that expect no findings now use `with_intermediate`. testkit leaves carry no AKI, so a same-named intermediate of another `Pki` counts as their issuer.
- Unparseable certificates (decision asked: placeholder entry): `model::ChainEntry::{Parsed(Certificate), Unparseable(UnparseableCertificate { error, fingerprints })}`, `Report::chain: Vec<ChainEntry>`, so `#i` in findings and output always equals the position as sent; `ChainEntry::certificate()` / `fingerprints()` accessors. JSON internally tagged: the certificate's fields plus `"status": "parsed"`, or `{"status": "unparseable", "error", "fingerprints"}`. `cert::ParsedChain { entries, findings }` (`leaf_parsed` removed): `leaf()` = `entries[0]` if parsed, `certificates()` yields `(index as sent, &Certificate)`; strength/chain-validity rules use the index (`0` = leaf). Human output: `#1           (unparseable: <error>)` plus a `SHA-256` row.
- `testkit::sha1_signature(names)`: chain `[leaf, intermediate]` whose leaf carries `sha1WithRSAEncryption`. rcgen cannot sign with SHA-1; instead of pre-generated fixtures the intermediate has a fake 2048-bit RSA key (`FakeRsa`, generalized from the former `FakeRsa1024`, "signs" with dummy bytes), the leaf is issued by it as `sha256WithRSAEncryption` and both algorithm identifiers are patched to SHA-1 (same encoded length). The leaf signature never verifies; the leaf's own key is real ECDSA, so the handshake works. Engine test: `cert.weak_signature` + `cert.untrusted` (webpki rejects SHA-1). Same patching trick would work for MD5 (`…01 01 04`).
- Exit codes end-to-end (`crates/cli/tests/binary.rs`): the compiled binary checks a loopback rustls server (`--ca-file` with the test root, so no system store is involved): clean chain → 0 ("No findings"), only `cert.root_sent` (`INFO`) → 0, `kx.no_pq` (`WARN`, server limited to X25519) → 1, `cert.expired` (`CRIT`) → 2. `testkit::serve_loopback(config) -> port` (one handshake on `127.0.0.1:0` from its own thread and runtime) replaces the engine test's private `loopback_server`; `testkit` tokio gained the `net` feature, `cli` dev-depends on `testkit` and `rustls`. These tests bind local ports, so they need the unsandboxed run like the other loopback tests. Fixed the stale ignored `live_quick_check` assertions (pre-M1-renderer layout).

Demo: `tls-check expired.badssl.com`, `wrong.host.badssl.com`, `self-signed.badssl.com`, `incomplete-chain.badssl.com` each produce the expected `CRIT`/`WARN` and exit code (trust part also: `untrusted-root.badssl.com` → `cert.untrusted`; `tls-check --ca-file <root.pem> <host>` for a private CA).

## M3 – JSON output

- [x] `cli`: `--json` renderer serializing the full `Report` (remove `--json` from `Args::unimplemented_option`), findings with stable string IDs; central list of finding IDs (decided: `model::FindingId` enum, see notes)
- [x] `model`: document the JSON schema (versioned field `schema_version`; error object with `schema_version` and stable error kind; decisions on `FindingId` deserialization, `CodePoint` ids, `Duration` and `Host` serialization: see notes)
- [x] `cli`: snapshot tests (`insta`) for human and JSON output against local fixtures (replace the hand-written expected strings in `crates/cli/src/render.rs` tests; JSON output must never contain color escapes, ignore `terminal_color` there — already true and tested in `json_output_is_the_serialized_report`; `render::json`/`render::json_error` currently only tested via `cli::run_with` and the binary tests, a JSON snapshot of `full_report()` belongs here; the JSON field changes from the schema task — `schema_version`, `*_time_ms`, error object — are already in place) (done, see notes)

Notes:

- Finding IDs (decision asked: enum): `model::FindingId` (`crates/model/src/finding_id.rs`), one variant per ID with a doc comment (severity + meaning), generated by a small macro so `as_str()` (dotted string) and `FindingId::ALL` cannot drift; serialized/displayed/parsed (`FromStr`, `UnknownFindingId`) as the dotted string, so the JSON is unchanged. `Finding::id: FindingId`, `Finding::new(FindingId, …)`; `FindingId` compares with `&str`/`str`, so existing tests asserting `f.id == "cert.expired"` stay as they are. Test asserts IDs are unique and `<dns|tcp|kx|tls|cert>.<snake_case>` — extend the prefix list when adding categories (e.g. `starttls.`, `ocsp.`, `caa.`, `proto.`, `cipher.`, `hsts.`). Every later milestone adding a finding must add a `FindingId` variant.
- `--json` (decision asked): pretty-printed (`serde_json::to_writer_pretty`) + trailing newline on stdout, exit code as in human mode. Check failure (exit 3): plain `error: …` on stderr as before plus `{"target": <Target>, "error": "<message>"}` on stdout. Usage errors (exit 4) and "not yet implemented" options stay stderr-only. `cli` now depends on `serde_json`. Binary tests: `json_report_on_stdout`, `json_check_error_exits_3_with_error_object`. README: "JSON output" subsection and a pointer to `FindingId`.
- JSON Schema (decisions asked): generated with `schemars` 1 (derive on all model types, new dep of `model` together with `serde_json`), draft 2020-12, checked in as `schema/report.schema.json` and `schema/error.schema.json`; `crates/model/tests/schema.rs` fails when they are out of date, `just schema` regenerates them (`UPDATE_SCHEMA=1`). `model::schema::{report, error}()` return the schemas as `serde_json::Value`. Descriptions come from the doc comments, so doc comments on model types are user-facing schema text (avoid rustdoc links like ``[`Target`]`` there). Every later change of a serialized model type must run `just schema` (the test enforces it); remove/rename/retype → bump `model::SCHEMA_VERSION`.
- `schema_version: u32` is the first field of `Report` (set by `Report::new`, schema `const`); `model::SCHEMA_VERSION = 1`. Deserialization accepts any version (no check).
- Durations (decision asked): `Connection::connect_time` / `Handshake::handshake_time` serialize as `connect_time_ms` / `handshake_time_ms`, fractional milliseconds (`12.4`), exact to the nanosecond (private `millis` serde module; negative or non-numbers rejected); Rust field names unchanged. `CodePoint` stays `{"id": <decimal>, "name"}`, `Host` stays `{"type", "value"}`.
- `FindingId`: manual `JsonSchema` impl, `oneOf` of `{"const": "<id>", "description": <doc comment>}` (`FindingId::description()` generated by the `finding_ids!` macro from the variant docs); unknown ids are still rejected on deserialization (decided: fine, consumers read raw JSON, `schema_version` signals incompatible changes).
- Error object (decision asked): `model::ErrorReport { schema_version, target, error: ErrorInfo { kind: ErrorKind, message } }`, `ErrorKind::{Runtime, TrustStore, Dns, Connect, Handshake}` (snake_case), `engine::CheckError::kind()`; `cli::render::json_error` writes it. New `CheckError` variants need an `ErrorKind` variant (e.g. STARTTLS in M5).
- Not validated: the actual output is not checked against the schema by a validator (no JSON Schema validator crate, serde and schemars derive from the same types; the hand-written parts — `FindingId`, durations, validity — have dedicated schema tests). See Open/later.

- Snapshot tests (`crates/cli/src/render.rs`, snapshots in `crates/cli/src/snapshots/`): `insta` 1 (workspace dev-dependency of `cli`, no `cargo deny` changes needed). Hand-built reports `full_report()`, `minimal_report()`, `report_with_unparseable()` are rendered as human (plain) and JSON; plus the JSON error object (`json_check_error`). The hand-written expected strings are gone; small targeted assertions stay where a snapshot would be unreadable or blind: colored output (escape codes, kept as assertions), trailing newline (insta ignores trailing newlines, so `plain_output_has_no_escapes_and_ends_with_newline` / `json_output_ignores_color_and_ends_with_newline` check it), `sct_count_shown_once_counted`. `cargo-insta` is not required: `just snapshots` rewrites all snapshots (`INSTA_UPDATE=always`), review with `git diff`; in CI insta never writes snapshots and fails on mismatch. Every later change of the human or JSON output (e.g. per-IP results in M4, STARTTLS in M5, grade in M8) must run `just snapshots` and review the diff.

Demo: `tls-check --json example.com | jq .findings`.

## M4 – Connection options

- [x] `net`: `--sni <name>` and `--no-sni` (the engine checks the hostname against `target.host` via `cert::check_hostname`; decide whether `--sni` also changes the name verified — probably yes, as the server picks the certificate by SNI — and keep verifying `target.host` with `--no-sni`; `net::handshake` currently derives the `ServerName` from the `Host`; split into SNI and verification name — with `--no-sni` rustls still needs a `ServerName`, use `ServerName::IpAddress` of the peer or disable `enable_sni`) (decided: `--sni` changes the verified name, see notes)
- [x] `engine`: `--ip <addr>` (hostname still used for SNI and validation; SNI/verification name already come from `engine::Options::sni` + `target.host` in `quick_with`, so `--ip` only replaces the resolution step; with `--ip` and `--sni` both given, `--sni` wins for SNI and verification)
- [x] `net`: `-4` / `-6` address family filters (best done in `net::resolve` by skipping the other family's query, so a broken AAAA setup does not slow down `-4`); a skipped query must not produce `Resolution::partial_failure` / `dns.partial_failure` (clap already rejects `--ip` together with `-4`/`-6`; decide what `-4` does for an IPv6-literal target — probably a usage error; the address choice lives in the `match (options.ip, &target.host)` at the top of `engine::quick_with`) (decided: usage error, see notes)
- [ ] `engine`: `--all-ips`: check every address, report per-IP results (changes the `Report` shape: regenerate the JSON Schema with `just schema` and the render snapshots with `just snapshots`; if existing fields move/change, bump `model::SCHEMA_VERSION`) and inconsistencies (different leaf certificate, version, cipher); call `net::connect(&[ip], …)` once per address (an unreachable address is then a per-IP result, not a `tcp.unreachable_address` fallback); clap already rejects `--ip` with `--all-ips`; `-4`/`-6` already restrict `net::resolve` via `engine::Options::family`, so `--all-ips -4` checks only the IPv4 addresses without extra work
- [ ] `net`: `--alpn <list>`, default `h2,http/1.1` for HTTPS ports, none otherwise (set `ClientConfig::alpn_protocols` in `net::handshake`; the result is already recorded in `Negotiated::alpn`; add an `alpn` field to `net::HandshakeOptions`; `testkit::server_config` needs an option for server `alpn_protocols` to test it)
- [ ] `net`: `--client-cert` / `--client-key` for mTLS; report whether the server requested a client certificate and which CAs it accepts (client auth settings belong in `net::HandshakeOptions`)
- [ ] `net`: `--timeout <dur>` applied to DNS, connect and handshake (`net::connect` already takes it, per address attempt, `net::handshake` for the whole handshake; parser in `crates/cli/src/duration.rs` accepts integer `ms`/`s`/`m` only); `SystemResolver::new()` takes no options yet — set hickory `ResolverOpts::timeout`/`attempts` or wrap `resolve()` in `tokio::time::timeout`
- [ ] `model`: internationalized hostnames: convert U-labels to punycode (e.g. `idna` crate) instead of rejecting them (`cert::check_hostname` compares ASCII case-insensitively, so A-label SANs match once `Host::Name` holds punycode)

Notes:

- SNI (decided as suggested in the task): `--sni <name>` is sent *and* used for hostname verification (`cert.hostname_mismatch` names it), since the server picks the certificate by SNI; `--no-sni` sends none and still verifies `target.host`. `engine::Options::sni: Sni { Target (default), Name(String), None }`. `--sni` is parsed in `cli` with the new `model::parse_hostname` (same normalization as the target: lowercase, no trailing dot); IP literals are rejected as a usage error (exit 4, "SNI carries hostnames only, not IP addresses (RFC 6066)"). Works with IP targets (`tls-check 192.0.2.1 --sni example.com` sends and verifies `example.com`).
- `net::handshake(stream, &HandshakeOptions { server_name: Host, send_sni: bool, timeout })` replaces the `(stream, &Host, timeout)` signature, so later options (ALPN, client cert) extend the struct; `--no-sni` sets rustls `ClientConfig::enable_sni = false` (rustls still gets the target as `ServerName`, ignored by the permissive verifier). `Handshaken::sni` / `HandshakeOptions::sni()` give the SNI actually sent.
- Report: new `Handshake::sni: Option<String>` (JSON `"sni"`, additive → no `SCHEMA_VERSION` bump; schema and snapshots regenerated); human output shows an `SNI` row first in the Handshake section (`-` when none was sent).
- `testkit` server configs no longer send TLS 1.3 session tickets (`send_tls13_tickets = 0`): when the client (e.g. the engine) drops the stream right after the handshake, writing tickets failed `serve`'s task with a broken pipe, so tests could not read `Served` (e.g. the SNI) after an engine run.
- README: `--sni`/`--no-sni` rows mention the verified name; the `--no-sni` example uses a hostname (an IP target never sends SNI anyway).
- `--ip` (`engine::Options::ip: Option<IpAddr>`): replaces resolution entirely (`Connection::addresses` = `[ip]`, no `dns.*` findings); SNI and verification still use the target's hostname, or `--sni` if given (`--sni` wins). Also allowed with an IP-literal target (connects to `--ip`, verifies the target IP) — no usage error, as it is harmless. Not implemented as a separate `net` step: `engine::quick_with` picks the addresses (`--ip` → target IP literal → `net::resolve`).
- Lazy resolver: `quick_with` takes a resolver factory (`impl FnOnce() -> Result<impl Lookup, DnsError>`, production: `SystemResolver::new`) and calls it only when a name must be resolved, so IP targets and `--ip` work without a usable resolver configuration (e.g. in the Claude Code sandbox); tests pass `|| Ok(fake)` or `no_resolver` (panics if called).
- Binary test `pinned_ip_connects_without_resolving_and_verifies_the_hostname` checks `pinned.invalid:<port> --ip 127.0.0.1` end-to-end (`.invalid` never resolves).
- `-4`/`-6`: `net::resolve(lookup, host, only: Option<Family>)` does not send the other family's query at all (a skipped query counts as an empty answer, so no `dns.partial_failure` and never NXDOMAIN from it). Without addresses of the requested family: `DnsError::NoAddresses { name, family: Some(_) }` → "DNS: '<name>' has no A records" (exit 3). `engine::Options::family: Option<Family>` (`Family` re-exported from `engine`), set from `Args::family()`. IP literals are not filtered: a literal target of the other family is a usage error in `Args::validate` (exit 4, "-6 cannot be used with the IPv4 target 192.0.2.1"); a matching literal is fine. Binary test `ipv4_only_resolves_localhost_to_the_ipv4_loopback` (`-4 localhost:<port>` → only `127.0.0.1`, no `tcp.unreachable_address` for `::1`). No report/JSON change: the filter is not recorded in the report (could be added with the per-IP results of `--all-ips` if useful).

Note: each option implemented here must be removed from `Args::unimplemented_option` (`crates/cli/src/args.rs`) and passed through `engine::Options`; `--all-ips` can reuse the engine's private `Connector` trait/fakes.

Demo: `tls-check --all-ips` on a multi-IP host; `tls-check --no-sni <ip>` shows the default certificate; `client.badssl.com` with and without a client certificate.

## M5 – STARTTLS

- [ ] `net`: STARTTLS abstraction: plaintext pre-handshake dialog returning the upgraded stream
- [ ] `net`: protocols SMTP (EHLO/STARTTLS), IMAP, POP3 (STLS), FTP (AUTH TLS), XMPP, LDAP (StartTLS extended op), PostgreSQL (SSLRequest)
- [ ] `engine`: auto-selection by well-known port, `--starttls` / `--no-starttls` override (until then the quick run attempts direct TLS on any port, so e.g. `:25` fails with a `TLS handshake:` error; remove both options from `Args::unimplemented_option`); move the `StartTls` enum from `crates/cli/src/args.rs` to `model` so the engine can use it
- [ ] `net`: finding when the server does not offer STARTTLS (`CRIT`) (new `CheckError` variants, e.g. for a failed STARTTLS dialog, need a `model::ErrorKind` variant for the `--json` error object; new findings need a `FindingId` variant, then `just schema`)
- [ ] `testkit` fake STARTTLS servers for unit tests; integration tests against containerized servers (e.g. Postfix, Dovecot, PostgreSQL)

Demo: `tls-check smtp.gmail.com:587`, `tls-check imap.gmail.com:143`.

## M6 – Online checks

- [ ] `net`: enforce `--offline` with a single network gate so no non-target connection can happen when offline (tested)
- [ ] `online` (+ `cert` for stapled response parsing): OCSP: evaluate stapled response (offline + online); query the responder when online and nothing is stapled (raw stapled bytes: `net::Negotiated::ocsp_response`; `testkit::Identity::ocsp` staples arbitrary bytes for tests)
- [ ] `online`: CRL: download and check when OCSP is unavailable (many CAs dropped OCSP) (`cert::check_trust` passes `revocation: None` to webpki; webpki's `RevocationOptions` can check CRLs during path validation)
- [ ] `online`: AIA: fetch missing intermediates via `caIssuers`, re-validate, report "chain completed via AIA" as `WARN` (replaces the `cert.chain_incomplete` `CRIT` of `cert::check_trust` — re-run `check_trust` with the fetched certificates appended to the chain; `TrustResult` may need a flag "validated with fetched intermediates"; if the fetched path still fails, keep `CRIT` or switch to `cert.untrusted`)
- [ ] `cert` (counting) + `online` (log list): CT: count SCTs (embedded, stapled, TLS extension); online: check log IDs against the known log list (rustls does not expose TLS-extension SCTs — only embedded + OCSP-stapled are countable from the rustls handshake; TLS-extension SCTs need the M7 prober or are dropped; fills `model::Handshake::sct_count` with `Some(n)`)
- [ ] `online`: CAA: look up records (walking up the tree), check whether the issuer is permitted (reuse the hickory setup from `net::dns::SystemResolver`; hickory is already in `[workspace.dependencies]`)
- [ ] `online`: DANE/TLSA: look up `_<port>._tcp.<host>`, match against the chain (DNSSEC status reported; needs hickory feature `dnssec-aws-lc-rs`, check `cargo deny` duplicates afterwards)

Demo: `tls-check revoked.badssl.com` → `CRIT` online, `INFO` (unknown) with `--offline`; CAA output for a well-known domain.

## M7 – Full scan: raw prober

- [ ] `probe`: ClientHello builder: arbitrary record/handshake version, cipher list, extensions (SNI, supported_groups, signature_algorithms, supported_versions, key_share, ec_point_formats, renegotiation_info, compression)
- [ ] `probe`: ServerHello / HelloRetryRequest / alert parser (incl. SSLv3)
- [ ] `model`: cipher suite registry (IANA IDs, names, kx/auth/enc/mac properties, weakness classification); replace or back `model::CodePoint` in `Handshake` (version/cipher suite/group) with the registry types, keeping the JSON shape stable
- [ ] `probe`: protocol version enumeration: SSLv3, TLS 1.0, 1.1, 1.2, 1.3
- [ ] `probe`: cipher suite enumeration per version (iterative removal of the accepted suite), server preference detection
- [ ] `probe`: supported groups enumeration (incl. `X25519MLKEM768`, finite-field DHE groups and DH parameter size)
- [ ] `probe`: signature algorithm enumeration
- [ ] `probe`: secure renegotiation and TLS compression detection
- [ ] `engine`: bounded parallelism and per-probe timeout so a full scan stays fast and polite
- [ ] `testkit` raw-socket servers replaying canned ServerHellos for unit tests; test against local legacy servers (OpenSSL with legacy config in a container)

Demo: `tls-check --full tls-v1-0.badssl.com:1010`, `rc4.badssl.com`, `3des.badssl.com` list the expected versions/ciphers.

## M8 – Full mode: assessment and grade

- [ ] `engine`: config-derived risk findings: POODLE, BEAST, SWEET32, FREAK, Logjam, CRIME, insecure renegotiation, no forward secrecy, no TLS 1.3
- [ ] `engine`: `--full` implies `--all-ips` (unless `--ip` pins one address; `-4`/`-6` still filter via `engine::Options::family`); per-IP consistency findings
- [ ] `net` (request) + `engine` (finding): HSTS: single `HEAD /` for HTTP targets (ALPN or HTTPS port), parse `max-age`, `includeSubDomains`, `preload`
- [ ] `engine`: grade calculation as documented in the README (inputs from M2: `cert.weak_key`, `cert.weak_signature`, `cert.self_signed` (`CRIT`), `cert.uncommon_curve`, `cert.chain_order`, `cert.chain_extra` (`WARN`), `cert.root_sent`/`cert.chain_duplicate` (`INFO`, probably no cap); from the trust task: `cert.untrusted`, `cert.chain_incomplete`, `cert.intermediate_expired`/`cert.intermediate_not_yet_valid` (`CRIT`), `cert.trust_mismatch` (`WARN`), `cert.system_store_unavailable` (`INFO`, no cap); `tls.bad_signature` (`CRIT`, real clients cannot connect → probably `F`) — check the README's caps for weak keys/SHA-1 (a SHA-1 leaf currently yields both `cert.weak_signature` and `cert.untrusted`, see Open/later); `--full` is rejected by `Args::unimplemented_option` until the full mode exists — remove it there), with the reason for the cap shown
- [ ] `cli`: grade in human and JSON output (full mode only) (`Report::grade` is already in the JSON Schema; the cap reason will need a new field → `just schema`) (human: add a section/line to `render::human`; `Grade` `Display` honors width since M1; add a graded report fixture to the `render` snapshot tests, `just snapshots`)

Demo: `tls-check --full example.com` shows a grade with explanation; a legacy fixture shows `C`/`F`.

## M9 – Release

- [ ] Static builds: Linux musl x86_64/arm64 (aws-lc-rs cross-compilation verified), macOS arm64/x86_64
- [ ] GitHub Actions release workflow on tag, checksums attached; build steps via `just` recipes (e.g. `just build-release`, plus a `just dist <target>` recipe for cross targets)
- [ ] Binary size and startup check; `--version` with commit hash (release profile already has `lto`, `codegen-units = 1`, `strip`)
- [ ] README review against actual behavior
- [ ] Ship third-party license texts with the release artifacts (at least `CDLA-Permissive-2.0` for the Mozilla root list bundled via `webpki-roots`, see `deny.toml`), e.g. generated with `cargo about`; refresh `webpki-roots` before each release

Demo: download a release binary on a clean Linux box and run `tls-check --full example.com`.

## M10 – Later: active vulnerability probes

- [ ] `probe`: SSLv2 detection (SSLv2-format ClientHello) → DROWN risk
- [ ] `probe`: TLS_FALLBACK_SCSV support
- [ ] `probe`: Heartbleed (non-destructive heartbeat probe)
- [ ] `probe`: ROBOT (Bleichenbacher oracle check)
- [ ] `probe`: Ticketbleed, CCS injection

Demo: findings against known-vulnerable containerized servers.

## Open / later

- [ ] `cli`: the Certificate section is long for real chains (8 rows per certificate, e.g. 4 certificates for `example.com`); consider full details only for the leaf and subject/issuer for the rest, or a `--verbose` flag
- [ ] `cert`: RSASSA-PSS signatures (`rsassaPss`) carry their hash in the parameters (default SHA-1); `check_strength` does not look at them, so a PSS-with-SHA-1 signature is not reported. Needs the DER/parameters, e.g. when the chain/trust tasks work on DER
- [ ] `cert`: DSA keys of any size are rejected by current browsers/rustls for TLS server certificates; only the size rule applies so far — consider a finding for DSA keys as such
- [ ] `cli`: consider sorting findings by severity (worst first) in the human output, or a one-line summary (worst severity, counts) at the end; currently rendered in engine order
- [ ] `cert`: the system store comes from `rustls-native-certs`, which exports the roots only (macOS: trust settings are honored coarsely, distrust/partial-trust constraints are lost; no platform-specific EV/CT policies); `rustls-platform-verifier` would use the OS verifier itself but fetches AIA/OCSP over the network, which conflicts with `--offline` — revisit if `cert.trust_mismatch` turns out noisy
- [ ] `cli`: an unusable `--ca-file` exits 3 (check failed, detected in `engine::quick` before any network access); consider validating it in `cli` up front and exiting 4 (usage) instead — same question for `--client-cert`/`--client-key` in M4
- [ ] `engine`: the system trust store is loaded on every run (macOS keychain export takes noticeable time); measure in M9's startup check, load it concurrently with DNS/handshake if needed
- [x] `engine`: `quick` creates `SystemResolver` even for IP-literal targets, which are never resolved; a broken resolver configuration (e.g. inside the Claude Code macOS sandbox) then fails `tls-check 127.0.0.1:443` with a `DNS:` error — create the resolver lazily / only for `Host::Name` (fits M4's `-4`/`-6`/`--ip` work) (done with `--ip`, see M4 notes)
- [ ] `cert`: a SHA-1/MD5-signed certificate yields `cert.weak_signature` and additionally `cert.untrusted` (webpki rejects the algorithm, so every store fails); consider suppressing `cert.untrusted` when every store fails only on an unsupported signature algorithm of a certificate already reported as weak (like the validity-only case), or keep both — relevant for M8 grade caps (avoid double-counting)
- [ ] `model`/`cli`: validate real `--json` output against `schema/*.schema.json` in tests (e.g. `jsonschema` crate as dev-dependency, check `cargo deny` duplicates) — currently only guaranteed by deriving serde and schemars from the same types
- [ ] `model`: stable machine code for `TrustResult::error` (e.g. `unknown_issuer`, `expired`, `bad_signature`) next to the human-readable reason (deferred in the M3 schema task)
- [ ] `cli`: consider `--json-schema` printing `model::schema::report()` so users need no repository checkout

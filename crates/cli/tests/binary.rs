//! End-to-end tests of the compiled binary: exit codes and output streams.

use std::process::{Command, Output};

use tls_check_testkit as testkit;
use tls_check_testkit::{NamedGroup, TLS12, TLS13};

fn tls_check(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tls-check")).args(args).output().expect("run tls-check binary")
}

#[test]
fn help_exits_0() {
    let out = tls_check(&["--help"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("Usage: tls-check"));
}

#[test]
fn list_checks_needs_no_target_and_exits_0() {
    let out = tls_check(&["--list-checks", "--full", "--offline", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stderr, b"");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON catalog");
    let ids: Vec<_> = json["checks"].as_array().expect("checks").iter().map(|c| c["id"].clone()).collect();
    assert!(ids.contains(&"hsts.missing".into()), "{ids:?}");
    assert!(!ids.contains(&"caa.not_permitted".into()), "{ids:?}");
}

#[test]
fn invalid_port_exits_4_with_clear_message() {
    let out = tls_check(&["foo:bar"]);
    assert_eq!(out.status.code(), Some(4));
    assert_eq!(out.stdout, b"");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("invalid port 'bar'"), "{err}");
}

#[test]
fn unreachable_target_exits_3() {
    // Port 1 (tcpmux) is closed on any sane test machine.
    let out = tls_check(&["--timeout", "2s", "127.0.0.1:1"]);
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(out.stdout, b"");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.starts_with("error: connect: 127.0.0.1:1: "), "{err}");
}

#[test]
fn full_mode_lists_versions_and_cipher_suites() {
    let identity = testkit::with_intermediate(&["127.0.0.1"]);
    let ca_file = testkit::temp_file("full.pem", testkit::pem(identity.root.as_ref().unwrap()).as_bytes());
    let port = testkit::serve_loopback_many(testkit::server_config(identity, &[&TLS12, &TLS13]));

    let out = tls_check(&[
        "--full",
        "--offline",
        "--no-color",
        "--ca-file",
        ca_file.to_str().expect("UTF-8 temp path"),
        &format!("127.0.0.1:{port}"),
    ]);

    let text = stdout(&out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    for line in [
        "Protocols\n  SSLv2        not supported (",
        "\n  SSLv3        not supported",
        "\n  TLSv1.2      supported\n  TLSv1.3      supported\n",
        "\nTLSv1.3\n  Ciphers      TLS_",
        "\n  Secure reneg yes\n  Compression  none\n",
    ] {
        assert!(text.contains(line), "{line:?} missing:\n{text}");
    }
    // only OK/INFO findings and not an HTTP target: `A`, nothing caps it
    assert!(text.ends_with("\nGrade\n  Overall      A\n"), "{text}");
}

/// Runs a quick check of a loopback server serving `config`, trusting `root` via `--ca-file`.
fn check_loopback(config: std::sync::Arc<rustls::ServerConfig>, root: &[u8], name: &str) -> Output {
    check_loopback_with(&["--no-color"], config, root, name)
}

/// [`check_loopback`] with `extra` arguments instead of `--no-color`.
fn check_loopback_with(
    extra: &[&str],
    config: std::sync::Arc<rustls::ServerConfig>,
    root: &[u8],
    name: &str,
) -> Output {
    let ca_file = testkit::temp_file(name, testkit::pem(root).as_bytes());
    let port = testkit::serve_loopback(config);
    let target = format!("127.0.0.1:{port}");
    let mut args = extra.to_vec();
    args.extend(["--ca-file", ca_file.to_str().expect("UTF-8 temp path"), &target]);
    tls_check(&args)
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn clean_server_exits_0() {
    let identity = testkit::with_intermediate(&["127.0.0.1"]);
    let root = identity.root.clone().unwrap();

    let out = check_loopback(testkit::server_config(identity, &[&TLS13]), &root, "clean.pem");

    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    assert!(stdout(&out).ends_with("Findings\n  No findings\n"), "{}", stdout(&out));
}

#[test]
fn pinned_ip_connects_without_resolving_and_verifies_the_hostname() {
    // `.invalid` never resolves (RFC 6761), so the check only succeeds if `--ip` replaces resolution.
    let identity = testkit::with_intermediate(&["pinned.invalid"]);
    let ca_file = testkit::temp_file("pinned.pem", testkit::pem(identity.root.as_ref().unwrap()).as_bytes());
    let port = testkit::serve_loopback(testkit::server_config(identity, &[&TLS13]));
    let target = format!("pinned.invalid:{port}");

    let out = tls_check(&[
        "--no-color",
        "--ip",
        "127.0.0.1",
        "--ca-file",
        ca_file.to_str().expect("UTF-8 temp path"),
        &target,
    ]);

    assert_eq!(out.status.code(), Some(0), "{}{}", stdout(&out), String::from_utf8_lossy(&out.stderr));
    let text = stdout(&out);
    assert!(text.contains(&format!("127.0.0.1:{port}")), "{text}");
    assert!(text.contains("SNI          pinned.invalid"), "{text}");
    assert!(text.ends_with("Findings\n  No findings\n"), "{text}");
}

#[test]
fn internationalized_target_is_checked_as_punycode() {
    // The certificate carries the A-label; SNI and hostname verification must use it too.
    let identity = testkit::with_intermediate(&["xn--bcher-kva.invalid"]);
    let ca_file = testkit::temp_file("idn.pem", testkit::pem(identity.root.as_ref().unwrap()).as_bytes());
    let port = testkit::serve_loopback(testkit::server_config(identity, &[&TLS13]));

    let out = tls_check(&[
        "--json",
        "--ip",
        "127.0.0.1",
        "--ca-file",
        ca_file.to_str().expect("UTF-8 temp path"),
        &format!("Bücher.invalid:{port}"),
    ]);

    assert_eq!(out.status.code(), Some(0), "{}{}", stdout(&out), String::from_utf8_lossy(&out.stderr));
    let report: serde_json::Value = serde_json::from_str(&stdout(&out)).expect("JSON report");
    assert_eq!(report["target"]["host"]["value"], "xn--bcher-kva.invalid");
    assert_eq!(report["endpoints"][0]["handshake"]["sni"], "xn--bcher-kva.invalid");
}

#[test]
fn invalid_internationalized_target_is_a_usage_error() {
    let out = tls_check(&["\u{301}a.invalid"]);

    assert_eq!(out.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a valid internationalized domain name"));
}

#[test]
fn ipv4_only_resolves_localhost_to_the_ipv4_loopback() {
    // `localhost` usually also resolves to `::1`, where nothing listens; with -4 it is never tried.
    let identity = testkit::with_intermediate(&["localhost"]);
    let ca_file = testkit::temp_file("ipv4.pem", testkit::pem(identity.root.as_ref().unwrap()).as_bytes());
    let port = testkit::serve_loopback(testkit::server_config(identity, &[&TLS13]));

    let out = tls_check(&[
        "-4",
        "--json",
        "--ca-file",
        ca_file.to_str().expect("UTF-8 temp path"),
        &format!("localhost:{port}"),
    ]);

    assert_eq!(out.status.code(), Some(0), "{}{}", stdout(&out), String::from_utf8_lossy(&out.stderr));
    let report: serde_json::Value = serde_json::from_str(&stdout(&out)).expect("JSON report");
    assert_eq!(report["addresses"], serde_json::json!(["127.0.0.1"]));
    assert_eq!(report["findings"], serde_json::json!([]));
}

#[test]
fn all_ips_checks_every_address_of_localhost() {
    // Nothing listens on `::1` (if `localhost` resolves to it): that address fails, 127.0.0.1 is checked.
    let identity = testkit::with_intermediate(&["localhost"]);
    let ca_file = testkit::temp_file("all-ips.pem", testkit::pem(identity.root.as_ref().unwrap()).as_bytes());
    let port = testkit::serve_loopback(testkit::server_config(identity, &[&TLS13]));

    let out = tls_check(&[
        "--all-ips",
        "--json",
        "--timeout",
        "2s",
        "--ca-file",
        ca_file.to_str().expect("UTF-8 temp path"),
        &format!("localhost:{port}"),
    ]);

    let report: serde_json::Value = serde_json::from_str(&stdout(&out)).expect("JSON report");
    let addresses = report["addresses"].as_array().expect("addresses");
    let endpoints = report["endpoints"].as_array().expect("endpoints");
    assert_eq!(endpoints.len(), addresses.len(), "{report}");
    for (endpoint, address) in endpoints.iter().zip(addresses) {
        let expected = if address == "127.0.0.1" { "checked" } else { "failed" };
        assert_eq!(endpoint["status"], expected, "{report}");
    }
    let failed = endpoints.len() - 1;
    let ids: Vec<_> = report["findings"].as_array().unwrap().iter().map(|f| f["id"].clone()).collect();
    assert_eq!(ids, vec![serde_json::json!("ip.failed"); failed], "{report}");
    assert_eq!(out.status.code(), Some(i32::from(failed > 0)), "{report}");
}

#[test]
fn full_mode_checks_every_address_of_localhost() {
    // As with `--all-ips`: an address nothing listens on (`::1`, if `localhost` resolves to it) fails.
    let identity = testkit::with_intermediate(&["localhost"]);
    let ca_file =
        testkit::temp_file("full-ips.pem", testkit::pem(identity.root.as_ref().unwrap()).as_bytes());
    let port = testkit::serve_loopback_many(testkit::server_config(identity, &[&TLS12, &TLS13]));

    let out = tls_check(&[
        "--full",
        "--offline",
        "--json",
        "--timeout",
        "2s",
        "--ca-file",
        ca_file.to_str().expect("UTF-8 temp path"),
        &format!("localhost:{port}"),
    ]);

    let report: serde_json::Value = serde_json::from_str(&stdout(&out)).expect("JSON report");
    let addresses = report["addresses"].as_array().expect("addresses");
    let endpoints = report["endpoints"].as_array().expect("endpoints");
    assert_eq!(endpoints.len(), addresses.len(), "{report}");
    for (endpoint, address) in endpoints.iter().zip(addresses) {
        let expected = if address == "127.0.0.1" { "checked" } else { "failed" };
        assert_eq!(endpoint["status"], expected, "{report}");
    }
    let checked = endpoints.iter().find(|e| e["status"] == "checked").expect("a checked endpoint");
    assert!(checked["scan"]["versions"].is_array(), "{report}");
}

#[test]
fn family_filter_contradicting_an_ip_target_is_a_usage_error() {
    let out = tls_check(&["-6", "127.0.0.1"]);
    assert_eq!(out.status.code(), Some(4));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).trim(),
        "error: -6 cannot be used with the IPv4 target 127.0.0.1"
    );
}

#[test]
fn json_report_on_stdout() {
    let pki = testkit::Pki::new(&["127.0.0.1"]);
    let identity = pki.identity(&[&pki.leaf, &pki.intermediate, &pki.root]);

    let out =
        check_loopback_with(&["--json"], testkit::server_config(identity, &[&TLS13]), &pki.root, "json.pem");

    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    assert_eq!(out.stderr, b"");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON on stdout");
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["target"]["host"]["value"], "127.0.0.1");
    assert_eq!(report["addresses"], serde_json::json!(["127.0.0.1"]));
    let endpoint = &report["endpoints"][0];
    assert_eq!(endpoint["status"], "checked");
    assert!(endpoint["connect_time_ms"].is_f64(), "{report}");
    assert!(endpoint["handshake"]["handshake_time_ms"].is_f64(), "{report}");
    assert_eq!(endpoint["handshake"]["version"]["name"], "TLSv1.3");
    assert_eq!(endpoint["chain"].as_array().map(Vec::len), Some(3));
    assert_eq!(endpoint["trust"][0]["store"], "custom");
    assert_eq!(report["findings"], serde_json::json!([]));
    assert_eq!(endpoint["findings"][0]["id"], "cert.root_sent");
    assert_eq!(endpoint["findings"][0]["severity"], "info");
}

#[test]
fn json_check_error_exits_3_with_error_object() {
    let out = tls_check(&["--json", "--timeout", "2s", "127.0.0.1:1"]);
    assert_eq!(out.status.code(), Some(3));
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON on stdout");
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["error"]["kind"], "connect");
    let message = value["error"]["message"].as_str();
    assert!(message.is_some_and(|e| e.starts_with("connect: 127.0.0.1:1: ")), "{value}");
    assert!(String::from_utf8_lossy(&out.stderr).starts_with("error: connect: "));
}

#[test]
fn info_findings_only_exit_0() {
    let pki = testkit::Pki::new(&["127.0.0.1"]);
    let identity = pki.identity(&[&pki.leaf, &pki.intermediate, &pki.root]);

    let out = check_loopback(testkit::server_config(identity, &[&TLS13]), &pki.root, "info.pem");

    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    assert!(stdout(&out).contains("INFO  Root certificate #2 is sent (cert.root_sent)"), "{}", stdout(&out));
}

#[test]
fn warn_finding_exits_1() {
    let identity = testkit::with_intermediate(&["127.0.0.1"]);
    let root = identity.root.clone().unwrap();
    let config = testkit::server_config_with_groups(identity, &[&TLS13], &[NamedGroup::X25519]);

    let out = check_loopback(config, &root, "warn.pem");

    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    assert!(stdout(&out).contains("WARN  No post-quantum key exchange (kx.no_pq)"), "{}", stdout(&out));
}

#[test]
fn crit_finding_exits_2() {
    let identity = testkit::expired(&["127.0.0.1"]);
    let root = identity.root.clone().unwrap();

    let out = check_loopback(testkit::server_config(identity, &[&TLS13]), &root, "crit.pem");

    assert_eq!(out.status.code(), Some(2), "{}", stdout(&out));
    assert!(stdout(&out).contains("(cert.expired)"), "{}", stdout(&out));
}

#[test]
#[ignore = "needs internet access"]
fn live_quick_check() {
    let out = tls_check(&["example.com"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(matches!(out.status.code(), Some(0..=2)), "{stdout}{}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.starts_with("Connection\n  Target       example.com:443\n"), "{stdout}");
    assert!(stdout.contains("\n  Version      TLSv1."), "{stdout}");
}

/// `revoked.badssl.com` serves a deliberately revoked Let's Encrypt certificate, which names no OCSP
/// responder: only the CRL tells.
#[test]
#[ignore = "needs internet access"]
fn live_revoked_certificate_is_found_via_the_crl() {
    let out = tls_check(&["--no-color", "revoked.badssl.com"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(2), "{stdout}{}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains("\n  Revocation   revoked "), "{stdout}");
    assert!(stdout.contains(" (CRL)\n"), "{stdout}");
    assert!(stdout.contains("(cert.revoked)"), "{stdout}");
}

/// `incomplete-chain.badssl.com` sends only its leaf; online the missing intermediate is downloaded via AIA
/// (`WARN`), offline it is missing (`CRIT`).
#[test]
#[ignore = "needs internet access"]
fn live_missing_intermediate_is_fetched_via_aia() {
    let out = tls_check(&["--no-color", "incomplete-chain.badssl.com"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\n  AIA fetched  "), "{stdout}{}", String::from_utf8_lossy(&out.stderr));
    assert!(
        stdout.contains("WARN  Issuer certificate missing from the chain (completed via AIA)"),
        "{stdout}"
    );

    let out = tls_check(&["--no-color", "--offline", "incomplete-chain.badssl.com"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(2), "{stdout}{}", String::from_utf8_lossy(&out.stderr));
    assert!(
        stdout.contains("CRIT  Issuer certificate missing from the chain (cert.chain_incomplete)"),
        "{stdout}"
    );
}

/// `github.com` embeds SCTs from several operators' logs: online they are looked up in the CT log list and
/// satisfy the policy, offline they are only counted.
#[test]
#[ignore = "needs internet access"]
fn live_scts_are_checked_against_the_log_list() {
    let out = tls_check(&["--no-color", "github.com"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(" embedded)\n"), "{stdout}{}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains("\n  CT           "), "{stdout}");
    assert!(stdout.contains("\n               policy met\n"), "{stdout}");
    assert!(!stdout.contains("(ct."), "{stdout}");

    let out = tls_check(&["--no-color", "--offline", "github.com"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\n               log list not checked (--offline)\n"), "{stdout}");
}

/// Live: google.com's CAA records name `pki.goog`, which CCADB lists for Google Trust Services, its CA;
/// offline they are not looked up.
#[test]
#[ignore = "needs internet access"]
fn live_caa_records_permit_the_issuer() {
    let out = tls_check(&["--no-color", "google.com"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("\nCAA\n  Records      0 issue \"pki.goog\" (at google.com)\n"),
        "{stdout}{stderr}"
    );
    assert!(
        stdout.contains("O=Google Trust Services, CN=") && stdout.contains(": permitted (pki.goog)\n"),
        "{stdout}"
    );
    assert!(!stdout.contains("(caa."), "{stdout}");

    let out = tls_check(&["--no-color", "--offline", "google.com"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\nCAA\n  Records      not looked up (--offline)\n"), "{stdout}");
}

/// Live: `NLnet` Labs publishes a DANE-EE record for its web server; the chain matches it (the DNSSEC status
/// depends on the system resolver: `secure`, or `indeterminate` if it does not pass DNSSEC records — never
/// bogus); offline the records are not looked up.
#[test]
#[ignore = "needs internet access"]
fn live_tlsa_records_match_the_chain() {
    let out = tls_check(&["--no-color", "www.nlnetlabs.nl"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stdout.contains("\nDANE\n  Name         _443._tcp.www.nlnetlabs.nl\n"), "{stdout}{stderr}");
    assert!(stdout.contains("\n  DANE         matched (3 1 1 "), "{stdout}");
    assert!(!stdout.contains("(dane.mismatch)") && !stdout.contains("(dane.bogus)"), "{stdout}");

    let out = tls_check(&["--no-color", "--offline", "www.nlnetlabs.nl"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\n  Records      not looked up (--offline)\n\nFindings"), "{stdout}");
}

#[test]
fn alpn_list_is_offered_and_the_selected_protocol_shown() {
    let identity = testkit::with_intermediate(&["127.0.0.1"]);
    let root = identity.root.clone().unwrap();
    let config = testkit::server_config(identity, &[&TLS13]);

    let out = check_loopback_with(
        &["--json", "--alpn", "h2,http/1.1"],
        testkit::with_alpn(&config, &["http/1.1"]),
        &root,
        "alpn.pem",
    );

    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    assert!(stdout(&out).contains(r#""alpn": "http/1.1""#), "{}", stdout(&out));
}

#[test]
fn client_certificate_is_sent_when_the_server_requires_one() {
    let identity = testkit::with_intermediate(&["127.0.0.1"]);
    let root = identity.root.clone().unwrap();
    let client = testkit::with_intermediate(&["client.example"]);
    let chain: String = client.chain.iter().map(|c| testkit::pem(c)).collect();
    let cert = testkit::temp_file("mtls-client.pem", chain.as_bytes());
    let key = testkit::temp_file("mtls-client.key", testkit::key_pem(&client).as_bytes());
    // TLS 1.2: without a client certificate the server would abort the handshake.
    let config = testkit::server_config_with_client_auth(
        identity,
        &[&testkit::TLS12],
        std::slice::from_ref(client.root.as_ref().unwrap()),
        true,
    );

    let out = check_loopback_with(
        &["--no-color", "--client-cert", cert.to_str().unwrap(), "--client-key", key.to_str().unwrap()],
        config,
        &root,
        "mtls.pem",
    );

    let stdout = stdout(&out);
    assert!(stdout.contains("\n  Client auth  requested, certificate sent\n"), "{stdout}");
    assert!(stdout.contains("\n  Client CAs   CN=Test Root\n"), "{stdout}");
}

#[test]
fn unusable_client_key_exits_3_with_client_cert_error() {
    let client = testkit::self_signed(&["client.example"]);
    let cert = testkit::temp_file("bad-key-client.pem", testkit::pem(&client.chain[0]).as_bytes());

    let out = tls_check(&[
        "--json",
        "--client-cert",
        cert.to_str().unwrap(),
        "--client-key",
        cert.to_str().unwrap(),
        "127.0.0.1:1",
    ]);

    assert_eq!(out.status.code(), Some(3));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.starts_with("error: --client-key "), "{err}");
    assert!(stdout(&out).contains(r#""kind": "client_cert""#), "{}", stdout(&out));
}

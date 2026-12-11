//! End-to-end tests of the binary against real STARTTLS servers in containers (`tests/containers/`).
//!
//! `#[ignore]`d: run them with `just test-containers`, which starts the containers, runs these tests and
//! stops the containers again. The ports match `tests/containers/compose.yml`.

mod containers {
    use std::process::Command;

    use serde_json::Value;

    /// Runs `tls-check --json -4 --starttls <proto> localhost:<port>`; returns the exit code and the report.
    fn check(proto: &str, port: u16) -> (Option<i32>, Value) {
        let out = Command::new(env!("CARGO_BIN_EXE_tls-check"))
            .args(["--json", "-4", "--starttls", proto, &format!("localhost:{port}")])
            .output()
            .expect("run tls-check binary");
        let report = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));
        (out.status.code(), report)
    }

    fn finding_ids(report: &Value) -> Vec<&str> {
        report["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .chain(report["endpoints"][0]["findings"].as_array().into_iter().flatten())
            .filter_map(|finding| finding["id"].as_str())
            .collect()
    }

    /// The upgrade and handshake succeed; the servers' self-signed `CN=localhost` certificates are `CRIT`.
    fn assert_upgraded(proto: &str, port: u16) {
        let (code, report) = check(proto, port);
        let endpoint = &report["endpoints"][0];
        assert_eq!(endpoint["status"], "checked", "{proto}: {report}");
        assert_eq!(endpoint["handshake"]["version"]["name"], "TLSv1.3", "{proto}");
        assert_eq!(endpoint["chain"][0]["subject"], "CN=localhost", "{proto}");
        assert!(finding_ids(&report).contains(&"cert.self_signed"), "{proto}: {report}");
        assert_eq!(code, Some(2), "{proto}");
    }

    /// The server refuses the upgrade: failed endpoint plus `starttls.not_offered`.
    fn assert_not_offered(proto: &str, port: u16) {
        let (code, report) = check(proto, port);
        assert_eq!(report["endpoints"][0]["status"], "failed", "{proto}: {report}");
        assert_eq!(report["endpoints"][0]["error"]["kind"], "starttls", "{proto}");
        assert_eq!(finding_ids(&report), ["starttls.not_offered"], "{proto}");
        assert_eq!(code, Some(2), "{proto}");
    }

    #[test]
    #[ignore = "needs the containers, see `just test-containers`"]
    fn postfix_smtp() {
        assert_upgraded("smtp", 12525);
    }

    #[test]
    #[ignore = "needs the containers, see `just test-containers`"]
    fn postfix_without_tls() {
        assert_not_offered("smtp", 12526);
    }

    #[test]
    #[ignore = "needs the containers, see `just test-containers`"]
    fn dovecot_imap() {
        assert_upgraded("imap", 12143);
    }

    #[test]
    #[ignore = "needs the containers, see `just test-containers`"]
    fn dovecot_pop3() {
        assert_upgraded("pop3", 12110);
    }

    #[test]
    #[ignore = "needs the containers, see `just test-containers`"]
    fn postgres() {
        assert_upgraded("postgres", 15432);
    }

    #[test]
    #[ignore = "needs the containers, see `just test-containers`"]
    fn postgres_without_ssl() {
        assert_not_offered("postgres", 15433);
    }

    #[test]
    #[ignore = "needs the containers, see `just test-containers`"]
    fn vsftpd_ftp() {
        assert_upgraded("ftp", 12021);
    }

    #[test]
    #[ignore = "needs the containers, see `just test-containers`"]
    fn vsftpd_without_tls() {
        assert_not_offered("ftp", 12022);
    }

    #[test]
    #[ignore = "needs the containers, see `just test-containers`"]
    fn prosody_xmpp() {
        assert_upgraded("xmpp", 15222);
    }

    #[test]
    #[ignore = "needs the containers, see `just test-containers`"]
    fn prosody_without_tls() {
        assert_not_offered("xmpp", 15223);
    }

    #[test]
    #[ignore = "needs the containers, see `just test-containers`"]
    fn openldap_ldap() {
        assert_upgraded("ldap", 10389);
    }

    #[test]
    #[ignore = "needs the containers, see `just test-containers`"]
    fn openldap_without_tls() {
        assert_not_offered("ldap", 10390);
    }

    /// Full mode against the legacy OpenSSL server (TLS 1.0–1.3, NULL and anonymous suites, 1024-bit DHE,
    /// SHA-1 signatures; the probe results are pinned in detail in `crates/probe/tests/containers.rs`) and
    /// the risk findings derived from them. One connection at a time: `s_server` serves connections one after
    /// the other, and ROBOT's shortened message flow keeps a connection waiting (for `--timeout`).
    #[test]
    #[ignore = "needs the containers, see `just test-containers`"]
    fn openssl_legacy_full_scan() {
        let out = Command::new(env!("CARGO_BIN_EXE_tls-check"))
            .args(["--json", "--full", "--offline", "-4", "--max-connections", "1", "--timeout", "2s"])
            .arg("localhost:14433")
            .output()
            .expect("run tls-check binary");
        let report: Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));
        let endpoint = &report["endpoints"][0];
        assert_eq!(endpoint["status"], "checked", "{report}");
        let versions = endpoint["scan"]["versions"].as_array().unwrap();
        let support: Vec<_> = versions
            .iter()
            .map(|v| (v["version"]["name"].as_str().unwrap(), v["support"].as_str().unwrap()))
            .collect();
        assert_eq!(
            support,
            [
                ("SSLv2", "not_supported"),
                ("SSLv3", "not_supported"),
                ("TLSv1.0", "supported"),
                ("TLSv1.1", "supported"),
                ("TLSv1.2", "supported"),
                ("TLSv1.3", "supported"),
            ],
            "{report}"
        );
        let tls12 = &versions[4];
        let suites: Vec<_> = tls12["cipher_suites"]["values"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["id"].as_u64().unwrap())
            .collect();
        assert!(suites.contains(&0x0002) && suites.contains(&0x00a6), "NULL and anonymous: {tls12}");
        assert_eq!(tls12["dh_bits"], 1024, "{tls12}");
        assert_eq!(tls12["renegotiation"]["secure"], true, "{tls12}");
        let robot = &endpoint["scan"]["robot"];
        assert_eq!(
            (&robot["vulnerable"], &robot["rsa_key_exchange"]),
            (&false.into(), &true.into()),
            "{robot}"
        );
        let ccs = &endpoint["scan"]["ccs_injection"];
        assert_eq!(
            (&ccs["version"]["name"], &ccs["vulnerable"]),
            (&"TLSv1.2".into(), &false.into()),
            "{ccs}"
        );
        let ticketbleed = &endpoint["scan"]["ticketbleed"];
        assert_eq!(
            (&ticketbleed["vulnerable"], &ticketbleed["session_ticket"]),
            (&false.into(), &true.into()),
            "{ticketbleed}"
        );
        let findings: Vec<_> = endpoint["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| (f["id"].as_str().unwrap(), f["severity"].as_str().unwrap()))
            .collect();
        for expected in [
            ("proto.legacy_tls", "warn"),
            ("cipher.insecure", "crit"),
            ("cipher.no_forward_secrecy", "warn"),
            ("cipher.beast", "warn"),
            ("kx.weak_dh", "crit"),
        ] {
            assert!(findings.contains(&expected), "{expected:?}: {findings:?}");
        }
        assert!(findings.contains(&("sig.weak_scheme", "info")), "{findings:?}");
        for absent in [
            "proto.sslv3",
            "proto.no_tls13",
            "tls.compression",
            "tls.insecure_renegotiation",
            "tls.robot",
            "tls.ccs_injection",
            "tls.ticketbleed",
            "scan.incomplete",
        ] {
            assert!(!findings.iter().any(|(id, _)| *id == absent), "{absent}: {findings:?}");
        }
    }
}

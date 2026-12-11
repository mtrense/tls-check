//! The raw probes against a real legacy server: OpenSSL `s_server` in a container
//! (`tests/containers/openssl-legacy/`: TLS 1.0–1.3, security level 0, 1024-bit DHE, server preference).
//!
//! `#[ignore]`d: run them with `just test-containers`, which starts the containers, runs these tests and
//! stops the containers again. The port matches `tests/containers/compose.yml`.

mod containers {
    use std::time::Duration;

    use tls_check_model::registry::ProtocolVersion;
    use tls_check_probe::{
        COMPRESSION_NULL, Connect, FallbackScsv, Heartbleed, Preference, ProbeOptions, Ssl2Support,
        Ticketbleed, VersionSupport, enumerate, enumerate_groups, enumerate_signature_schemes,
        enumerate_suites, probe_ccs_injection, probe_fallback_scsv, probe_heartbleed,
        probe_renegotiation_compression, probe_ssl2, probe_ticketbleed,
    };

    const PORT: u16 = 14433;

    fn connector() -> impl Connect {
        || tokio::net::TcpStream::connect(("127.0.0.1", PORT))
    }

    fn options() -> ProbeOptions {
        ProbeOptions { sni: Some("localhost".into()), timeout: Duration::from_secs(5) }
    }

    #[tokio::test]
    #[ignore = "needs the containers, see `just test-containers`"]
    async fn versions() {
        use ProtocolVersion::{Tls10, Tls11, Tls12, Tls13};
        let results = enumerate(&connector(), &options()).await;
        let supported: Vec<_> = results
            .iter()
            .filter(|(_, support)| matches!(support, VersionSupport::Supported { .. }))
            .map(|(version, _)| *version)
            .collect();
        assert_eq!(supported, [Tls10, Tls11, Tls12, Tls13], "{results:?}");
    }

    #[tokio::test]
    #[ignore = "needs the containers, see `just test-containers`"]
    async fn ssl2_is_not_supported() {
        // OpenSSL 3 has no SSLv2 and rejects the SSLv2 hello
        let support = probe_ssl2(&connector(), &options()).await;
        assert!(matches!(support, Ssl2Support::NotSupported(_)), "{support:?}");
    }

    #[tokio::test]
    #[ignore = "needs the containers, see `just test-containers`"]
    async fn tls12_suites_include_null_and_anonymous_ones() {
        let result = enumerate_suites(&connector(), ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result.incomplete, None, "{result:?}");
        assert_eq!(result.preference, Some(Preference::Server), "{result:?}");
        for id in [0x0002, 0x00a6, 0x009e, 0xc030] {
            // NULL-SHA, ADH-AES128-GCM-SHA256, DHE-RSA-AES128-GCM-SHA256, ECDHE-RSA-AES256-GCM-SHA384
            assert!(result.suites.contains(&id), "{id:#06x}: {result:?}");
        }
    }

    #[tokio::test]
    #[ignore = "needs the containers, see `just test-containers`"]
    async fn tls10_suites_have_no_aead() {
        let result = enumerate_suites(&connector(), ProtocolVersion::Tls10, &options()).await;
        assert_eq!(result.incomplete, None, "{result:?}");
        assert!(result.suites.contains(&0x0033), "DHE-RSA-AES128-SHA: {result:?}");
        assert!(!result.suites.contains(&0x009e), "no GCM before TLS 1.2: {result:?}");
    }

    #[tokio::test]
    #[ignore = "needs the containers, see `just test-containers`"]
    async fn tls13_suites() {
        let result = enumerate_suites(&connector(), ProtocolVersion::Tls13, &options()).await;
        let mut suites = result.suites.clone();
        suites.sort_unstable();
        assert_eq!(suites, [0x1301, 0x1302, 0x1303], "{result:?}");
    }

    #[tokio::test]
    #[ignore = "needs the containers, see `just test-containers`"]
    async fn tls12_groups_and_the_1024_bit_dh_prime() {
        let result = enumerate_groups(&connector(), ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result.dh_bits, Some(1024), "{result:?}");
        assert!(result.groups.contains(&0x001d) && result.groups.contains(&0x0017), "{result:?}");
    }

    #[tokio::test]
    #[ignore = "needs the containers, see `just test-containers`"]
    async fn tls13_groups_include_the_hybrid() {
        let result = enumerate_groups(&connector(), ProtocolVersion::Tls13, &options()).await;
        // x25519, X25519MLKEM768 (OpenSSL 3.5 default)
        assert!(result.groups.contains(&0x001d) && result.groups.contains(&0x11ec), "{result:?}");
    }

    #[tokio::test]
    #[ignore = "needs the containers, see `just test-containers`"]
    async fn tls12_signature_schemes_include_sha1() {
        let result = enumerate_signature_schemes(&connector(), ProtocolVersion::Tls12, &options()).await;
        assert_eq!(result.incomplete, None, "{result:?}");
        // rsa_pkcs1_sha1, rsa_pss_rsae_sha256
        assert!(result.schemes.contains(&0x0201) && result.schemes.contains(&0x0804), "{result:?}");
    }

    #[tokio::test]
    #[ignore = "needs the containers, see `just test-containers`"]
    async fn tls13_signature_schemes() {
        let result = enumerate_signature_schemes(&connector(), ProtocolVersion::Tls13, &options()).await;
        assert!(result.schemes.contains(&0x0804), "{result:?}");
        assert!(!result.schemes.contains(&0x0201), "no PKCS#1 in TLS 1.3: {result:?}");
    }

    #[tokio::test]
    #[ignore = "needs the containers, see `just test-containers`"]
    async fn secure_renegotiation_without_compression() {
        for version in [ProtocolVersion::Tls10, ProtocolVersion::Tls12] {
            let result = probe_renegotiation_compression(&connector(), version, &options()).await.unwrap();
            assert!(result.secure_renegotiation, "{version}: {result:?}");
            assert_eq!(result.compression_method, COMPRESSION_NULL, "{version}");
        }
    }

    #[tokio::test]
    #[ignore = "needs the containers, see `just test-containers`"]
    async fn fallback_scsv_is_supported() {
        // OpenSSL implements RFC 7507: TLS 1.0–1.2 below its highest version TLS 1.3 are refused
        for version in [ProtocolVersion::Tls10, ProtocolVersion::Tls12] {
            let result = probe_fallback_scsv(&connector(), version, &options()).await;
            assert_eq!(result, Ok(FallbackScsv::Supported), "{version}");
        }
    }

    #[tokio::test]
    #[ignore = "needs the containers, see `just test-containers`"]
    async fn heartbleed_is_not_possible_without_heartbeats() {
        // OpenSSL 3 dropped the heartbeat extension (TLS heartbeats were removed in 1.1.0)
        for version in [ProtocolVersion::Tls10, ProtocolVersion::Tls12] {
            let result = probe_heartbleed(&connector(), version, &options()).await;
            assert_eq!(result, Ok(Heartbleed::NoHeartbeat), "{version}");
        }
    }

    #[tokio::test]
    #[ignore = "needs the containers, see `just test-containers`"]
    async fn early_change_cipher_spec_is_refused() {
        for version in [ProtocolVersion::Tls10, ProtocolVersion::Tls12] {
            let result = probe_ccs_injection(&connector(), version, &options()).await.unwrap();
            assert!(!result.vulnerable, "{version}: {result:?}");
            assert_eq!(result.reaction, "fatal alert unexpected_message (10)", "{version}");
        }
    }

    #[tokio::test]
    #[ignore = "needs the containers, see `just test-containers`"]
    async fn ticket_resumption_echoes_the_session_id() {
        // s_server issues TLS 1.2 session tickets by default
        assert_eq!(probe_ticketbleed(&connector(), &options()).await, Ok(Ticketbleed::NotVulnerable));
    }
}

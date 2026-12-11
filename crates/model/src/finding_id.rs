//! Stable identifiers of all findings.
//!
//! The dotted string form (`cert.expired`) is part of the JSON output and must never change for an
//! existing finding; new findings get a new variant. Severities given in the docs are the ones the rule
//! currently assigns.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

macro_rules! finding_ids {
    ($($(#[doc = $doc:literal])* $variant:ident = $id:literal,)*) => {
        /// Stable machine-readable identifier of a [`Finding`](crate::Finding), serialized as its
        /// dotted string (e.g. `cert.expired`).
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum FindingId {
            $($(#[doc = $doc])* $variant,)*
        }

        impl FindingId {
            /// Every finding id, in declaration order.
            pub const ALL: &[FindingId] = &[$(FindingId::$variant,)*];

            /// The dotted string form, e.g. `cert.expired`.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(FindingId::$variant => $id,)*
                }
            }

            /// The doc comment of the variant (severity and meaning), used in the JSON Schema.
            pub fn description(self) -> &'static str {
                match self {
                    $(FindingId::$variant => concat!($($doc, "\n",)*).trim(),)*
                }
            }
        }
    };
}

finding_ids! {
    /// `INFO`: one address family's DNS query failed while the other returned addresses.
    DnsPartialFailure = "dns.partial_failure",
    /// `INFO`: some addresses could not be connected to before one succeeded.
    TcpUnreachableAddress = "tcp.unreachable_address",
    /// `CRIT`: the server does not offer the STARTTLS upgrade (capability not advertised, upgrade command
    /// refused, IMAP `PREAUTH`, LDAP `resultCode` other than 0, PostgreSQL `N`); the address is reported as
    /// failed, there is no handshake.
    StarttlsNotOffered = "starttls.not_offered",
    /// `WARN`: with `--all-ips`, an address could not be checked (connect or handshake failed) while others
    /// could.
    IpFailed = "ip.failed",
    /// `WARN`: with `--all-ips`, addresses negotiate different protocol versions.
    IpVersionMismatch = "ip.version_mismatch",
    /// `INFO`: with `--all-ips`, addresses negotiate different cipher suites.
    IpCipherMismatch = "ip.cipher_mismatch",
    /// `INFO`: with `--all-ips`, addresses present different leaf certificates.
    IpLeafMismatch = "ip.leaf_mismatch",
    /// `WARN`: no post-quantum (ML-KEM based) key exchange group negotiated.
    KxNoPq = "kx.no_pq",
    /// `CRIT`: the server's handshake signature does not verify against the leaf certificate's key.
    TlsBadSignature = "tls.bad_signature",
    /// `CRIT`: full mode: the TLS handshake with a current TLS library (rustls: TLS 1.2 and 1.3, modern
    /// cipher suites) failed, so current clients cannot connect; the address is reported as failed, with the
    /// raw prober's scan of what the server does accept. Outside full mode this aborts the check (exit code 3).
    TlsHandshakeFailed = "tls.handshake_failed",
    /// `CRIT`: a certificate of the presented chain could not be parsed.
    CertUnparseable = "cert.unparseable",
    /// `CRIT`: the leaf certificate's SANs do not cover the target host.
    CertHostnameMismatch = "cert.hostname_mismatch",
    /// `CRIT`: the leaf certificate has expired.
    CertExpired = "cert.expired",
    /// `CRIT`: the leaf certificate is not valid yet.
    CertNotYetValid = "cert.not_yet_valid",
    /// `WARN` or `CRIT` (depending on the threshold crossed): the leaf certificate expires soon.
    CertExpiresSoon = "cert.expires_soon",
    /// `CRIT`: RSA/DSA key below 2048 bit or EC key below 256 bit.
    CertWeakKey = "cert.weak_key",
    /// `WARN`: EC key on a curve other than P-256, P-384 or P-521.
    CertUncommonCurve = "cert.uncommon_curve",
    /// `CRIT`: certificate signed with SHA-1, MD5 or MD2.
    CertWeakSignature = "cert.weak_signature",
    /// `CRIT` (`INFO` when the leaf is installed as a trust anchor): the leaf certificate is self-signed.
    CertSelfSigned = "cert.self_signed",
    /// `WARN`: the chain is not sent in issuing order.
    CertChainOrder = "cert.chain_order",
    /// `WARN`: a certificate sent does not belong to the chain.
    CertChainExtra = "cert.chain_extra",
    /// `INFO`: a certificate is sent more than once.
    CertChainDuplicate = "cert.chain_duplicate",
    /// `INFO`: the root certificate is sent (unnecessary).
    CertRootSent = "cert.root_sent",
    /// `CRIT`: an intermediate or root certificate sent has expired.
    CertIntermediateExpired = "cert.intermediate_expired",
    /// `CRIT`: an intermediate or root certificate sent is not valid yet.
    CertIntermediateNotYetValid = "cert.intermediate_not_yet_valid",
    /// `INFO`: the system trust store could not be loaded; only the Mozilla roots were used.
    CertSystemStoreUnavailable = "cert.system_store_unavailable",
    /// `WARN`: some trust stores trust the chain, others do not.
    CertTrustMismatch = "cert.trust_mismatch",
    /// `CRIT`: the issuer of the topmost certificate sent is missing (no path to a trusted root); `WARN` if
    /// downloading it via AIA (online) completed the chain.
    CertChainIncomplete = "cert.chain_incomplete",
    /// `CRIT`: the chain is not trusted by any trust store used.
    CertUntrusted = "cert.untrusted",
    /// `CRIT`: the leaf certificate is revoked (stated by a verified OCSP response or CRL).
    CertRevoked = "cert.revoked",
    /// `INFO`: the leaf certificate names an OCSP responder, but the server staples no OCSP response.
    OcspNotStapled = "ocsp.not_stapled",
    /// `WARN`: an OCSP response (stapled or from the responder) is unusable: malformed, unsuccessful, not
    /// about the leaf, wrongly signed or outside its validity period.
    OcspInvalid = "ocsp.invalid",
    /// `WARN`: the OCSP responder states that it does not know the leaf certificate.
    OcspUnknown = "ocsp.unknown",
    /// `INFO`: the OCSP responder could not be queried (unreachable, HTTP error, timeout) (online only).
    OcspQueryFailed = "ocsp.query_failed",
    /// `WARN`: a downloaded CRL is unusable: malformed, issued by another CA, wrongly signed, outside its
    /// validity period, not covering the leaf or of an unsupported kind (e.g. delta CRL) (online only).
    CrlInvalid = "crl.invalid",
    /// `INFO`: a CRL could not be downloaded (unreachable, HTTP error, timeout, too large, not `http://`) (online only).
    CrlFetchFailed = "crl.fetch_failed",
    /// `INFO`: the leaf certificate is trusted by the Mozilla roots but no SCT was found (embedded or in the
    /// stapled OCSP response; SCTs sent in the TLS extension are not seen); browsers require SCTs for publicly
    /// trusted certificates.
    CtNoScts = "ct.no_scts",
    /// `WARN`: the SCT list embedded in the leaf certificate or in the stapled OCSP response cannot be parsed.
    CtMalformed = "ct.malformed",
    /// `INFO`: an SCT comes from a log that is not in the CT log list (online only).
    CtUnknownLog = "ct.unknown_log",
    /// `WARN`: the SCTs of a leaf trusted by the Mozilla roots do not satisfy Chrome's CT policy: too few SCTs
    /// from logs usable at the time (2, embedded in certificates valid for more than 180 days 3), or not from
    /// at least two log operators (online only).
    CtPolicyNotMet = "ct.policy_not_met",
    /// `INFO`: the CT log list could not be downloaded, so SCTs were not checked against it (online only).
    CtLogListFailed = "ct.log_list_failed",
    /// `WARN`: the target's CAA records do not permit the CA that issued the (publicly trusted) leaf
    /// certificate; CAs check CAA at issuance, so the records may have changed since, but renewing with this
    /// CA would fail (online only).
    CaaNotPermitted = "caa.not_permitted",
    /// `INFO`: the target has CAA records restricting issuance, but the leaf's issuer is not in CCADB's list
    /// of CAA identifiers, so it cannot be judged (online only).
    CaaUnknownIssuer = "caa.unknown_issuer",
    /// `INFO`: the CAA records could not be looked up (DNS failure or timeout) (online only).
    CaaLookupFailed = "caa.lookup_failed",
    /// `INFO`: CCADB's list of CAA identifiers could not be downloaded, so the issuers were not judged against
    /// the CAA records (online only).
    CaaIdentifiersFailed = "caa.identifiers_failed",
    /// `CRIT` (`WARN` if the TLSA records are not DNSSEC-secure): no usable TLSA record of the target's
    /// service matches the endpoint's certificate chain; DANE clients (e.g. mail servers delivering via SMTP)
    /// refuse the connection (online only).
    DaneMismatch = "dane.mismatch",
    /// `WARN`: the target's service has TLSA records, but they are not DNSSEC-secure (unsigned zone or the
    /// validation status could not be determined), so DANE clients ignore them (online only).
    DaneInsecure = "dane.insecure",
    /// `CRIT`: DNSSEC validation of the TLSA query failed (bogus); validating resolvers answer SERVFAIL, so
    /// DANE clients cannot connect (online only).
    DaneBogus = "dane.bogus",
    /// `INFO`: the target's service has TLSA records, but none DANE clients can use (unknown usage, selector
    /// or matching type, or malformed data), so DANE does not apply (online only).
    DaneUnusable = "dane.unusable",
    /// `INFO`: the TLSA records could not be looked up (DNS failure or timeout) (online only).
    DaneLookupFailed = "dane.lookup_failed",
    /// `INFO`: full mode: a protocol version could not be probed or an enumeration (cipher suites, groups,
    /// signature schemes, renegotiation) stopped early (connection failure, timeout, unexpected answer), so
    /// the scan results of this endpoint may be incomplete; the absence of a weak setting is not proven.
    ScanIncomplete = "scan.incomplete",
    /// `CRIT`: full mode: the server speaks `SSLv2` (DROWN: its RSA key lets attackers decrypt TLS sessions
    /// using the same key, also on other servers).
    ProtoSslv2 = "proto.sslv2",
    /// `CRIT`: full mode: the server accepts `SSLv3` (POODLE).
    ProtoSslv3 = "proto.sslv3",
    /// `WARN`: full mode: the server accepts TLS 1.0 or 1.1 (deprecated by RFC 8996).
    ProtoLegacyTls = "proto.legacy_tls",
    /// `WARN`: full mode: the server does not accept TLS 1.3.
    ProtoNoTls13 = "proto.no_tls13",
    /// `WARN` (`INFO` if its answer carries the TLS 1.3 downgrade sentinel): full mode: the server accepts a
    /// lower protocol version than its highest one although the client signals a fallback with
    /// `TLS_FALLBACK_SCSV` (RFC 7507), so attackers can force clients that retry with lower versions down to
    /// weaker ones (POODLE-style downgrade); clients supporting TLS 1.3 detect the downgrade via the sentinel
    /// (RFC 8446 §4.1.3).
    ProtoNoFallbackScsv = "proto.no_fallback_scsv",
    /// `CRIT`: full mode: the server accepts cipher suites without encryption (NULL) or server authentication
    /// (anonymous), export-grade suites (FREAK, Logjam), RC4 or single DES.
    CipherInsecure = "cipher.insecure",
    /// `WARN`: full mode: the server accepts cipher suites with a 64-bit block cipher such as 3DES (SWEET32).
    CipherBlock64 = "cipher.block64",
    /// `WARN`: full mode: the server accepts cipher suites with a static key exchange (no forward secrecy).
    CipherNoForwardSecrecy = "cipher.no_forward_secrecy",
    /// `WARN`: full mode: the server accepts CBC cipher suites with `SSLv3` or TLS 1.0 (BEAST; mitigated in
    /// current clients).
    CipherBeast = "cipher.beast",
    /// `CRIT` (`WARN` from 1025 to 2047 bit): full mode: the DH parameters of DHE cipher suites are shorter
    /// than 2048 bit (Logjam).
    KxWeakDh = "kx.weak_dh",
    /// `CRIT`: full mode: the server compresses TLS records (CRIME).
    TlsCompression = "tls.compression",
    /// `CRIT`: full mode: the server does not support secure renegotiation (RFC 5746); whether it allows
    /// renegotiation at all is not tested.
    TlsInsecureRenegotiation = "tls.insecure_renegotiation",
    /// `CRIT`: full mode: the server answers a heartbeat request claiming more payload than it carries with
    /// that much data from its memory (Heartbleed, CVE-2014-0160): attackers can read private keys, session
    /// keys and other clients' data.
    TlsHeartbleed = "tls.heartbleed",
    /// `CRIT`: full mode: the server reacts differently to RSA key exchange messages with valid and invalid
    /// `PKCS#1` v1.5 padding (ROBOT, a Bleichenbacher oracle): attackers can decrypt recorded sessions
    /// using RSA key exchange and sign messages with the server's key.
    TlsRobot = "tls.robot",
    /// `CRIT`: full mode: the server accepts a `ChangeCipherSpec` before the key exchange (CCS injection,
    /// CVE-2014-0224): a man in the middle can make both sides use weak keys and read and modify the traffic.
    TlsCcsInjection = "tls.ccs_injection",
    /// `CRIT`: full mode: resuming a session from its ticket, the server pads a short session ID to 32 bytes
    /// from its memory (Ticketbleed, CVE-2016-9244): attackers can read up to 31 bytes of memory per
    /// connection, e.g. other clients' session keys.
    TlsTicketbleed = "tls.ticketbleed",
    /// `WARN` (`INFO` if the server prefers stronger schemes): full mode: the server signs the handshake with
    /// MD5, SHA-1 or SHA-224 based signature schemes.
    SigWeakScheme = "sig.weak_scheme",
    /// `WARN`: full mode, HTTP targets: the response to `HEAD /` carries no `Strict-Transport-Security`
    /// header, so browsers do not enforce HTTPS for the host.
    HstsMissing = "hsts.missing",
    /// `WARN`: full mode, HTTP targets: the `Strict-Transport-Security` header is invalid (e.g. no or
    /// malformed `max-age`, repeated directives); browsers ignore it.
    HstsInvalid = "hsts.invalid",
    /// `WARN`: full mode, HTTP targets: the HSTS `max-age` is shorter than 6 months (180 days); `max-age=0`
    /// removes the policy.
    HstsShortMaxAge = "hsts.short_max_age",
    /// `INFO`: full mode, HTTP targets: the `HEAD /` request for the HSTS header failed (connection,
    /// timeout, no HTTP/1.1 response).
    HstsRequestFailed = "hsts.request_failed",
}

impl fmt::Display for FindingId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

/// Error for a string that is no known finding id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownFindingId(pub String);

impl fmt::Display for UnknownFindingId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown finding id '{}'", self.0)
    }
}

impl std::error::Error for UnknownFindingId {}

impl FromStr for FindingId {
    type Err = UnknownFindingId;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        FindingId::ALL.iter().copied().find(|id| id.as_str() == s).ok_or_else(|| UnknownFindingId(s.into()))
    }
}

impl PartialEq<str> for FindingId {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for FindingId {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl Serialize for FindingId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl JsonSchema for FindingId {
    fn schema_name() -> Cow<'static, str> {
        "FindingId".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        let variants: Vec<_> = FindingId::ALL
            .iter()
            .map(|id| serde_json::json!({"const": id.as_str(), "description": id.description()}))
            .collect();
        json_schema!({
            "description": "Stable machine-readable identifier of a finding.",
            "type": "string",
            "oneOf": variants,
        })
    }
}

impl<'de> Deserialize<'de> for FindingId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = <Cow<'de, str>>::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn ids_are_unique_and_well_formed() {
        let strings: HashSet<_> = FindingId::ALL.iter().map(|id| id.as_str()).collect();
        assert_eq!(strings.len(), FindingId::ALL.len());
        for id in FindingId::ALL {
            let (prefix, name) = id.as_str().split_once('.').unwrap();
            assert!(
                [
                    "dns", "tcp", "starttls", "ip", "kx", "tls", "cert", "ocsp", "crl", "ct", "caa", "dane",
                    "scan", "proto", "cipher", "sig", "hsts"
                ]
                .contains(&prefix),
                "{id}"
            );
            assert!(
                !name.is_empty()
                    && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "{id}"
            );
        }
    }

    #[test]
    fn display_parse_and_compare_with_str() {
        assert_eq!(FindingId::CertExpired.to_string(), "cert.expired");
        assert_eq!(format!("[{:<8}]", FindingId::KxNoPq), "[kx.no_pq]");
        assert_eq!("kx.no_pq".parse(), Ok(FindingId::KxNoPq));
        assert_eq!("cert.nope".parse::<FindingId>(), Err(UnknownFindingId("cert.nope".into())));
        assert_eq!(UnknownFindingId("x".into()).to_string(), "unknown finding id 'x'");
        assert_eq!(FindingId::CertUntrusted, "cert.untrusted");
        assert!(FindingId::CertUntrusted != *"cert.expired");
    }

    #[test]
    fn json_is_the_dotted_string() {
        for &id in FindingId::ALL {
            let json = serde_json::to_string(&id).unwrap();
            assert_eq!(json, format!("\"{id}\""));
            assert_eq!(serde_json::from_str::<FindingId>(&json).unwrap(), id);
        }
        let err = serde_json::from_str::<FindingId>(r#""cert.nope""#).unwrap_err();
        assert!(err.to_string().contains("unknown finding id 'cert.nope'"), "{err}");
    }
}

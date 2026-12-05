//! DER → [`Certificate`] via `x509-parser`.

use std::fmt;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::LazyLock;

use aws_lc_rs::digest;
use time::OffsetDateTime;
use tls_check_model::{
    AltName, Certificate, ChainEntry, Finding, FindingId, Fingerprints, PublicKey, Severity,
    UnparseableCertificate, Validity,
};
use x509_parser::certificate::X509Certificate;
use x509_parser::der_parser::oid::Oid;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::oid_registry::{self, OidRegistry};
use x509_parser::prelude::FromDer;
use x509_parser::x509::SubjectPublicKeyInfo;
use x509_parser::x509::X509Name;

use crate::structure::is_self_signed;

/// A certificate could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(String);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseError {}

/// Parsed chain plus findings about certificates that could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedChain {
    /// One entry per certificate in the order sent; unparseable ones as [`ChainEntry::Unparseable`]
    /// placeholders, so indexes match the chain as sent.
    pub entries: Vec<ChainEntry>,
    /// `cert.unparseable` (`CRIT`) per certificate that could not be parsed.
    pub findings: Vec<Finding>,
}

impl ParsedChain {
    /// The leaf certificate, `None` if the chain is empty or the leaf could not be parsed.
    pub fn leaf(&self) -> Option<&Certificate> {
        self.entries.first().and_then(ChainEntry::certificate)
    }

    /// The parsed certificates with their index as sent (`0` = leaf).
    pub fn certificates(&self) -> impl Iterator<Item = (usize, &Certificate)> {
        self.entries.iter().enumerate().filter_map(|(i, entry)| Some((i, entry.certificate()?)))
    }
}

/// Parses one DER-encoded certificate.
///
/// # Errors
///
/// [`ParseError`] if `der` is not a well-formed X.509 certificate.
pub fn parse(der: &[u8]) -> Result<Certificate, ParseError> {
    let (rest, x509) = X509Certificate::from_der(der).map_err(|e| ParseError(e.to_string()))?;
    if !rest.is_empty() {
        return Err(ParseError(format!("{} byte(s) of trailing data after the certificate", rest.len())));
    }
    let subject_alt_names = match x509.subject_alternative_name() {
        Ok(Some(ext)) => ext.value.general_names.iter().map(alt_name).collect(),
        Ok(None) => Vec::new(),
        Err(e) => return Err(ParseError(format!("subject alternative names: {e}"))),
    };
    let key_ids = KeyIds::of(&x509);
    Ok(Certificate {
        subject: x509.subject().to_string(),
        subject_alt_names,
        issuer: x509.issuer().to_string(),
        self_signed: is_self_signed(&x509),
        serial: x509.raw_serial_as_string(),
        fingerprints: fingerprints(der),
        public_key: public_key(x509.public_key()),
        signature_algorithm: oid_name(&x509.signature_algorithm.algorithm),
        validity: Validity {
            not_before: datetime(x509.validity().not_before.timestamp())?,
            not_after: datetime(x509.validity().not_after.timestamp())?,
        },
        subject_key_id: key_ids.subject.map(hex),
        authority_key_id: key_ids.authority.map(hex),
    })
}

/// A DER-encoded distinguished name (e.g. an acceptable CA from a `CertificateRequest`) in the same notation
/// as [`Certificate::subject`](tls_check_model::Certificate), or as hex (`0x…`) if it does not parse.
pub fn format_name(der: &[u8]) -> String {
    match X509Name::from_der(der) {
        Ok((&[], name)) => name.to_string(),
        _ => der.iter().fold(String::from("0x"), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        }),
    }
}

/// Parses every certificate of a chain as sent by the server (leaf first).
pub fn parse_chain<C: AsRef<[u8]>>(chain: &[C]) -> ParsedChain {
    let mut parsed = ParsedChain { entries: Vec::new(), findings: Vec::new() };
    for (i, der) in chain.iter().enumerate() {
        let der = der.as_ref();
        match parse(der) {
            Ok(cert) => parsed.entries.push(ChainEntry::Parsed(cert)),
            Err(e) => {
                parsed.findings.push(
                    Finding::new(
                        FindingId::CertUnparseable,
                        Severity::Crit,
                        format!("Certificate #{i} of the chain cannot be parsed"),
                    )
                    .with_detail(e.to_string()),
                );
                parsed.entries.push(ChainEntry::Unparseable(UnparseableCertificate {
                    error: e.to_string(),
                    fingerprints: fingerprints(der),
                }));
            }
        }
    }
    parsed
}

fn fingerprints(der: &[u8]) -> Fingerprints {
    Fingerprints {
        sha256: fingerprint(&digest::SHA256, der),
        sha1: fingerprint(&digest::SHA1_FOR_LEGACY_USE_ONLY, der),
    }
}

fn datetime(timestamp: i64) -> Result<OffsetDateTime, ParseError> {
    OffsetDateTime::from_unix_timestamp(timestamp).map_err(|e| ParseError(format!("validity: {e}")))
}

/// Colon-separated uppercase hex digest of `data`.
fn fingerprint(algorithm: &'static digest::Algorithm, data: &[u8]) -> String {
    hex(digest::digest(algorithm, data).as_ref())
}

/// Subject and authority key identifiers of a certificate.
pub(crate) struct KeyIds<'a> {
    pub(crate) subject: Option<&'a [u8]>,
    pub(crate) authority: Option<&'a [u8]>,
}

impl<'a> KeyIds<'a> {
    pub(crate) fn of(x509: &'a X509Certificate<'a>) -> Self {
        let mut ids = KeyIds { subject: None, authority: None };
        for ext in x509.extensions() {
            match ext.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(id) => ids.subject = Some(id.0),
                ParsedExtension::AuthorityKeyIdentifier(aki) => {
                    ids.authority = aki.key_identifier.as_ref().map(|id| id.0);
                }
                _ => {}
            }
        }
        ids
    }
}

/// Colon-separated uppercase hex (`AB:CD:…`).
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (i, byte) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        let _ = write!(out, "{byte:02X}");
    }
    out
}

fn alt_name(name: &GeneralName<'_>) -> AltName {
    match name {
        GeneralName::DNSName(dns) => AltName::Dns((*dns).to_owned()),
        GeneralName::IPAddress(bytes) => match ip_address(bytes) {
            Some(ip) => AltName::Ip(ip),
            None => AltName::Other(format!("IP:invalid ({} bytes)", bytes.len())),
        },
        GeneralName::RFC822Name(email) => AltName::Email((*email).to_owned()),
        GeneralName::URI(uri) => AltName::Uri((*uri).to_owned()),
        other => AltName::Other(other.to_string()),
    }
}

fn ip_address(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => <[u8; 4]>::try_from(bytes).ok().map(IpAddr::from),
        16 => <[u8; 16]>::try_from(bytes).ok().map(IpAddr::from),
        _ => None,
    }
}

fn public_key(spki: &SubjectPublicKeyInfo<'_>) -> PublicKey {
    let (algorithm, fixed_bits) = key_algorithm(&spki.algorithm.algorithm);
    let curve = (algorithm == "EC")
        .then(|| spki.algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok()))
        .flatten()
        .map(|curve| curve_name(&curve));
    // x509-parser derives EC sizes from the point length (P-521 → 528), so known curves win.
    let curve_bits = curve.as_ref().and_then(|(_, bits)| *bits);
    let parsed_bits = spki.parsed().ok().map(|key| key.key_size()).filter(|&bits| bits > 0);
    let bits = fixed_bits.or(curve_bits).or_else(|| parsed_bits.and_then(|bits| u32::try_from(bits).ok()));
    PublicKey { algorithm, bits, curve: curve.map(|(name, _)| name) }
}

/// Key algorithm name and, where `x509-parser` cannot tell, the fixed key size.
fn key_algorithm(oid: &Oid<'_>) -> (String, Option<u32>) {
    const KNOWN: [(Oid<'static>, &str, Option<u32>); 6] = [
        (oid_registry::OID_PKCS1_RSAENCRYPTION, "RSA", None),
        (oid_registry::OID_PKCS1_RSASSAPSS, "RSASSA-PSS", None),
        (oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY, "EC", None),
        (oid_registry::OID_SIG_ED25519, "Ed25519", Some(256)),
        (oid_registry::OID_SIG_ED448, "Ed448", Some(456)),
        (oid_registry::OID_KEY_TYPE_DSA, "DSA", None),
    ];
    KNOWN
        .iter()
        .find(|(known, ..)| known == oid)
        .map_or_else(|| (oid.to_id_string(), None), |(_, name, bits)| ((*name).to_owned(), *bits))
}

/// Curve name and its size in bits if known.
fn curve_name(oid: &Oid<'_>) -> (String, Option<u32>) {
    let (name, bits) = match oid.to_id_string().as_str() {
        "1.2.840.10045.3.1.7" => ("secp256r1", 256),
        "1.3.132.0.34" => ("secp384r1", 384),
        "1.3.132.0.35" => ("secp521r1", 521),
        "1.3.132.0.10" => ("secp256k1", 256),
        "1.2.840.10045.3.1.1" => ("secp192r1", 192),
        "1.3.132.0.33" => ("secp224r1", 224),
        "1.3.36.3.3.2.8.1.1.7" => ("brainpoolP256r1", 256),
        "1.3.36.3.3.2.8.1.1.11" => ("brainpoolP384r1", 384),
        "1.3.36.3.3.2.8.1.1.13" => ("brainpoolP512r1", 512),
        _ => return (oid_name(oid), None),
    };
    (name.to_owned(), Some(bits))
}

/// `ecdsa-with-SHA1` (RFC 5758), missing in the OID registry.
pub(crate) const OID_SIG_ECDSA_WITH_SHA1: Oid<'static> = x509_parser::der_parser::oid!(1.2.840.10045.4.1);

/// Short name from the OID registry (e.g. `sha256WithRSAEncryption`), dotted OID if unknown.
pub(crate) fn oid_name(oid: &Oid<'_>) -> String {
    static REGISTRY: LazyLock<OidRegistry<'static>> =
        LazyLock::new(|| OidRegistry::default().with_crypto().with_x962().with_x509());
    // Not in the registry's crypto set.
    if *oid == oid_registry::OID_SIG_ED25519 {
        return "Ed25519".to_owned();
    }
    if *oid == oid_registry::OID_SIG_ED448 {
        return "Ed448".to_owned();
    }
    if *oid == OID_SIG_ECDSA_WITH_SHA1 {
        return "ecdsa-with-SHA1".to_owned();
    }
    REGISTRY.get(oid).map_or_else(|| oid.to_id_string(), |entry| entry.sn().to_owned())
}

/// Placeholder entry for rule tests.
#[cfg(test)]
pub(crate) fn unparseable() -> ChainEntry {
    ChainEntry::Unparseable(UnparseableCertificate {
        error: "junk".into(),
        fingerprints: fingerprints(b"junk"),
    })
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, DnType, KeyPair, SanType, SerialNumber, SignatureAlgorithm};
    use tls_check_model::{AltName, Severity};

    use super::*;

    fn generate(alg: &'static SignatureAlgorithm, edit: impl FnOnce(&mut CertificateParams)) -> Vec<u8> {
        let key = KeyPair::generate_for(alg).unwrap();
        let mut params = CertificateParams::new(vec!["example.com".to_owned()]).unwrap();
        edit(&mut params);
        params.self_signed(&key).unwrap().der().to_vec()
    }

    #[test]
    fn formats_der_names() {
        let der = generate(&rcgen::PKCS_ECDSA_P256_SHA256, |p| {
            p.distinguished_name = rcgen::DistinguishedName::new();
            p.distinguished_name.push(DnType::OrganizationName, "Test Org");
            p.distinguished_name.push(DnType::CommonName, "Test Root");
        });
        let (_, x509) = X509Certificate::from_der(&der).unwrap();
        let name = x509.subject().as_raw();
        assert_eq!(format_name(name), "O=Test Org, CN=Test Root");
        assert_eq!(format_name(name), parse(&der).unwrap().subject);
        assert_eq!(format_name(&[0x01, 0xab]), "0x01ab");
        let trailing = [name, &[0x00][..]].concat();
        assert!(format_name(&trailing).starts_with("0x30"));
    }

    fn ec_p256() -> Vec<u8> {
        generate(&rcgen::PKCS_ECDSA_P256_SHA256, |_| {})
    }

    #[test]
    fn names_serial_and_validity() {
        let der = generate(&rcgen::PKCS_ECDSA_P256_SHA256, |p| {
            p.distinguished_name = rcgen::DistinguishedName::new();
            p.distinguished_name.push(DnType::CommonName, "example.com");
            p.distinguished_name.push(DnType::OrganizationName, "Example Org");
            p.serial_number = Some(SerialNumber::from_slice(&[0x04, 0xa3, 0xff]));
            p.not_before = rcgen::date_time_ymd(2026, 1, 1);
            p.not_after = rcgen::date_time_ymd(2026, 4, 1);
            p.subject_alt_names = vec![
                SanType::DnsName("example.com".try_into().unwrap()),
                SanType::DnsName("*.example.com".try_into().unwrap()),
                SanType::IpAddress("192.0.2.1".parse().unwrap()),
                SanType::IpAddress("2001:db8::1".parse().unwrap()),
                SanType::Rfc822Name("admin@example.com".try_into().unwrap()),
                SanType::URI("https://example.com/".try_into().unwrap()),
            ];
        });

        let cert = parse(&der).unwrap();

        assert_eq!(cert.subject, "CN=example.com, O=Example Org");
        // self-signed: issuer = subject
        assert_eq!(cert.issuer, cert.subject);
        assert!(cert.self_signed);
        assert_eq!(cert.serial, "04:a3:ff");
        assert_eq!(
            cert.subject_alt_names,
            [
                AltName::Dns("example.com".into()),
                AltName::Dns("*.example.com".into()),
                AltName::Ip("192.0.2.1".parse().unwrap()),
                AltName::Ip("2001:db8::1".parse().unwrap()),
                AltName::Email("admin@example.com".into()),
                AltName::Uri("https://example.com/".into()),
            ]
        );
        assert_eq!(cert.validity.not_before, rcgen::date_time_ymd(2026, 1, 1));
        assert_eq!(cert.validity.not_after, rcgen::date_time_ymd(2026, 4, 1));
    }

    #[test]
    fn issued_certificate_is_not_self_signed() {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.distinguished_name.push(DnType::CommonName, "Example CA");
        let ca = rcgen::Issuer::new(ca_params, ca_key);
        let leaf = CertificateParams::new(vec!["example.com".to_owned()])
            .unwrap()
            .signed_by(&KeyPair::generate().unwrap(), &ca)
            .unwrap();
        let cert = parse(leaf.der()).unwrap();
        assert_eq!(cert.issuer, "CN=Example CA");
        assert!(!cert.self_signed);
    }

    #[test]
    fn key_identifiers_as_colon_separated_hex() {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.distinguished_name.push(DnType::CommonName, "Example CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_identifier_method = rcgen::KeyIdMethod::PreSpecified(vec![0x9f, 0x2b, 0x05]);
        let ca_der = ca_params.self_signed(&ca_key).unwrap().der().to_vec();
        let ca = rcgen::Issuer::new(ca_params, ca_key);
        let mut leaf_params = CertificateParams::new(vec!["example.com".to_owned()]).unwrap();
        leaf_params.use_authority_key_identifier_extension = true;
        let leaf = leaf_params.signed_by(&KeyPair::generate().unwrap(), &ca).unwrap();

        let ca = parse(&ca_der).unwrap();
        assert_eq!(ca.subject_key_id.as_deref(), Some("9F:2B:05"));
        let leaf = parse(leaf.der()).unwrap();
        assert_eq!(leaf.authority_key_id.as_deref(), Some("9F:2B:05"));

        // rcgen adds no AKI unless asked to; a self-signed certificate without one has `None`.
        let plain = parse(&generate(&rcgen::PKCS_ECDSA_P256_SHA256, |_| {})).unwrap();
        assert_eq!(plain.authority_key_id, None);
    }

    #[test]
    fn no_san_extension() {
        let der = generate(&rcgen::PKCS_ECDSA_P256_SHA256, |p| p.subject_alt_names.clear());
        assert_eq!(parse(&der).unwrap().subject_alt_names, []);
    }

    #[test]
    fn ec_keys_and_signatures() {
        let p256 = parse(&ec_p256()).unwrap();
        assert_eq!(p256.public_key.to_string(), "EC secp256r1 (256 bit)");
        assert_eq!(p256.signature_algorithm, "ecdsa-with-SHA256");

        let p384 = parse(&generate(&rcgen::PKCS_ECDSA_P384_SHA384, |_| {})).unwrap();
        assert_eq!(p384.public_key.to_string(), "EC secp384r1 (384 bit)");
        assert_eq!(p384.signature_algorithm, "ecdsa-with-SHA384");
    }

    #[test]
    fn ed25519_key() {
        let cert = parse(&generate(&rcgen::PKCS_ED25519, |_| {})).unwrap();
        assert_eq!(cert.public_key.to_string(), "Ed25519 (256 bit)");
        assert_eq!(cert.signature_algorithm, "Ed25519");
    }

    #[test]
    fn rsa_key() {
        let cert = parse(&generate(&rcgen::PKCS_RSA_SHA256, |_| {})).unwrap();
        assert_eq!(cert.public_key.to_string(), "RSA (2048 bit)");
        assert_eq!(cert.signature_algorithm, "sha256WithRSAEncryption");
    }

    #[test]
    fn fingerprints_are_colon_separated_uppercase_hex() {
        let der = ec_p256();
        let cert = parse(&der).unwrap();
        assert_eq!(cert.fingerprints.sha256.len(), 32 * 3 - 1);
        assert_eq!(cert.fingerprints.sha1.len(), 20 * 3 - 1);
        assert!(
            cert.fingerprints
                .sha256
                .chars()
                .all(|c| c == ':' || c.is_ascii_digit() || c.is_ascii_uppercase()),
            "{}",
            cert.fingerprints.sha256
        );
        assert_ne!(parse(&ec_p256()).unwrap().fingerprints, cert.fingerprints);
    }

    #[test]
    fn p521_key() {
        let cert = parse(&generate(&rcgen::PKCS_ECDSA_P521_SHA512, |_| {})).unwrap();
        assert_eq!(cert.public_key.to_string(), "EC secp521r1 (521 bit)");
        assert_eq!(cert.signature_algorithm, "ecdsa-with-SHA512");
    }

    #[test]
    fn key_algorithm_names() {
        let names: Vec<_> = [
            oid_registry::OID_PKCS1_RSASSAPSS,
            oid_registry::OID_SIG_ED448,
            oid_registry::OID_KEY_TYPE_DSA,
            Oid::from(&[1, 2, 3, 4]).unwrap(),
        ]
        .iter()
        .map(key_algorithm)
        .collect();
        assert_eq!(
            names,
            [
                ("RSASSA-PSS".to_owned(), None),
                ("Ed448".to_owned(), Some(456)),
                ("DSA".to_owned(), None),
                ("1.2.3.4".to_owned(), None),
            ]
        );
    }

    #[test]
    fn curve_and_oid_names() {
        let secp256k1 = Oid::from(&[1, 3, 132, 0, 10]).unwrap();
        assert_eq!(curve_name(&secp256k1), ("secp256k1".to_owned(), Some(256)));
        let small_and_brainpool = [
            (Oid::from(&[1, 2, 840, 10045, 3, 1, 1]).unwrap(), "secp192r1", 192),
            (Oid::from(&[1, 3, 132, 0, 33]).unwrap(), "secp224r1", 224),
            (Oid::from(&[1, 3, 36, 3, 3, 2, 8, 1, 1, 7]).unwrap(), "brainpoolP256r1", 256),
            (Oid::from(&[1, 3, 36, 3, 3, 2, 8, 1, 1, 11]).unwrap(), "brainpoolP384r1", 384),
            (Oid::from(&[1, 3, 36, 3, 3, 2, 8, 1, 1, 13]).unwrap(), "brainpoolP512r1", 512),
        ];
        for (oid, name, bits) in small_and_brainpool {
            assert_eq!(curve_name(&oid), (name.to_owned(), Some(bits)));
        }
        let unknown = Oid::from(&[1, 2, 3, 4]).unwrap();
        assert_eq!(curve_name(&unknown), ("1.2.3.4".to_owned(), None));
        assert_eq!(oid_name(&oid_registry::OID_SIG_ED448), "Ed448");
    }

    #[test]
    fn unusual_alt_names() {
        assert_eq!(
            alt_name(&GeneralName::IPAddress(&[1, 2, 3])),
            AltName::Other("IP:invalid (3 bytes)".into())
        );
        let registered = alt_name(&GeneralName::RegisteredID(Oid::from(&[1, 2, 3]).unwrap()));
        assert!(matches!(&registered, AltName::Other(text) if text.contains("1.2.3")), "{registered:?}");
    }

    #[test]
    fn hex_digest_known_answers() {
        assert_eq!(
            super::fingerprint(&aws_lc_rs::digest::SHA256, b"abc"),
            "BA:78:16:BF:8F:01:CF:EA:41:41:40:DE:5D:AE:22:23:B0:03:61:A3:96:17:7A:9C:B4:10:FF:61:F2:00:15:AD"
        );
        assert_eq!(
            super::fingerprint(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, b"abc"),
            "A9:99:3E:36:47:06:81:6A:BA:3E:25:71:78:50:C2:6C:9C:D0:D8:9D"
        );
    }

    #[test]
    fn garbage_and_trailing_data_are_rejected() {
        assert!(parse(b"not a certificate").is_err());
        let mut der = ec_p256();
        der.push(0);
        assert_eq!(parse(&der).unwrap_err().to_string(), "1 byte(s) of trailing data after the certificate");
    }

    #[test]
    fn chain_keeps_order_and_reports_unparseable_entries() {
        let leaf = generate(&rcgen::PKCS_ECDSA_P256_SHA256, |p| {
            p.serial_number = Some(SerialNumber::from_slice(&[1]));
        });
        let ca = generate(&rcgen::PKCS_ECDSA_P256_SHA256, |p| {
            p.serial_number = Some(SerialNumber::from_slice(&[2]));
        });
        let chain = [leaf, b"junk".to_vec(), ca];

        let parsed = parse_chain(&chain);

        let serials: Vec<_> = parsed.certificates().map(|(i, c)| (i, c.serial.as_str())).collect();
        assert_eq!(serials, [(0, "01"), (2, "02")]);
        assert_eq!(parsed.entries.len(), 3);
        let ChainEntry::Unparseable(placeholder) = &parsed.entries[1] else {
            panic!("expected a placeholder, got {:?}", parsed.entries[1]);
        };
        assert_eq!(placeholder.fingerprints.sha256, super::fingerprint(&aws_lc_rs::digest::SHA256, b"junk"));
        assert_eq!(parsed.findings.len(), 1);
        let finding = &parsed.findings[0];
        assert_eq!(finding.id, "cert.unparseable");
        assert_eq!(finding.severity, Severity::Crit);
        assert_eq!(finding.title, "Certificate #1 of the chain cannot be parsed");
        assert_eq!(finding.detail.as_deref(), Some(placeholder.error.as_str()));
        assert_eq!(parsed.leaf().map(|c| c.serial.as_str()), Some("01"));
    }

    #[test]
    fn no_leaf_when_the_first_certificate_is_unparseable() {
        let parsed = parse_chain(&[b"junk".to_vec(), ec_p256()]);
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.certificates().map(|(i, _)| i).collect::<Vec<_>>(), [1]);
        assert_eq!(parsed.leaf(), None);
        assert_eq!(parse_chain::<Vec<u8>>(&[]).leaf(), None);
    }

    #[test]
    fn clean_chain_has_no_findings() {
        let parsed = parse_chain(&[ec_p256()]);
        assert_eq!(parsed.certificates().count(), 1);
        assert_eq!(parsed.findings, []);
    }
}

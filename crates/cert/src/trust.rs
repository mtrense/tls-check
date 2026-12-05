//! Trust validation of the chain as sent against the operating system's trust store, the bundled Mozilla
//! roots, or the roots from `--ca-file`.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, TrustAnchor, UnixTime};
use time::OffsetDateTime;
use tls_check_model::{Finding, FindingId, Severity, TrustResult, TrustStoreKind};
use webpki::{EndEntityCert, KeyUsage};
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;
use x509_parser::x509::X509Name;

use crate::structure::{chain_top, is_self_signed};

/// Trust anchors of one [`TrustStoreKind`].
#[derive(Debug, Clone)]
pub struct TrustStore {
    kind: TrustStoreKind,
    anchors: Vec<TrustAnchor<'static>>,
}

/// A trust store could not be loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustStoreError {
    /// `--ca-file` could not be read or is no valid PEM.
    File { path: PathBuf, reason: String },
    /// `--ca-file` contains no certificate.
    NoCertificates { path: PathBuf },
    /// A certificate in `--ca-file` (numbered from 1) cannot be used as a trust anchor.
    InvalidCertificate { path: PathBuf, number: usize, reason: String },
    /// The operating system's trust store yielded no usable root.
    System(String),
}

impl fmt::Display for TrustStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TrustStoreError::File { path, reason } => write!(f, "--ca-file {}: {reason}", path.display()),
            TrustStoreError::NoCertificates { path } => {
                write!(f, "--ca-file {}: no certificates found", path.display())
            }
            TrustStoreError::InvalidCertificate { path, number, reason } => write!(
                f,
                "--ca-file {}: certificate {number} cannot be used as a trust anchor ({reason})",
                path.display()
            ),
            TrustStoreError::System(reason) => write!(f, "system trust store: {reason}"),
        }
    }
}

impl std::error::Error for TrustStoreError {}

impl TrustStore {
    /// Store of `kind` with `certificates` as anchors.
    ///
    /// # Errors
    ///
    /// The index of the first certificate that cannot be used as a trust anchor, and why.
    pub fn new(
        kind: TrustStoreKind,
        certificates: &[CertificateDer<'_>],
    ) -> Result<TrustStore, (usize, webpki::Error)> {
        let anchors = certificates
            .iter()
            .enumerate()
            .map(|(i, cert)| webpki::anchor_from_trusted_cert(cert).map(|a| a.to_owned()).map_err(|e| (i, e)))
            .collect::<Result<_, _>>()?;
        Ok(TrustStore { kind, anchors })
    }

    /// The bundled Mozilla root set (`webpki-roots`).
    pub fn mozilla() -> TrustStore {
        TrustStore { kind: TrustStoreKind::Mozilla, anchors: webpki_roots::TLS_SERVER_ROOTS.to_vec() }
    }

    /// The operating system's trust store (`rustls-native-certs`, honors `SSL_CERT_FILE`/`SSL_CERT_DIR`);
    /// certificates that cannot be used as anchors are skipped.
    ///
    /// # Errors
    ///
    /// [`TrustStoreError::System`] if no usable root was found.
    pub fn system() -> Result<TrustStore, TrustStoreError> {
        let loaded = rustls_native_certs::load_native_certs();
        let anchors: Vec<_> = loaded
            .certs
            .iter()
            .filter_map(|cert| webpki::anchor_from_trusted_cert(cert).ok().map(|a| a.to_owned()))
            .collect();
        if anchors.is_empty() {
            let errors: Vec<String> = loaded.errors.iter().map(ToString::to_string).collect();
            let reason =
                if errors.is_empty() { "no root certificates found".to_owned() } else { errors.join("; ") };
            return Err(TrustStoreError::System(reason));
        }
        Ok(TrustStore { kind: TrustStoreKind::System, anchors })
    }

    /// The certificates of a PEM file (`--ca-file`) as a [`TrustStoreKind::Custom`] store.
    ///
    /// # Errors
    ///
    /// [`TrustStoreError`] if the file cannot be read, holds no certificate or an unusable one.
    pub fn from_pem_file(path: &Path) -> Result<TrustStore, TrustStoreError> {
        let file_error = |reason: String| TrustStoreError::File { path: path.to_owned(), reason };
        let certificates = CertificateDer::pem_file_iter(path)
            .map_err(|e| file_error(pem_reason(e)))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| file_error(pem_reason(e)))?;
        if certificates.is_empty() {
            return Err(TrustStoreError::NoCertificates { path: path.to_owned() });
        }
        TrustStore::new(TrustStoreKind::Custom, &certificates).map_err(|(i, e)| {
            TrustStoreError::InvalidCertificate { path: path.to_owned(), number: i + 1, reason: reason(&e) }
        })
    }

    pub fn kind(&self) -> TrustStoreKind {
        self.kind
    }

    /// Number of trust anchors.
    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }
}

fn pem_reason(e: rustls_pki_types::pem::Error) -> String {
    match e {
        rustls_pki_types::pem::Error::Io(e) => e.to_string(),
        other => format!("invalid PEM ({other:?})"),
    }
}

/// The stores a run validates against, plus findings about loading them.
#[derive(Debug, Clone)]
pub struct TrustStores {
    pub stores: Vec<TrustStore>,
    /// `cert.system_store_unavailable` (`INFO`) if the system store could not be used.
    pub findings: Vec<Finding>,
}

impl TrustStores {
    /// With `ca_file`: only its roots. Otherwise the system store and the Mozilla roots, in this order; if
    /// the system store is unusable, only the Mozilla roots plus a `cert.system_store_unavailable` finding.
    ///
    /// # Errors
    ///
    /// [`TrustStoreError`] if `ca_file` cannot be used.
    pub fn load(ca_file: Option<&Path>) -> Result<TrustStores, TrustStoreError> {
        TrustStores::load_with(ca_file, TrustStore::system)
    }

    fn load_with(
        ca_file: Option<&Path>,
        system: impl FnOnce() -> Result<TrustStore, TrustStoreError>,
    ) -> Result<TrustStores, TrustStoreError> {
        if let Some(path) = ca_file {
            return Ok(TrustStores { stores: vec![TrustStore::from_pem_file(path)?], findings: Vec::new() });
        }
        Ok(match system() {
            Ok(store) => TrustStores { stores: vec![store, TrustStore::mozilla()], findings: Vec::new() },
            Err(e) => TrustStores {
                stores: vec![TrustStore::mozilla()],
                findings: vec![
                    Finding::new(
                        FindingId::CertSystemStoreUnavailable,
                        Severity::Info,
                        "System trust store unavailable, only the Mozilla roots were used",
                    )
                    .with_detail(e.to_string()),
                ],
            },
        })
    }
}

/// Validation results per store plus the resulting findings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustCheck {
    /// One result per store, in store order; empty if the leaf could not be parsed.
    pub results: Vec<TrustResult>,
    pub findings: Vec<Finding>,
}

impl TrustCheck {
    /// Whether any store trusts the chain.
    pub fn trusted(&self) -> bool {
        self.results.iter().any(|r| r.trusted)
    }
}

/// Validates the chain as sent (DER, leaf first) against each store for TLS server authentication.
///
/// Path building (`rustls-webpki`) uses the certificates sent after the leaf as intermediates in any order
/// and verifies signatures, validity, basic and name constraints and the extended key usage, but not the
/// hostname (see [`check_hostname`](crate::check_hostname)) or revocation. The validity is checked at `now`
/// clamped into the leaf's validity period, so an expired or not yet valid leaf (reported by
/// [`check_expiry`](crate::check_expiry)) does not make the chain untrusted as well.
///
/// Findings:
///
/// - `cert.trust_mismatch` (`WARN`): trusted by some stores but not by others;
/// - `cert.chain_incomplete` (`CRIT`): no store trusts the chain, and the topmost certificate reached from
///   the leaf is not self-signed and its issuer is no anchor of any store: the server does not send a
///   required intermediate (or the CA is unknown);
/// - `cert.untrusted` (`CRIT`): no store trusts the chain for any other reason.
///
/// No finding is added if the chain is untrusted only because the leaf is self-signed (`cert.self_signed`)
/// or because a certificate sent after the leaf is out of its validity period
/// (see [`check_chain_validity`](crate::check_chain_validity)). Nothing is checked if the leaf cannot be
/// parsed or no store is given.
pub fn check_trust<C: AsRef<[u8]>>(chain: &[C], stores: &[TrustStore], now: OffsetDateTime) -> TrustCheck {
    let mut check = TrustCheck { results: Vec::new(), findings: Vec::new() };
    let Some(leaf_der) = chain.first().map(|der| CertificateDer::from(der.as_ref())) else {
        return check;
    };
    let Ok((_, leaf_x509)) = X509Certificate::from_der(leaf_der.as_ref()) else {
        return check;
    };
    let Ok(leaf) = EndEntityCert::try_from(&leaf_der) else {
        return check;
    };
    let validity = leaf_x509.validity();
    let time = unix_time(now.min(validity.not_after.to_datetime()).max(validity.not_before.to_datetime()));
    let intermediates: Vec<CertificateDer<'_>> =
        chain.iter().skip(1).map(|der| CertificateDer::from(der.as_ref())).collect();

    let mut errors = Vec::new();
    for store in stores {
        let verified = leaf.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &store.anchors,
            &intermediates,
            time,
            KeyUsage::server_auth(),
            None,
            None,
        );
        check.results.push(match verified {
            Ok(path) => TrustResult {
                store: store.kind,
                trusted: true,
                anchor: Some(name_text(path.anchor().subject.as_ref())),
                error: None,
            },
            Err(e) => {
                let result =
                    TrustResult { store: store.kind, trusted: false, anchor: None, error: Some(reason(&e)) };
                errors.push(e);
                result
            }
        });
    }
    if check.results.is_empty() {
        return check;
    }

    if check.trusted() {
        if !errors.is_empty() {
            check.findings.push(mismatch(&check.results));
        }
        return check;
    }
    let only_validity = errors
        .iter()
        .all(|e| matches!(e, webpki::Error::CertExpired { .. } | webpki::Error::CertNotValidYet { .. }));
    if is_self_signed(&leaf_x509) || only_validity {
        return check;
    }
    let reasons: Vec<String> =
        check.results.iter().map(|r| format!("{}: {}", r.store, r.error.as_deref().unwrap_or("-"))).collect();
    let top = chain_top(chain);
    let unknown_issuer = errors.iter().all(|e| matches!(e, webpki::Error::UnknownIssuer));
    match top {
        Some(top) if unknown_issuer && !top.self_signed && !is_anchor_subject(&top.issuer_der, stores) => {
            check.findings.push(
                Finding::new(FindingId::CertChainIncomplete, Severity::Crit, "Issuer certificate missing from the chain")
                    .with_detail(format!(
                        "{} is issued by {}, which is neither sent by the server nor a trusted root; the server \
                         probably does not send an intermediate certificate (clients that do not fetch it via \
                         AIA fail), or the chain is issued by an unknown CA",
                        top.subject, top.issuer
                    )),
            );
        }
        top => {
            let mut detail = String::new();
            if let Some(top) = top.filter(|top| unknown_issuer && top.self_signed) {
                detail = format!("Chain ends in the root {}, which is not trusted; ", top.subject);
            }
            detail.push_str(&reasons.join("; "));
            check.findings.push(
                Finding::new(FindingId::CertUntrusted, Severity::Crit, "Certificate chain is not trusted")
                    .with_detail(detail),
            );
        }
    }
    check
}

/// A certificate downloaded to complete the chain (Authority Information Access, see
/// [`MissingIssuer`](crate::MissingIssuer)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetched {
    /// Where it was downloaded from.
    pub url: String,
    pub certificate: CertificateDer<'static>,
}

/// Validates `chain` (as sent) completed with the `fetched` certificates, like [`check_trust`]; `None` if no
/// store trusts it even so.
///
/// If trusted, the findings are those of the completed chain (e.g. `cert.trust_mismatch`) preceded by
/// `cert.chain_incomplete` as `WARN`: clients that complete chains via AIA (browsers) succeed, others fail.
pub fn check_trust_completed<C: AsRef<[u8]>>(
    chain: &[C],
    fetched: &[Fetched],
    stores: &[TrustStore],
    now: OffsetDateTime,
) -> Option<TrustCheck> {
    let completed: Vec<&[u8]> =
        chain.iter().map(AsRef::as_ref).chain(fetched.iter().map(|f| f.certificate.as_ref())).collect();
    let mut check = check_trust(&completed, stores, now);
    if fetched.is_empty() || !check.trusted() {
        return None;
    }
    let top = chain_top(chain)?;
    let list: Vec<String> = fetched
        .iter()
        .map(|f| {
            let subject = X509Certificate::from_der(f.certificate.as_ref())
                .map_or_else(|_| "?".to_owned(), |(_, c)| c.subject().to_string());
            format!("{subject} ({})", f.url)
        })
        .collect();
    check.findings.insert(
        0,
        Finding::new(
            FindingId::CertChainIncomplete,
            Severity::Warn,
            "Issuer certificate missing from the chain (completed via AIA)",
        )
        .with_detail(format!(
            "{} is issued by {}, which the server does not send; fetched via AIA: {}; clients that do not \
             fetch missing intermediates (many non-browser clients) fail",
            top.subject,
            top.issuer,
            list.join(", ")
        )),
    );
    Some(check)
}

/// `cert.trust_mismatch` for results where some, but not all, stores trust the chain.
fn mismatch(results: &[TrustResult]) -> Finding {
    let list = |trusted: bool| -> String {
        let stores: Vec<String> =
            results.iter().filter(|r| r.trusted == trusted).map(|r| format!("the {}", r.store)).collect();
        stores.join(" and ")
    };
    let reasons: Vec<String> = results
        .iter()
        .filter(|r| !r.trusted)
        .map(|r| format!("{}: {}", r.store, r.error.as_deref().unwrap_or("-")))
        .collect();
    Finding::new(
        FindingId::CertTrustMismatch,
        Severity::Warn,
        format!("Trusted by {} but not by {}", list(true), list(false)),
    )
    .with_detail(format!("{}; clients using the other store reject the certificate", reasons.join("; ")))
}

/// Downgrades `cert.self_signed` to `INFO` when the self-signed leaf is trusted (installed as a trust
/// anchor, e.g. via `--ca-file`).
pub fn relax_self_signed(findings: &mut [Finding], trust: &TrustCheck) {
    if !trust.trusted() {
        return;
    }
    let stores: Vec<String> =
        trust.results.iter().filter(|r| r.trusted).map(|r| r.store.to_string()).collect();
    for finding in findings.iter_mut().filter(|f| f.id == "cert.self_signed") {
        finding.severity = Severity::Info;
        "Leaf certificate is self-signed (trusted as an anchor)".clone_into(&mut finding.title);
        finding.detail = Some(format!("Trusted by: {}", stores.join(", ")));
    }
}

fn unix_time(t: OffsetDateTime) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(u64::try_from(t.unix_timestamp()).unwrap_or(0)))
}

/// Whether `name` (DER `Name`, including the outer `SEQUENCE`) is the subject of an anchor of any store.
fn is_anchor_subject(name: &[u8], stores: &[TrustStore]) -> bool {
    let content = der_content(name);
    stores.iter().flat_map(|s| &s.anchors).any(|anchor| anchor.subject.as_ref() == content)
}

/// The contents of a DER TLV (without tag and length).
fn der_content(tlv: &[u8]) -> &[u8] {
    let Some(&first_length) = tlv.get(1) else {
        return &[];
    };
    let header = if first_length < 0x80 { 2 } else { 2 + usize::from(first_length & 0x7f) };
    tlv.get(header..).unwrap_or_default()
}

/// RFC 4514-style text of a DER `Name` given without its outer `SEQUENCE` (as in [`TrustAnchor`]).
fn name_text(content: &[u8]) -> String {
    let mut der = vec![0x30];
    match u8::try_from(content.len()) {
        Ok(len) if len < 0x80 => der.push(len),
        _ => {
            let len = content.len().to_be_bytes();
            let len = &len[len.iter().position(|&b| b != 0).unwrap_or(len.len() - 1)..];
            der.push(0x80 | u8::try_from(len.len()).unwrap_or(0));
            der.extend_from_slice(len);
        }
    }
    der.extend_from_slice(content);
    // Anchor subjects were parsed by webpki already; x509-parser is lenient, so this does not fail in practice.
    X509Name::from_der(&der).map_or_default(|(_, name)| name.to_string())
}

/// Human-readable reason for a validation failure.
fn reason(e: &webpki::Error) -> String {
    use webpki::Error as E;
    match e {
        E::UnknownIssuer => "no path to a trusted root".to_owned(),
        E::CertExpired { .. } => "a certificate in the chain has expired".to_owned(),
        E::CertNotValidYet { .. } => "a certificate in the chain is not yet valid".to_owned(),
        E::InvalidSignatureForPublicKey => "invalid signature in the chain".to_owned(),
        E::UnsupportedSignatureAlgorithmContext(_)
        | E::UnsupportedSignatureAlgorithmForPublicKeyContext(_) => {
            "unsupported signature algorithm or key size in the chain".to_owned()
        }
        E::RequiredEkuNotFoundContext(_) => {
            "not valid for TLS server authentication (extended key usage)".to_owned()
        }
        E::CaUsedAsEndEntity => "the leaf is a CA certificate".to_owned(),
        E::EndEntityUsedAsCa => "a non-CA certificate is used as an issuer".to_owned(),
        E::NameConstraintViolation => "name constraints violated".to_owned(),
        E::PathLenConstraintViolated => "path length constraint violated".to_owned(),
        other => format!("{other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;
    use tls_check_testkit as testkit;

    use super::*;

    const NOW: OffsetDateTime = datetime!(2026-12-04 12:00 UTC);

    fn store(kind: TrustStoreKind, roots: &[&CertificateDer<'static>]) -> TrustStore {
        let roots: Vec<_> = roots.iter().map(|&r| r.clone()).collect();
        TrustStore::new(kind, &roots).unwrap()
    }

    /// System and Mozilla stores, both containing `roots`.
    fn both(roots: &[&CertificateDer<'static>]) -> Vec<TrustStore> {
        vec![store(TrustStoreKind::System, roots), store(TrustStoreKind::Mozilla, roots)]
    }

    fn ids(check: &TrustCheck) -> Vec<&str> {
        check.findings.iter().map(|f| f.id.as_str()).collect()
    }

    #[test]
    fn complete_chain_is_trusted_by_both() {
        let pki = testkit::Pki::new(&["example.com"]);

        let check = check_trust(&[&pki.leaf, &pki.intermediate], &both(&[&pki.root]), NOW);

        assert!(check.trusted());
        assert_eq!(check.findings, []);
        assert_eq!(
            check.results,
            [TrustStoreKind::System, TrustStoreKind::Mozilla].map(|store| TrustResult {
                store,
                trusted: true,
                anchor: Some("CN=Test Root".to_owned()),
                error: None,
            })
        );
    }

    #[test]
    fn order_and_sent_root_do_not_matter() {
        let pki = testkit::Pki::new(&["example.com"]);
        let check = check_trust(&[&pki.leaf, &pki.root, &pki.intermediate], &both(&[&pki.root]), NOW);
        assert!(check.trusted());
        assert_eq!(check.findings, []);
    }

    #[test]
    fn disagreement_between_stores_warns() {
        let pki = testkit::Pki::new(&["example.com"]);
        let stores = vec![store(TrustStoreKind::System, &[]), store(TrustStoreKind::Mozilla, &[&pki.root])];

        let check = check_trust(&[&pki.leaf, &pki.intermediate], &stores, NOW);

        assert!(check.trusted());
        assert_eq!(check.results[0].error.as_deref(), Some("no path to a trusted root"));
        assert_eq!(ids(&check), ["cert.trust_mismatch"]);
        let finding = &check.findings[0];
        assert_eq!(finding.severity, Severity::Warn);
        assert_eq!(finding.title, "Trusted by the Mozilla roots but not by the system store");
        assert_eq!(
            finding.detail.as_deref(),
            Some(
                "system store: no path to a trusted root; clients using the other store reject the certificate"
            )
        );
    }

    #[test]
    fn missing_intermediate_is_critical() {
        let pki = testkit::Pki::new(&["example.com"]);

        let check = check_trust(&[&pki.leaf], &both(&[&pki.root]), NOW);

        assert!(!check.trusted());
        assert_eq!(ids(&check), ["cert.chain_incomplete"]);
        let finding = &check.findings[0];
        assert_eq!(finding.severity, Severity::Crit);
        assert!(
            finding.detail.as_deref().unwrap().starts_with(
                "CN=rcgen self signed cert is issued by CN=Test Intermediate, which is neither sent by the server nor a \
                 trusted root"
            ),
            "{finding:?}"
        );
    }

    fn fetched(url: &str, cert: &CertificateDer<'static>) -> Fetched {
        Fetched { url: url.to_owned(), certificate: cert.clone() }
    }

    #[test]
    fn chain_completed_via_aia_is_trusted_with_a_warning() {
        let pki = testkit::Pki::new(&["example.com"]);
        let url = "http://ca.example.test/i.crt";

        let check =
            check_trust_completed(&[&pki.leaf], &[fetched(url, &pki.intermediate)], &both(&[&pki.root]), NOW)
                .unwrap();

        assert!(check.trusted());
        assert_eq!(check.results[0].anchor.as_deref(), Some("CN=Test Root"));
        assert_eq!(ids(&check), ["cert.chain_incomplete"]);
        let finding = &check.findings[0];
        assert_eq!(finding.severity, Severity::Warn);
        assert_eq!(finding.title, "Issuer certificate missing from the chain (completed via AIA)");
        assert_eq!(
            finding.detail.as_deref(),
            Some(
                "CN=rcgen self signed cert is issued by CN=Test Intermediate, which the server does not send; \
                 fetched via AIA: CN=Test Intermediate (http://ca.example.test/i.crt); clients that do not \
                 fetch missing intermediates (many non-browser clients) fail"
            )
        );
    }

    #[test]
    fn completed_chain_keeps_the_store_mismatch() {
        let pki = testkit::Pki::new(&["example.com"]);
        let stores = vec![store(TrustStoreKind::System, &[]), store(TrustStoreKind::Mozilla, &[&pki.root])];
        let check =
            check_trust_completed(&[&pki.leaf], &[fetched("http://x/", &pki.intermediate)], &stores, NOW)
                .unwrap();
        assert_eq!(ids(&check), ["cert.chain_incomplete", "cert.trust_mismatch"]);
    }

    #[test]
    fn chain_not_trusted_even_with_fetched_certificates_is_none() {
        let pki = testkit::Pki::new(&["example.com"]);
        let fetched = [fetched("http://x/i.crt", &pki.intermediate), fetched("http://x/r.crt", &pki.root)];
        assert_eq!(check_trust_completed(&[&pki.leaf], &fetched, &[TrustStore::mozilla()], NOW), None);
        assert_eq!(check_trust_completed(&[&pki.leaf], &[], &both(&[&pki.root]), NOW), None);
    }

    #[test]
    fn unknown_root_not_sent_counts_as_incomplete() {
        // Indistinguishable from a missing intermediate without AIA.
        let pki = testkit::Pki::new(&["example.com"]);
        let check = check_trust(&[&pki.leaf, &pki.intermediate], &[TrustStore::mozilla()], NOW);
        assert_eq!(ids(&check), ["cert.chain_incomplete"]);
        assert!(
            check.findings[0].detail.as_deref().unwrap().starts_with("CN=Test Intermediate is issued by")
        );
    }

    #[test]
    fn sent_unknown_root_is_untrusted() {
        let pki = testkit::Pki::new(&["example.com"]);

        let check = check_trust(&[&pki.leaf, &pki.intermediate, &pki.root], &[TrustStore::mozilla()], NOW);

        assert_eq!(ids(&check), ["cert.untrusted"]);
        assert_eq!(check.findings[0].severity, Severity::Crit);
        assert_eq!(
            check.findings[0].detail.as_deref(),
            Some(
                "Chain ends in the root CN=Test Root, which is not trusted; Mozilla roots: no path to a \
                 trusted root"
            )
        );
        assert_eq!(
            check.results,
            [TrustResult {
                store: TrustStoreKind::Mozilla,
                trusted: false,
                anchor: None,
                error: Some("no path to a trusted root".to_owned()),
            }]
        );
    }

    #[test]
    fn known_issuer_name_with_another_key_is_untrusted() {
        // Another test PKI's root has the same name, so the issuer is "known" but cannot verify.
        let pki = testkit::Pki::new(&["example.com"]);
        let other = testkit::Pki::new(&["example.com"]);

        let check = check_trust(&[&pki.leaf, &pki.intermediate], &both(&[&other.root]), NOW);

        assert_eq!(ids(&check), ["cert.untrusted"]);
        let detail = check.findings[0].detail.as_deref().unwrap();
        assert!(detail.starts_with("system store: "), "{detail}");
        assert!(detail.contains("; Mozilla roots: "), "{detail}");
    }

    #[test]
    fn self_signed_leaf_adds_no_trust_finding() {
        let identity = testkit::self_signed(&["example.com"]);
        let check = check_trust(&identity.chain, &both(&[]), NOW);
        assert!(!check.trusted());
        assert_eq!(check.results.len(), 2);
        assert_eq!(check.findings, []);
    }

    #[test]
    fn self_signed_leaf_installed_as_anchor_is_trusted_and_relaxed() {
        let identity = testkit::self_signed(&["example.com"]);
        let stores = [store(TrustStoreKind::Custom, &[&identity.chain[0]])];
        let check = check_trust(&identity.chain, &stores, NOW);
        assert!(check.trusted());
        assert_eq!(check.results[0].anchor.as_deref(), Some("CN=rcgen self signed cert"));

        let mut findings = crate::check_structure(&identity.chain);
        assert_eq!(findings[0].id, "cert.self_signed");
        relax_self_signed(&mut findings, &check);

        assert_eq!(findings[0].severity, Severity::Info);
        assert_eq!(findings[0].title, "Leaf certificate is self-signed (trusted as an anchor)");
        assert_eq!(findings[0].detail.as_deref(), Some("Trusted by: --ca-file"));
    }

    #[test]
    fn relax_self_signed_keeps_untrusted_leaf_critical() {
        let identity = testkit::self_signed(&["example.com"]);
        let check = check_trust(&identity.chain, &both(&[]), NOW);
        let mut findings = crate::check_structure(&identity.chain);
        relax_self_signed(&mut findings, &check);
        assert_eq!(findings[0].severity, Severity::Crit);
    }

    #[test]
    fn expired_leaf_is_validated_within_its_validity_period() {
        let identity = testkit::expired(&["example.com"]);
        let root = identity.root.clone().unwrap();
        let check = check_trust(&identity.chain, &both(&[&root]), NOW);
        assert!(check.trusted(), "{check:?}");
        assert_eq!(check.findings, []);
    }

    #[test]
    fn expired_intermediate_is_left_to_the_validity_rule() {
        let pki = testkit::Pki::expired_intermediate(&["example.com"]);

        let check = check_trust(&[&pki.leaf, &pki.intermediate], &both(&[&pki.root]), NOW);

        assert!(!check.trusted());
        assert_eq!(check.results[0].error.as_deref(), Some("a certificate in the chain has expired"));
        assert_eq!(check.findings, []);
    }

    #[test]
    fn nothing_is_checked_without_leaf_or_stores() {
        let pki = testkit::Pki::new(&["example.com"]);
        let empty: &[&[u8]] = &[];
        assert_eq!(check_trust(empty, &both(&[&pki.root]), NOW).results, []);
        assert_eq!(check_trust(&[b"junk".as_slice()], &both(&[&pki.root]), NOW).results, []);
        let none = check_trust(&[&pki.leaf], &[], NOW);
        assert_eq!((none.results.len(), none.findings.len()), (0, 0));
    }

    #[test]
    fn mozilla_store_is_populated() {
        let store = TrustStore::mozilla();
        assert_eq!(store.kind(), TrustStoreKind::Mozilla);
        assert!(store.len() > 100, "{}", store.len());
        assert!(!store.is_empty());
    }

    #[test]
    fn system_store_loads_or_explains() {
        // Depends on the machine (and fails inside some sandboxes); either outcome is well-formed.
        match TrustStore::system() {
            Ok(store) => {
                assert_eq!(store.kind(), TrustStoreKind::System);
                assert!(!store.is_empty());
            }
            Err(e) => assert!(e.to_string().starts_with("system trust store: "), "{e}"),
        }
    }

    #[test]
    fn invalid_anchor_is_rejected() {
        let junk = CertificateDer::from(b"junk".to_vec());
        let err = TrustStore::new(TrustStoreKind::Custom, &[junk]).unwrap_err();
        assert_eq!(err.0, 0);
    }

    #[test]
    fn ca_file_replaces_both_stores() {
        let pki = testkit::Pki::new(&["example.com"]);
        let path = testkit::temp_file("ca.pem", testkit::pem(&pki.root).as_bytes());

        let stores =
            TrustStores::load_with(Some(&path), || panic!("system store must not be loaded")).unwrap();

        assert_eq!(stores.findings, []);
        let kinds: Vec<_> = stores.stores.iter().map(TrustStore::kind).collect();
        assert_eq!(kinds, [TrustStoreKind::Custom]);
        assert_eq!(stores.stores[0].len(), 1);
        let check = check_trust(&[&pki.leaf, &pki.intermediate], &stores.stores, NOW);
        assert!(check.trusted());
    }

    #[test]
    fn ca_file_errors() {
        let missing = std::env::temp_dir().join("tls-check-does-not-exist.pem");
        let err = TrustStore::from_pem_file(&missing).unwrap_err();
        assert!(matches!(err, TrustStoreError::File { .. }), "{err:?}");
        assert!(err.to_string().starts_with(&format!("--ca-file {}: ", missing.display())), "{err}");

        let empty = testkit::temp_file("empty.pem", b"no certificates here\n");
        let err = TrustStore::from_pem_file(&empty).unwrap_err();
        assert_eq!(err.to_string(), format!("--ca-file {}: no certificates found", empty.display()));

        let junk = testkit::temp_file("junk.pem", testkit::pem(b"junk").as_bytes());
        let err = TrustStore::from_pem_file(&junk).unwrap_err();
        assert!(
            err.to_string().starts_with(&format!(
                "--ca-file {}: certificate 1 cannot be used as a trust anchor (",
                junk.display()
            )),
            "{err}"
        );

        let broken = testkit::temp_file(
            "broken.pem",
            b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
        );
        let err = TrustStore::from_pem_file(&broken).unwrap_err();
        assert!(err.to_string().contains("invalid PEM"), "{err}");
    }

    #[test]
    fn default_stores_are_system_then_mozilla() {
        let system = || TrustStore::new(TrustStoreKind::System, &[]).map_err(|_| unreachable!());
        let stores = TrustStores::load_with(None, system).unwrap();
        let kinds: Vec<_> = stores.stores.iter().map(TrustStore::kind).collect();
        assert_eq!(kinds, [TrustStoreKind::System, TrustStoreKind::Mozilla]);
        assert_eq!(stores.findings, []);
    }

    #[test]
    fn unavailable_system_store_is_reported() {
        let stores =
            TrustStores::load_with(None, || Err(TrustStoreError::System("no roots".to_owned()))).unwrap();
        let kinds: Vec<_> = stores.stores.iter().map(TrustStore::kind).collect();
        assert_eq!(kinds, [TrustStoreKind::Mozilla]);
        assert_eq!(stores.findings.len(), 1);
        assert_eq!(stores.findings[0].id, "cert.system_store_unavailable");
        assert_eq!(stores.findings[0].severity, Severity::Info);
        assert_eq!(stores.findings[0].detail.as_deref(), Some("system trust store: no roots"));
    }

    #[test]
    fn names_round_trip_through_der() {
        let pki = testkit::Pki::new(&["example.com"]);
        let (_, root) = X509Certificate::from_der(&pki.root).unwrap();
        let raw = root.subject().as_raw();
        assert_eq!(name_text(der_content(raw)), "CN=Test Root");
        // Long-form lengths.
        let long = format!("CN={}", "x".repeat(300));
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.distinguished_name.push(rcgen::DnType::CommonName, "x".repeat(300));
        let cert = params.self_signed(&rcgen::KeyPair::generate().unwrap()).unwrap();
        let (_, x509) = X509Certificate::from_der(cert.der()).unwrap();
        assert_eq!(name_text(der_content(x509.subject().as_raw())), long);
        assert_eq!(der_content(&[0x30]), b"");
    }

    #[test]
    fn reasons_are_readable() {
        use webpki::Error as E;
        let cases = [
            (E::InvalidSignatureForPublicKey, "invalid signature in the chain"),
            (E::CaUsedAsEndEntity, "the leaf is a CA certificate"),
            (E::EndEntityUsedAsCa, "a non-CA certificate is used as an issuer"),
            (E::NameConstraintViolation, "name constraints violated"),
            (E::PathLenConstraintViolated, "path length constraint violated"),
            (E::BadDer, "BadDer"),
        ];
        for (error, text) in cases {
            assert_eq!(reason(&error), text);
        }
        assert_eq!(
            reason(&E::CertNotValidYet { time: UnixTime::now(), not_before: UnixTime::now() }),
            "a certificate in the chain is not yet valid"
        );
    }
}

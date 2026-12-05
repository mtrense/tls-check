//! Completing a chain via Authority Information Access: the CA issuers URLs of a certificate and the
//! certificates downloaded from them (DER, PEM or a PKCS#7 "certs-only" bundle).

use std::fmt;

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::FromDer;

use crate::ocsp::{Reader, signed_by};
use crate::structure::chain_top;

/// The URIs of the certificate's CA issuers access descriptions (Authority Information Access), in order;
/// empty if it names none or cannot be parsed.
pub fn ca_issuers(cert: &[u8]) -> Vec<String> {
    let Ok((_, cert)) = X509Certificate::from_der(cert) else {
        return Vec::new();
    };
    cert.extensions()
        .iter()
        .filter_map(|ext| match ext.parsed_extension() {
            ParsedExtension::AuthorityInfoAccess(aia) => Some(aia),
            _ => None,
        })
        .flat_map(|aia| &aia.accessdescs)
        .filter_map(|desc| match (&desc.access_method, &desc.access_location) {
            (method, GeneralName::URI(uri))
                if *method == x509_parser::oid_registry::OID_PKIX_ACCESS_DESCRIPTOR_CA_ISSUERS =>
            {
                Some((*uri).to_owned())
            }
            _ => None,
        })
        .collect()
}

/// The certificate whose issuer is missing: the topmost certificate reached from the leaf through the
/// certificates given, if it is not self-signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingIssuer {
    /// Subject of the topmost certificate.
    pub subject: String,
    /// Its issuer, the certificate that is missing.
    pub issuer: String,
    /// Its CA issuers URLs, see [`ca_issuers`].
    pub urls: Vec<String>,
    /// The topmost certificate (DER).
    top: Vec<u8>,
    /// Its DER issuer name (including the outer `SEQUENCE`).
    issuer_der: Vec<u8>,
}

/// The certificate at the top of `chain` (leaf first) whose issuer is missing; `None` if the leaf cannot be
/// parsed or the top is self-signed.
pub fn missing_issuer<C: AsRef<[u8]>>(chain: &[C]) -> Option<MissingIssuer> {
    let top = chain_top(chain).filter(|top| !top.self_signed)?;
    let der = chain[top.index].as_ref();
    Some(MissingIssuer {
        subject: top.subject,
        issuer: top.issuer,
        urls: ca_issuers(der),
        top: der.to_vec(),
        issuer_der: top.issuer_der,
    })
}

/// A download from a CA issuers URL is unusable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AiaError {
    /// Neither a DER or PEM certificate nor a PKCS#7 bundle.
    Malformed,
    /// No certificate in it issued the certificate (subject given).
    NoIssuer(String),
}

impl fmt::Display for AiaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AiaError::Malformed => f.write_str("neither a certificate nor a PKCS#7 bundle"),
            AiaError::NoIssuer(subject) => write!(f, "contains no issuer of {subject}"),
        }
    }
}

impl std::error::Error for AiaError {}

impl MissingIssuer {
    /// The certificates in `download` (DER or PEM certificate(s), or a DER PKCS#7 "certs-only" bundle) that
    /// issued the topmost certificate: subject equal to its issuer name, key verifying its signature.
    ///
    /// # Errors
    ///
    /// [`AiaError`] if `download` cannot be parsed or holds no such certificate.
    pub fn issuers_in(&self, download: &[u8]) -> Result<Vec<CertificateDer<'static>>, AiaError> {
        let issuers: Vec<_> = certificates(download)?
            .into_iter()
            .filter(|candidate| {
                X509Certificate::from_der(candidate)
                    .is_ok_and(|(_, c)| c.subject().as_raw() == self.issuer_der.as_slice())
                    && signed_by(&self.top, candidate)
            })
            .collect();
        if issuers.is_empty() { Err(AiaError::NoIssuer(self.subject.clone())) } else { Ok(issuers) }
    }
}

/// The certificates in a download: one DER certificate, a DER PKCS#7 bundle, or PEM certificates.
fn certificates(download: &[u8]) -> Result<Vec<CertificateDer<'static>>, AiaError> {
    if X509Certificate::from_der(download).is_ok_and(|(rest, _)| rest.is_empty()) {
        return Ok(vec![CertificateDer::from(download.to_vec())]);
    }
    if let Some(bundle) = pkcs7_certificates(download) {
        return Ok(bundle);
    }
    match CertificateDer::pem_slice_iter(download).collect::<Result<Vec<_>, _>>() {
        Ok(certs) if !certs.is_empty() => Ok(certs),
        _ => Err(AiaError::Malformed),
    }
}

/// The certificates of a DER PKCS#7 `ContentInfo` holding `SignedData` (RFC 5652); `None` if it is none.
fn pkcs7_certificates(der: &[u8]) -> Option<Vec<CertificateDer<'static>>> {
    /// `id-signedData` (1.2.840.113549.1.7.2).
    const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    let mut content_info = Reader::new(Reader::new(der).single(0x30).ok()?);
    if content_info.read(0x06).ok()? != SIGNED_DATA {
        return None;
    }
    let mut signed_data = Reader::new(Reader::new(content_info.read(0xa0).ok()?).single(0x30).ok()?);
    signed_data.read(0x02).ok()?; // version
    signed_data.read(0x31).ok()?; // digestAlgorithms
    signed_data.read(0x30).ok()?; // encapContentInfo
    let mut certificates = Reader::new(signed_data.optional(0xa0).ok()?.unwrap_or_default());
    let mut found = Vec::new();
    while !certificates.is_empty() {
        // Other certificate formats (attribute certificates, tagged choices) are skipped.
        if let (whole, 0x30, _) = certificates.next().ok()? {
            found.push(CertificateDer::from(whole.to_vec()));
        }
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    use tls_check_testkit::{Pki, aia::pkcs7_certs_only, pem};

    use super::*;

    const LEAF_URL: &str = "http://ca.example.test/intermediate.crt";
    const INTERMEDIATE_URL: &str = "http://ca.example.test/root.p7c";

    fn pki() -> Pki {
        Pki::with_ca_issuers(&["example.com"], LEAF_URL, Some(INTERMEDIATE_URL))
    }

    #[test]
    fn ca_issuers_urls_come_from_the_aia_extension() {
        let pki = pki();
        assert_eq!(ca_issuers(&pki.leaf), [LEAF_URL]);
        assert_eq!(ca_issuers(&pki.intermediate), [INTERMEDIATE_URL]);
        assert_eq!(ca_issuers(&pki.root), Vec::<String>::new());
        // Only the OCSP responder.
        let ocsp = Pki::with_ocsp_url(&["example.com"], "http://ocsp.example.test/");
        assert_eq!(ca_issuers(&ocsp.leaf), Vec::<String>::new());
        assert_eq!(ca_issuers(b"junk"), Vec::<String>::new());
    }

    #[test]
    fn missing_issuer_is_the_top_of_the_chain() {
        let pki = pki();
        let missing = missing_issuer(&[&pki.leaf]).unwrap();
        assert_eq!(
            (missing.subject.as_str(), missing.issuer.as_str(), missing.urls.as_slice()),
            ("CN=rcgen self signed cert", "CN=Test Intermediate", [LEAF_URL.to_owned()].as_slice())
        );
        let missing = missing_issuer(&[&pki.leaf, &pki.intermediate]).unwrap();
        assert_eq!(
            (missing.subject.as_str(), missing.issuer.as_str(), missing.urls.as_slice()),
            ("CN=Test Intermediate", "CN=Test Root", [INTERMEDIATE_URL.to_owned()].as_slice())
        );
        assert_eq!(missing_issuer(&[&pki.leaf, &pki.intermediate, &pki.root]), None);
        assert_eq!(missing_issuer(&[b"junk".as_slice()]), None);
    }

    #[test]
    fn issuer_is_found_in_der_pem_and_pkcs7_downloads() {
        let pki = pki();
        let missing = missing_issuer(&[&pki.leaf]).unwrap();
        let expected = vec![pki.intermediate.clone()];
        assert_eq!(missing.issuers_in(&pki.intermediate), Ok(expected.clone()));
        assert_eq!(missing.issuers_in(pem(&pki.intermediate).as_bytes()), Ok(expected.clone()));
        let bundle = pkcs7_certs_only(&[&pki.root, &pki.intermediate]);
        assert_eq!(missing.issuers_in(&bundle), Ok(expected));
    }

    #[test]
    fn unrelated_or_malformed_downloads_are_errors() {
        let pki = pki();
        let other = Pki::new(&["example.com"]);
        let missing = missing_issuer(&[&pki.leaf]).unwrap();
        // Same name, other key.
        assert_eq!(
            missing.issuers_in(&other.intermediate),
            Err(AiaError::NoIssuer("CN=rcgen self signed cert".into()))
        );
        assert_eq!(
            missing.issuers_in(&pki.root),
            Err(AiaError::NoIssuer("CN=rcgen self signed cert".into()))
        );
        assert_eq!(
            missing.issuers_in(&pkcs7_certs_only(&[])),
            Err(AiaError::NoIssuer("CN=rcgen self signed cert".into()))
        );
        assert_eq!(missing.issuers_in(b"junk"), Err(AiaError::Malformed));
        assert_eq!(missing.issuers_in(b""), Err(AiaError::Malformed));
        assert_eq!(AiaError::Malformed.to_string(), "neither a certificate nor a PKCS#7 bundle");
        assert_eq!(AiaError::NoIssuer("CN=x".into()).to_string(), "contains no issuer of CN=x");
    }
}

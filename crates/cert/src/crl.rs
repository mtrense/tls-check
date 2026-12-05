//! CRLs (RFC 5280): the distribution points of a certificate and the evaluation of a downloaded CRL —
//! issuer, signature, validity period, scope and whether it lists the certificate.
//!
//! Only complete CRLs issued by the certificate's issuer itself are supported: delta CRLs, indirect CRLs
//! and CRLs limited to some revocation reasons are rejected as unsupported.

use std::fmt;

use time::OffsetDateTime;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{DistributionPointName, GeneralName, ParsedExtension};
use x509_parser::oid_registry::{
    OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER, OID_X509_EXT_CRL_NUMBER, OID_X509_EXT_DELTA_CRL_INDICATOR,
    OID_X509_EXT_ISSUER_DISTRIBUTION_POINT,
};
use x509_parser::prelude::FromDer;
use x509_parser::revocation_list::CertificateRevocationList;

use crate::ocsp::{CLOCK_SKEW, CertStatus, RevocationReason, rfc3339, signed_by};

/// The status of a certificate according to a verified CRL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrlStatus {
    /// [`CertStatus::Good`] or [`CertStatus::Revoked`] (never `Unknown`: a CRL covering the certificate
    /// either lists it or not).
    pub status: CertStatus,
    pub this_update: OffsetDateTime,
    /// `None` if the CRL gives no expiry.
    pub next_update: Option<OffsetDateTime>,
}

/// Why a CRL is unusable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrlError {
    /// The CRL is no valid DER `CertificateList`.
    Malformed,
    /// The leaf or issuer certificate cannot be parsed.
    BadCertificate,
    /// The CRL is issued under another name than the certificate's issuer.
    OtherIssuer,
    /// The signature does not verify with the issuer's key.
    BadSignature,
    /// `thisUpdate` lies in the future.
    NotYetValid(OffsetDateTime),
    /// `nextUpdate` has passed.
    Expired(OffsetDateTime),
    /// The CRL's issuing distribution point does not cover the certificate (other distribution point,
    /// CA or attribute certificates only).
    OutOfScope,
    /// A kind of CRL that is not evaluated (e.g. a delta CRL).
    Unsupported(&'static str),
}

impl fmt::Display for CrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CrlError::Malformed => f.write_str("malformed CRL"),
            CrlError::BadCertificate => f.write_str("certificate cannot be parsed"),
            CrlError::OtherIssuer => f.write_str("CRL is issued by another CA"),
            CrlError::BadSignature => f.write_str("signature does not verify"),
            CrlError::NotYetValid(t) => write!(f, "not valid before {}", rfc3339(*t)),
            CrlError::Expired(t) => write!(f, "expired at {}", rfc3339(*t)),
            CrlError::OutOfScope => f.write_str("CRL does not cover the certificate"),
            CrlError::Unsupported(kind) => write!(f, "unsupported CRL ({kind})"),
        }
    }
}

impl std::error::Error for CrlError {}

/// The URIs of the certificate's CRL distribution points (full names only), in order; empty if it names
/// none or cannot be parsed.
pub fn crl_distribution_points(cert: &[u8]) -> Vec<String> {
    let Ok((_, cert)) = X509Certificate::from_der(cert) else {
        return Vec::new();
    };
    cert.extensions()
        .iter()
        .filter_map(|ext| match ext.parsed_extension() {
            ParsedExtension::CRLDistributionPoints(points) => Some(points),
            _ => None,
        })
        .flat_map(|points| points.iter())
        .filter_map(|point| match &point.distribution_point {
            Some(DistributionPointName::FullName(names)) => Some(uris(names)),
            _ => None,
        })
        .flatten()
        .collect()
}

fn uris(names: &[GeneralName<'_>]) -> Vec<String> {
    names
        .iter()
        .filter_map(|name| match name {
            GeneralName::URI(uri) => Some((*uri).to_owned()),
            _ => None,
        })
        .collect()
}

/// Evaluates a DER CRL about `leaf`, issued by `issuer`, at time `now`.
///
/// The CRL must be issued under the leaf's issuer name and signed with the issuer's key; `thisUpdate` must
/// not lie in the future (5 minutes tolerance) and `nextUpdate` must not have passed. An issuing
/// distribution point must name one of the leaf's distribution point URIs and must not be limited to CA or
/// attribute certificates.
///
/// # Errors
///
/// [`CrlError`] if the CRL is unusable.
pub fn evaluate_crl(
    crl: &[u8],
    leaf: &[u8],
    issuer: &[u8],
    now: OffsetDateTime,
) -> Result<CrlStatus, CrlError> {
    let (_, parsed_leaf) = X509Certificate::from_der(leaf).map_err(|_| CrlError::BadCertificate)?;
    X509Certificate::from_der(issuer).map_err(|_| CrlError::BadCertificate)?;
    let (_, list) = CertificateRevocationList::from_der(crl).map_err(|_| CrlError::Malformed)?;
    if list.issuer().as_raw() != parsed_leaf.issuer().as_raw() {
        return Err(CrlError::OtherIssuer);
    }
    if !signed_by(crl, issuer) {
        return Err(CrlError::BadSignature);
    }
    check_extensions(&list, &crl_distribution_points(leaf))?;
    let this_update = list.last_update().to_datetime();
    if this_update > now + CLOCK_SKEW {
        return Err(CrlError::NotYetValid(this_update));
    }
    let next_update = list.next_update().map(|t| t.to_datetime());
    if let Some(next_update) = next_update
        && next_update < now
    {
        return Err(CrlError::Expired(next_update));
    }
    let entry = list.iter_revoked_certificates().find(|entry| entry.raw_serial() == parsed_leaf.raw_serial());
    let status = match entry {
        // `removeFromCRL` only occurs in delta CRLs, which are rejected; treat it as not listed anyway.
        Some(entry) if entry.reason_code().is_none_or(|(_, code)| code.0 != 8) => CertStatus::Revoked {
            at: entry.revocation_date.to_datetime(),
            reason: entry.reason_code().map(|(_, code)| RevocationReason(code.0)),
        },
        _ => CertStatus::Good,
    };
    Ok(CrlStatus { status, this_update, next_update })
}

/// Rejects delta CRLs, CRLs not covering a leaf with the distribution points `leaf_points`, and unknown
/// critical extensions.
fn check_extensions(list: &CertificateRevocationList<'_>, leaf_points: &[String]) -> Result<(), CrlError> {
    for ext in list.extensions() {
        if ext.oid == OID_X509_EXT_DELTA_CRL_INDICATOR {
            return Err(CrlError::Unsupported("delta CRL"));
        }
        if ext.oid == OID_X509_EXT_ISSUER_DISTRIBUTION_POINT {
            let ParsedExtension::IssuingDistributionPoint(idp) = ext.parsed_extension() else {
                return Err(CrlError::Malformed);
            };
            if idp.indirect_crl {
                return Err(CrlError::Unsupported("indirect CRL"));
            }
            if idp.only_some_reasons.is_some() {
                return Err(CrlError::Unsupported("limited to some revocation reasons"));
            }
            if idp.only_contains_ca_certs || idp.only_contains_attribute_certs {
                return Err(CrlError::OutOfScope);
            }
            match &idp.distribution_point {
                Some(DistributionPointName::FullName(names)) => {
                    if !uris(names).iter().any(|uri| leaf_points.contains(uri)) {
                        return Err(CrlError::OutOfScope);
                    }
                }
                Some(DistributionPointName::NameRelativeToCRLIssuer(_)) => {
                    return Err(CrlError::Unsupported("relative distribution point name"));
                }
                None => {}
            }
        } else if ext.critical
            && ext.oid != OID_X509_EXT_CRL_NUMBER
            && ext.oid != OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER
        {
            return Err(CrlError::Unsupported("unknown critical extension"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;
    use tls_check_testkit::Pki;
    use tls_check_testkit::crl::{Crl, Scope, Signer};

    use super::*;

    const URL: &str = "http://crl.example.test/1.crl";

    fn now() -> OffsetDateTime {
        datetime!(2026-12-04 12:00 UTC)
    }

    fn pki() -> Pki {
        Pki::with_crl_url(&["example.com"], URL)
    }

    fn crl() -> Crl {
        Crl::new(datetime!(2026-12-04 00:00 UTC), datetime!(2026-12-11 00:00 UTC))
    }

    fn evaluate(pki: &Pki, crl: &Crl) -> Result<CrlStatus, CrlError> {
        evaluate_crl(&pki.crl(crl), &pki.leaf, &pki.intermediate, now())
    }

    #[test]
    fn distribution_points() {
        assert_eq!(crl_distribution_points(&pki().leaf), [URL]);
        let pki = Pki::with_revocation_urls(&["example.com"], None, &["ldap://x", URL]);
        assert_eq!(crl_distribution_points(&pki.leaf), ["ldap://x", URL]);
        assert_eq!(crl_distribution_points(&Pki::new(&["example.com"]).leaf), Vec::<String>::new());
        assert_eq!(crl_distribution_points(b"junk"), Vec::<String>::new());
    }

    #[test]
    fn leaf_not_listed_is_good() {
        assert_eq!(
            evaluate(&pki(), &crl()),
            Ok(CrlStatus {
                status: CertStatus::Good,
                this_update: datetime!(2026-12-04 00:00 UTC),
                next_update: Some(datetime!(2026-12-11 00:00 UTC)),
            })
        );
    }

    #[test]
    fn listed_leaf_is_revoked() {
        let crl = Crl { leaf_revoked: Some((datetime!(2026-11-01 08:00 UTC), Some(1))), ..crl() };
        assert_eq!(
            evaluate(&pki(), &crl).unwrap().status,
            CertStatus::Revoked { at: datetime!(2026-11-01 08:00 UTC), reason: Some(RevocationReason(1)) }
        );
        let crl = Crl { leaf_revoked: Some((datetime!(2026-11-01 08:00 UTC), None)), ..crl };
        assert_eq!(
            evaluate(&pki(), &crl).unwrap().status,
            CertStatus::Revoked { at: datetime!(2026-11-01 08:00 UTC), reason: None }
        );
    }

    #[test]
    fn remove_from_crl_entry_is_not_a_revocation() {
        let crl = Crl { leaf_revoked: Some((datetime!(2026-11-01 08:00 UTC), Some(8))), ..crl() };
        assert_eq!(evaluate(&pki(), &crl).unwrap().status, CertStatus::Good);
    }

    #[test]
    fn signature_must_verify() {
        let crl = Crl { signer: Signer::Unrelated, ..crl() };
        assert_eq!(evaluate(&pki(), &crl), Err(CrlError::BadSignature));
    }

    #[test]
    fn crl_of_another_ca_is_rejected() {
        let pki = pki();
        let other = Pki::with_crl_url(&["example.com"], URL);
        // `other`'s intermediate has the same name but another key.
        assert_eq!(
            evaluate_crl(&other.crl(&crl()), &pki.leaf, &pki.intermediate, now()),
            Err(CrlError::BadSignature)
        );
        // A CRL issued by the root (another name).
        assert_eq!(
            evaluate_crl(&other.crl(&crl()), &pki.intermediate, &pki.root, now()),
            Err(CrlError::OtherIssuer)
        );
    }

    #[test]
    fn validity_period() {
        let future = Crl::new(datetime!(2026-12-05 00:00 UTC), datetime!(2026-12-12 00:00 UTC));
        assert_eq!(evaluate(&pki(), &future), Err(CrlError::NotYetValid(datetime!(2026-12-05 00:00 UTC))));
        let skewed = Crl::new(datetime!(2026-12-04 12:04 UTC), datetime!(2026-12-12 00:00 UTC));
        assert!(evaluate(&pki(), &skewed).is_ok());
        let expired = Crl::new(datetime!(2026-11-20 00:00 UTC), datetime!(2026-11-27 00:00 UTC));
        assert_eq!(evaluate(&pki(), &expired), Err(CrlError::Expired(datetime!(2026-11-27 00:00 UTC))));
    }

    #[test]
    fn issuing_distribution_point_must_cover_the_leaf() {
        let pki = pki();
        let matching = Crl { issuing_distribution_point: Some((vec![URL.into()], None)), ..crl() };
        assert!(evaluate(&pki, &matching).is_ok());
        let users =
            Crl { issuing_distribution_point: Some((vec![URL.into()], Some(Scope::UserCertsOnly))), ..crl() };
        assert!(evaluate(&pki, &users).is_ok());
        let other_shard = Crl {
            issuing_distribution_point: Some((vec!["http://crl.example.test/2.crl".into()], None)),
            ..crl()
        };
        assert_eq!(evaluate(&pki, &other_shard), Err(CrlError::OutOfScope));
        let cas =
            Crl { issuing_distribution_point: Some((vec![URL.into()], Some(Scope::CaCertsOnly))), ..crl() };
        assert_eq!(evaluate(&pki, &cas), Err(CrlError::OutOfScope));
    }

    #[test]
    fn unparseable_input() {
        let pki = pki();
        assert_eq!(evaluate_crl(b"junk", &pki.leaf, &pki.intermediate, now()), Err(CrlError::Malformed));
        let crl = pki.crl(&crl());
        assert_eq!(evaluate_crl(&crl, b"junk", &pki.intermediate, now()), Err(CrlError::BadCertificate));
        assert_eq!(evaluate_crl(&crl, &pki.leaf, b"junk", now()), Err(CrlError::BadCertificate));
    }

    #[test]
    fn error_messages() {
        let messages = [
            (CrlError::Malformed, "malformed CRL"),
            (CrlError::BadCertificate, "certificate cannot be parsed"),
            (CrlError::OtherIssuer, "CRL is issued by another CA"),
            (CrlError::BadSignature, "signature does not verify"),
            (CrlError::NotYetValid(datetime!(2026-12-05 00:00 UTC)), "not valid before 2026-12-05T00:00:00Z"),
            (CrlError::Expired(datetime!(2026-11-27 00:00 UTC)), "expired at 2026-11-27T00:00:00Z"),
            (CrlError::OutOfScope, "CRL does not cover the certificate"),
            (CrlError::Unsupported("delta CRL"), "unsupported CRL (delta CRL)"),
        ];
        for (error, message) in messages {
            assert_eq!(error.to_string(), message);
        }
    }
}

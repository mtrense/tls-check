//! CRL fixtures: DER-encoded CRLs issued by a [`Pki`]'s intermediate, built with `rcgen` (independent of
//! the parser in `tls-check-cert`).

use rcgen::{
    CertificateRevocationListParams, CrlDistributionPoint, CrlIssuingDistributionPoint, CrlScope, Issuer,
    KeyIdMethod, KeyPair, RevocationReason, RevokedCertParams, SerialNumber,
};
use time::OffsetDateTime;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{Pki, ca_params};

/// Who signs the CRL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signer {
    /// The issuer of the leaf (the PKI's intermediate).
    Issuer,
    /// A different key under the intermediate's name (the signature does not verify).
    Unrelated,
}

/// The scope of a CRL stated in its issuing distribution point extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    UserCertsOnly,
    CaCertsOnly,
}

/// Contents of a CRL issued by a [`Pki`]'s intermediate.
#[derive(Debug, Clone)]
pub struct Crl {
    pub this_update: OffsetDateTime,
    pub next_update: OffsetDateTime,
    /// Revocation of the leaf: time and optional `CRLReason` code (e.g. 1 = `keyCompromise`).
    pub leaf_revoked: Option<(OffsetDateTime, Option<u8>)>,
    /// Serial numbers of other revoked certificates.
    pub others: Vec<u64>,
    pub signer: Signer,
    /// Issuing distribution point extension: its URIs and scope.
    pub issuing_distribution_point: Option<(Vec<String>, Option<Scope>)>,
}

impl Crl {
    /// A CRL signed by the issuer, valid from `this_update` to `next_update`, revoking two other
    /// certificates but not the leaf.
    pub fn new(this_update: OffsetDateTime, next_update: OffsetDateTime) -> Self {
        Crl {
            this_update,
            next_update,
            leaf_revoked: None,
            others: vec![1, 2],
            signer: Signer::Issuer,
            issuing_distribution_point: None,
        }
    }
}

impl Pki {
    /// DER CRL issued by the intermediate.
    pub fn crl(&self, crl: &Crl) -> Vec<u8> {
        let revoked = |serial: SerialNumber, at: OffsetDateTime, reason: Option<u8>| RevokedCertParams {
            serial_number: serial,
            revocation_time: at,
            reason_code: reason.map(reason_code),
            invalidity_date: None,
        };
        let mut revoked_certs: Vec<_> =
            crl.others.iter().map(|&serial| revoked(serial.into(), crl.this_update, None)).collect();
        if let Some((at, reason)) = crl.leaf_revoked {
            let (_, leaf) = X509Certificate::from_der(&self.leaf).unwrap();
            revoked_certs.push(revoked(SerialNumber::from_slice(leaf.raw_serial()), at, reason));
        }
        let params = CertificateRevocationListParams {
            this_update: crl.this_update,
            next_update: crl.next_update,
            crl_number: 1.into(),
            issuing_distribution_point: crl.issuing_distribution_point.as_ref().map(|(uris, scope)| {
                CrlIssuingDistributionPoint {
                    distribution_point: CrlDistributionPoint { uris: uris.clone() },
                    scope: scope.map(|scope| match scope {
                        Scope::UserCertsOnly => CrlScope::UserCertsOnly,
                        Scope::CaCertsOnly => CrlScope::CaCertsOnly,
                    }),
                }
            }),
            revoked_certs,
            key_identifier_method: KeyIdMethod::Sha256,
        };
        let der = match crl.signer {
            Signer::Issuer => params.signed_by(&self.intermediate_issuer),
            Signer::Unrelated => {
                params.signed_by(&Issuer::new(ca_params("Test Intermediate"), KeyPair::generate().unwrap()))
            }
        };
        der.unwrap().der().to_vec()
    }
}

fn reason_code(code: u8) -> RevocationReason {
    match code {
        0 => RevocationReason::Unspecified,
        1 => RevocationReason::KeyCompromise,
        2 => RevocationReason::CaCompromise,
        3 => RevocationReason::AffiliationChanged,
        4 => RevocationReason::Superseded,
        5 => RevocationReason::CessationOfOperation,
        6 => RevocationReason::CertificateHold,
        8 => RevocationReason::RemoveFromCrl,
        9 => RevocationReason::PrivilegeWithdrawn,
        10 => RevocationReason::AaCompromise,
        _ => panic!("no CRLReason {code}"),
    }
}

/// The CRL distribution points extension's distribution point naming `urls`.
pub(crate) fn distribution_point(urls: &[&str]) -> CrlDistributionPoint {
    CrlDistributionPoint { uris: urls.iter().map(ToString::to_string).collect() }
}

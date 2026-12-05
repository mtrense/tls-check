//! OCSP fixtures: DER-encoded `OCSPResponse`s about a [`Pki`]'s leaf and the AIA extension pointing to a
//! responder. Independent of the parser in `tls-check-cert` (written from RFC 6960), so the two check each
//! other.

use aws_lc_rs::digest;
use rcgen::{ExtendedKeyUsagePurpose, KeyPair, SigningKey};
use time::OffsetDateTime;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{Pki, ca_params, der_length};

/// The leaf's status as stated by the response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Good,
    /// Revoked at this time, with an optional `CRLReason` code (e.g. 1 = `keyCompromise`).
    Revoked(OffsetDateTime, Option<u8>),
    Unknown,
}

/// Who signs the response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signer {
    /// The issuer of the leaf (the PKI's intermediate).
    Issuer,
    /// A responder certificate issued by the intermediate with the `OCSPSigning` extended key usage,
    /// included in the response.
    Delegated,
    /// Like [`Signer::Delegated`], but the responder certificate lacks the `OCSPSigning` usage.
    DelegatedWithoutEku,
    /// An unrelated key (the signature does not verify).
    Unrelated,
}

/// Contents of an OCSP response about a [`Pki`]'s leaf.
#[derive(Debug, Clone)]
pub struct Response {
    pub status: Status,
    pub this_update: OffsetDateTime,
    pub next_update: Option<OffsetDateTime>,
    pub signer: Signer,
    /// Identify the certificate with SHA-256 hashes instead of SHA-1.
    pub sha256_cert_id: bool,
    /// Serial number (DER `INTEGER` content) of the certificate the response is about; `None` for the leaf's.
    pub serial: Option<Vec<u8>>,
    /// TLS-encoded SCT list (see [`ct::sct_list`](crate::ct::sct_list)) carried in the single response's
    /// extensions.
    pub sct_list: Option<Vec<u8>>,
}

impl Response {
    /// A response signed by the issuer, valid from `this_update` to `next_update`.
    pub fn new(status: Status, this_update: OffsetDateTime, next_update: OffsetDateTime) -> Self {
        Response {
            status,
            this_update,
            next_update: Some(next_update),
            signer: Signer::Issuer,
            sha256_cert_id: false,
            serial: None,
            sct_list: None,
        }
    }
}

/// An `OCSPResponse` with a non-successful `responseStatus` (e.g. 1 = `malformedRequest`, 3 = `tryLater`)
/// and no response bytes.
pub fn unsuccessful(status: u8) -> Vec<u8> {
    tlv(0x30, &[0x0a, 0x01, status])
}

impl Pki {
    /// DER `OCSPResponse` about the leaf.
    pub fn ocsp(&self, response: &Response) -> Vec<u8> {
        const BASIC: &[u8] = &[0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];
        const ECDSA_SHA256: &[u8] = &[0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

        let (signing_key, certs) = match response.signer {
            Signer::Issuer => (None, Vec::new()),
            Signer::Delegated | Signer::DelegatedWithoutEku => {
                let key = KeyPair::generate().unwrap();
                let mut params = ca_params("Test OCSP Responder");
                params.is_ca = rcgen::IsCa::NoCa;
                if response.signer == Signer::Delegated {
                    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::OcspSigning];
                }
                let cert = params.signed_by(&key, &self.intermediate_issuer).unwrap().der().to_vec();
                (Some(key), vec![cert])
            }
            Signer::Unrelated => (Some(KeyPair::generate().unwrap()), Vec::new()),
        };
        let key = signing_key.as_ref().unwrap_or_else(|| self.intermediate_issuer.key());

        let responder_id = tlv(0xa2, &tlv(0x04, &sha1(key.public_key_raw())));
        let responses = tlv(0x30, &self.single_response(response));
        let tbs = tlv(0x30, &[responder_id, generalized_time(response.this_update), responses].concat());
        let signature = key.sign(&tbs).unwrap();
        let mut basic = [tbs, ECDSA_SHA256.to_vec(), tlv(0x03, &[&[0][..], &signature].concat())].concat();
        if !certs.is_empty() {
            basic.extend(tlv(0xa0, &tlv(0x30, &certs.concat())));
        }
        let basic = tlv(0x30, &basic);
        let bytes = tlv(0x30, &[BASIC, &tlv(0x04, &basic)].concat());
        tlv(0x30, &[&[0x0a, 0x01, 0x00][..], &tlv(0xa0, &bytes)].concat())
    }

    fn single_response(&self, response: &Response) -> Vec<u8> {
        const SHA1: &[u8] = &[0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00];
        const SHA256: &[u8] =
            &[0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00];

        let (_, issuer) = X509Certificate::from_der(&self.intermediate).unwrap();
        let (_, leaf) = X509Certificate::from_der(&self.leaf).unwrap();
        let (algorithm, hash): (&[u8], Hash) =
            if response.sha256_cert_id { (SHA256, sha256) } else { (SHA1, sha1) };
        let serial = response.serial.clone().unwrap_or_else(|| leaf.raw_serial().to_vec());
        let cert_id = tlv(
            0x30,
            &[
                algorithm.to_vec(),
                tlv(0x04, &hash(issuer.subject().as_raw())),
                tlv(0x04, &hash(&issuer.public_key().subject_public_key.data)),
                tlv(0x02, &serial),
            ]
            .concat(),
        );
        let status = match response.status {
            Status::Good => vec![0x80, 0x00],
            Status::Revoked(at, reason) => {
                let mut info = generalized_time(at);
                if let Some(reason) = reason {
                    info.extend(tlv(0xa0, &[0x0a, 0x01, reason]));
                }
                tlv(0xa1, &info)
            }
            Status::Unknown => vec![0x82, 0x00],
        };
        let mut single = [cert_id, status, generalized_time(response.this_update)].concat();
        if let Some(next_update) = response.next_update {
            single.extend(tlv(0xa0, &generalized_time(next_update)));
        }
        if let Some(list) = &response.sct_list {
            // 1.3.6.1.4.1.11129.2.4.5 (RFC 6962 §3.3)
            const OCSP_SCT: &[u8] = &[0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x05];
            let extension = tlv(0x30, &[OCSP_SCT, &tlv(0x04, &crate::ct::extension_value(list))].concat());
            single.extend(tlv(0xa1, &tlv(0x30, &extension)));
        }
        tlv(0x30, &single)
    }
}

fn sha1(data: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, data).as_ref().to_vec()
}

fn sha256(data: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, data).as_ref().to_vec()
}

type Hash = fn(&[u8]) -> Vec<u8>;

/// DER `GeneralizedTime` (`YYYYMMDDHHMMSSZ`).
fn generalized_time(t: OffsetDateTime) -> Vec<u8> {
    let t = t.to_offset(time::UtcOffset::UTC);
    let text = format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    );
    tlv(0x18, text.as_bytes())
}

/// DER tag-length-value.
pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    [&[tag][..], &der_length(content.len()), content].concat()
}

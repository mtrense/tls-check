//! OCSP (RFC 6960): the responder URL of a certificate, the request for it, and the evaluation of a
//! (stapled or fetched) response — status, validity period and signature.
//!
//! The few ASN.1 structures are read and written with a minimal DER reader/writer instead of another ASN.1
//! dependency; certificates are parsed with `x509-parser`, signatures verified with `rustls-webpki`.

use std::fmt;
use std::time::Duration;

use aws_lc_rs::digest;
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use webpki::EndEntityCert;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::FromDer;

use crate::sct::{self, Sct, SctError};

/// Tolerated clock difference for `thisUpdate` lying in the future.
pub(crate) const CLOCK_SKEW: Duration = Duration::from_mins(5);

/// The status of a certificate as stated by a verified OCSP response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertStatus {
    Good,
    /// Revoked at this time, with the `CRLReason` if given.
    Revoked {
        at: OffsetDateTime,
        reason: Option<RevocationReason>,
    },
    /// The responder does not know the certificate.
    Unknown,
}

/// `CRLReason` (RFC 5280).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationReason(pub u8);

impl RevocationReason {
    /// The RFC 5280 name (e.g. `keyCompromise`), `reason N` for unassigned codes.
    pub fn name(self) -> String {
        let name = match self.0 {
            0 => "unspecified",
            1 => "keyCompromise",
            2 => "cACompromise",
            3 => "affiliationChanged",
            4 => "superseded",
            5 => "cessationOfOperation",
            6 => "certificateHold",
            8 => "removeFromCRL",
            9 => "privilegeWithdrawn",
            10 => "aACompromise",
            code => return format!("reason {code}"),
        };
        name.to_owned()
    }
}

/// A verified OCSP response about one certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcspResponse {
    pub status: CertStatus,
    pub this_update: OffsetDateTime,
    /// `None` if the responder gives no expiry (newer information is always available).
    pub next_update: Option<OffsetDateTime>,
    /// The SCTs of the single response's SCT list extension (empty without one), or why they cannot be read.
    pub scts: Result<Vec<Sct>, SctError>,
}

/// Why an OCSP response is unusable (or no request could be built).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OcspError {
    /// The response is no valid DER `OCSPResponse`.
    Malformed,
    /// The responder answered with a non-successful `responseStatus` (e.g. 3 = `tryLater`).
    Unsuccessful(u8),
    /// The response is not of the basic type (`id-pkix-ocsp-basic`).
    UnsupportedType,
    /// The leaf or issuer certificate cannot be parsed.
    BadCertificate,
    /// The response contains no status for the certificate.
    NotForCertificate,
    /// The signature does not verify with the issuer's key or an authorized responder's.
    BadSignature,
    /// `thisUpdate` lies in the future.
    NotYetValid(OffsetDateTime),
    /// `nextUpdate` has passed.
    Expired(OffsetDateTime),
}

impl fmt::Display for OcspError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OcspError::Malformed => f.write_str("malformed response"),
            OcspError::Unsuccessful(status) => {
                let name = match status {
                    1 => "malformedRequest",
                    2 => "internalError",
                    3 => "tryLater",
                    5 => "sigRequired",
                    6 => "unauthorized",
                    _ => return write!(f, "responder status {status}"),
                };
                write!(f, "responder status {name}")
            }
            OcspError::UnsupportedType => f.write_str("unsupported response type"),
            OcspError::BadCertificate => f.write_str("certificate cannot be parsed"),
            OcspError::NotForCertificate => f.write_str("response is not about this certificate"),
            OcspError::BadSignature => f.write_str("signature does not verify"),
            OcspError::NotYetValid(t) => write!(f, "not valid before {}", rfc3339(*t)),
            OcspError::Expired(t) => write!(f, "expired at {}", rfc3339(*t)),
        }
    }
}

impl std::error::Error for OcspError {}

pub(crate) fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_else(|_| t.to_string())
}

/// The first `http://` OCSP responder URL of the certificate's Authority Information Access extension.
pub fn ocsp_responder(leaf: &[u8]) -> Option<String> {
    let (_, cert) = X509Certificate::from_der(leaf).ok()?;
    cert.extensions().iter().find_map(|ext| match ext.parsed_extension() {
        ParsedExtension::AuthorityInfoAccess(aia) => {
            aia.accessdescs.iter().find_map(|desc| match (&desc.access_method, &desc.access_location) {
                (method, GeneralName::URI(uri))
                    if *method == x509_parser::oid_registry::OID_PKIX_ACCESS_DESCRIPTOR_OCSP =>
                {
                    Some((*uri).to_owned())
                }
                _ => None,
            })
        }
        _ => None,
    })
}

/// Index of the certificate in `chain` (after the leaf) that issued the leaf: its subject is the leaf's
/// issuer and its key verifies the leaf's signature.
pub fn find_issuer(chain: &[CertificateDer<'_>]) -> Option<usize> {
    let (leaf, rest) = chain.split_first()?;
    let (_, parsed) = X509Certificate::from_der(leaf).ok()?;
    rest.iter()
        .position(|candidate| {
            X509Certificate::from_der(candidate)
                .is_ok_and(|(_, c)| c.subject().as_raw() == parsed.issuer().as_raw())
                && signed_by(leaf, candidate)
        })
        .map(|i| i + 1)
}

/// Whether the signature of `cert` (DER) verifies with the key of `issuer` (DER).
pub(crate) fn signed_by(cert: &[u8], issuer: &[u8]) -> bool {
    let parts = Reader::new(cert).single(0x30).and_then(|content| {
        let mut cert = Reader::new(content);
        let (tbs, _) = cert.read_with_header(0x30)?;
        let alg_id = cert.read(0x30)?;
        match cert.read(0x03)? {
            [0, signature @ ..] => Ok((tbs, alg_id, signature)),
            _ => Err(MALFORMED),
        }
    });
    parts.is_ok_and(|(tbs, alg_id, signature)| verifies(issuer, alg_id, tbs, signature))
}

/// Whether `signature` over `message` verifies with the key of `signer` (DER certificate), using the
/// signature algorithm identified by `alg_id` (the `AlgorithmIdentifier`'s content).
fn verifies(signer: &[u8], alg_id: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let der = CertificateDer::from(signer);
    let Ok(signer) = EndEntityCert::try_from(&der) else {
        return false;
    };
    webpki::ALL_VERIFICATION_ALGS
        .iter()
        .filter(|alg| alg_id_matches(**alg, alg_id))
        .any(|alg| signer.verify_signature(*alg, message, signature).is_ok())
}

/// webpki omits an explicit `NULL` parameter for RSA PKCS#1 identifiers; compare with and without it.
fn alg_id_matches(alg: &dyn SignatureVerificationAlgorithm, alg_id: &[u8]) -> bool {
    let expected = alg.signature_alg_id();
    let expected = expected.as_ref();
    expected == alg_id
        || alg_id.strip_suffix(&[0x05, 0x00]).is_some_and(|stripped| stripped == expected)
        || expected.strip_suffix(&[0x05, 0x00]).is_some_and(|stripped| stripped == alg_id)
}

/// DER `OCSPRequest` for `leaf` issued by `issuer` (SHA-1 `CertID`, as responders universally support).
///
/// # Errors
///
/// [`OcspError::BadCertificate`] if either certificate cannot be parsed.
pub fn ocsp_request(leaf: &[u8], issuer: &[u8]) -> Result<Vec<u8>, OcspError> {
    let id = CertIds::new(leaf, issuer)?;
    let request = der_tlv(0x30, &id.encode(HashAlg::Sha1));
    let request_list = der_tlv(0x30, &request);
    let tbs_request = der_tlv(0x30, &request_list);
    Ok(der_tlv(0x30, &tbs_request))
}

/// Evaluates a DER `OCSPResponse` about `leaf`, issued by `issuer`, at time `now`.
///
/// The response must be signed by the issuer or by a responder certificate it contains that the issuer
/// issued for `OCSPSigning`; `thisUpdate` must not lie in the future (5 minutes tolerance) and `nextUpdate`
/// must not have passed.
///
/// # Errors
///
/// [`OcspError`] if the response is unusable.
pub fn evaluate_ocsp(
    response: &[u8],
    leaf: &[u8],
    issuer: &[u8],
    now: OffsetDateTime,
) -> Result<OcspResponse, OcspError> {
    let ids = CertIds::new(leaf, issuer)?;
    let basic = parse_response(response)?;
    if !response_signers(&basic, issuer, now)
        .iter()
        .any(|signer| verifies(signer, basic.alg_id, basic.tbs, basic.signature))
    {
        return Err(OcspError::BadSignature);
    }
    let single =
        basic.responses.iter().find(|single| ids.matches(single)).ok_or(OcspError::NotForCertificate)?;
    if single.this_update > now + CLOCK_SKEW {
        return Err(OcspError::NotYetValid(single.this_update));
    }
    if let Some(next_update) = single.next_update
        && next_update < now
    {
        return Err(OcspError::Expired(next_update));
    }
    Ok(OcspResponse {
        status: single.status,
        this_update: single.this_update,
        next_update: single.next_update,
        scts: single.sct_list.map_or(Ok(Vec::new()), sct::from_extension_value),
    })
}

/// Certificates whose key may sign the response: the issuer, and each certificate contained in the
/// response that the issuer issued, that has the `OCSPSigning` extended key usage and is valid at `now`.
fn response_signers<'a>(basic: &BasicResponse<'a>, issuer: &'a [u8], now: OffsetDateTime) -> Vec<&'a [u8]> {
    let mut signers = vec![issuer];
    let Ok((_, issuer_cert)) = X509Certificate::from_der(issuer) else {
        return signers;
    };
    for der in &basic.certs {
        let Ok((_, cert)) = X509Certificate::from_der(der) else { continue };
        let ocsp_signing = cert.extended_key_usage().ok().flatten().is_some_and(|eku| eku.value.ocsp_signing);
        let valid = cert.validity().not_before.to_datetime() <= now + CLOCK_SKEW
            && now <= cert.validity().not_after.to_datetime();
        if ocsp_signing
            && valid
            && cert.issuer().as_raw() == issuer_cert.subject().as_raw()
            && signed_by(der, issuer)
        {
            signers.push(der);
        }
    }
    signers
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashAlg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    const ALL: [HashAlg; 4] = [HashAlg::Sha1, HashAlg::Sha256, HashAlg::Sha384, HashAlg::Sha512];

    /// DER encoding of the OID (content only).
    fn oid(self) -> &'static [u8] {
        match self {
            HashAlg::Sha1 => &[0x2b, 0x0e, 0x03, 0x02, 0x1a],
            HashAlg::Sha256 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
            HashAlg::Sha384 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
            HashAlg::Sha512 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03],
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        let algorithm = match self {
            HashAlg::Sha1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
            HashAlg::Sha256 => &digest::SHA256,
            HashAlg::Sha384 => &digest::SHA384,
            HashAlg::Sha512 => &digest::SHA512,
        };
        digest::digest(algorithm, data).as_ref().to_vec()
    }
}

/// What identifies the leaf in a `CertID`, before hashing.
struct CertIds {
    issuer_name: Vec<u8>,
    issuer_key: Vec<u8>,
    serial: Vec<u8>,
}

impl CertIds {
    fn new(leaf: &[u8], issuer: &[u8]) -> Result<Self, OcspError> {
        let (_, leaf) = X509Certificate::from_der(leaf).map_err(|_| OcspError::BadCertificate)?;
        let (_, issuer) = X509Certificate::from_der(issuer).map_err(|_| OcspError::BadCertificate)?;
        Ok(CertIds {
            issuer_name: issuer.subject().as_raw().to_vec(),
            issuer_key: issuer.public_key().subject_public_key.data.to_vec(),
            serial: leaf.raw_serial().to_vec(),
        })
    }

    /// DER `CertID` with `alg` hashes.
    fn encode(&self, alg: HashAlg) -> Vec<u8> {
        let algorithm = der_tlv(0x30, &[der_tlv(0x06, alg.oid()), vec![0x05, 0x00]].concat());
        der_tlv(
            0x30,
            &[
                algorithm,
                der_tlv(0x04, &alg.digest(&self.issuer_name)),
                der_tlv(0x04, &alg.digest(&self.issuer_key)),
                der_tlv(0x02, &self.serial),
            ]
            .concat(),
        )
    }

    fn matches(&self, single: &SingleResponse<'_>) -> bool {
        HashAlg::ALL.iter().find(|alg| alg.oid() == single.hash_oid).is_some_and(|&alg| {
            single.serial == self.serial
                && single.issuer_name_hash == alg.digest(&self.issuer_name)
                && single.issuer_key_hash == alg.digest(&self.issuer_key)
        })
    }
}

/// The parts of a `BasicOCSPResponse` needed for its evaluation.
struct BasicResponse<'a> {
    /// `tbsResponseData`, as signed.
    tbs: &'a [u8],
    /// Content of the `signatureAlgorithm` `AlgorithmIdentifier`.
    alg_id: &'a [u8],
    signature: &'a [u8],
    responses: Vec<SingleResponse<'a>>,
    certs: Vec<&'a [u8]>,
}

struct SingleResponse<'a> {
    hash_oid: &'a [u8],
    issuer_name_hash: &'a [u8],
    issuer_key_hash: &'a [u8],
    serial: &'a [u8],
    status: CertStatus,
    this_update: OffsetDateTime,
    next_update: Option<OffsetDateTime>,
    /// `extnValue` of the SCT list extension, if present.
    sct_list: Option<&'a [u8]>,
}

const MALFORMED: OcspError = OcspError::Malformed;

fn parse_response(der: &[u8]) -> Result<BasicResponse<'_>, OcspError> {
    const BASIC: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];

    let mut outer = Reader::new(Reader::new(der).single(0x30)?);
    let status = outer.read(0x0a)?;
    match status {
        [0] => {}
        [status] => return Err(OcspError::Unsuccessful(*status)),
        _ => return Err(MALFORMED),
    }
    let mut bytes = Reader::new(Reader::new(outer.read(0xa0)?).single(0x30)?);
    if bytes.read(0x06)? != BASIC {
        return Err(OcspError::UnsupportedType);
    }
    let basic = Reader::new(bytes.read(0x04)?).single(0x30)?;

    let mut basic = Reader::new(basic);
    let (tbs, tbs_content) = basic.read_with_header(0x30)?;
    let alg_id = basic.read(0x30)?;
    let [0, signature @ ..] = basic.read(0x03)? else {
        return Err(MALFORMED);
    };
    let mut certs = Vec::new();
    if let Some(list) = basic.optional(0xa0)? {
        let mut list = Reader::new(Reader::new(list).single(0x30)?);
        while !list.is_empty() {
            certs.push(list.read_with_header(0x30)?.0);
        }
    }

    let mut data = Reader::new(tbs_content);
    data.optional(0xa0)?; // version
    match data.peek() {
        Some(0xa1 | 0xa2) => data.any()?,
        _ => return Err(MALFORMED),
    };
    data.read(0x18)?; // producedAt
    let mut list = Reader::new(data.read(0x30)?);
    let mut responses = Vec::new();
    while !list.is_empty() {
        responses.push(parse_single(list.read(0x30)?)?);
    }
    Ok(BasicResponse { tbs, alg_id, signature, responses, certs })
}

fn parse_single(der: &[u8]) -> Result<SingleResponse<'_>, OcspError> {
    let mut single = Reader::new(der);
    let mut cert_id = Reader::new(single.read(0x30)?);
    let hash_oid = Reader::new(cert_id.read(0x30)?).read(0x06)?;
    let issuer_name_hash = cert_id.read(0x04)?;
    let issuer_key_hash = cert_id.read(0x04)?;
    let serial = cert_id.read(0x02)?;
    let status = match single.any()? {
        (0x80, _) => CertStatus::Good,
        (0xa1, info) => {
            let mut info = Reader::new(info);
            let at = generalized_time(info.read(0x18)?)?;
            let reason = match info.optional(0xa0)? {
                Some(reason) => match Reader::new(reason).single(0x0a)? {
                    [code] => Some(RevocationReason(*code)),
                    _ => return Err(MALFORMED),
                },
                None => None,
            };
            CertStatus::Revoked { at, reason }
        }
        (0x82, _) => CertStatus::Unknown,
        _ => return Err(MALFORMED),
    };
    let this_update = generalized_time(single.read(0x18)?)?;
    let next_update =
        single.optional(0xa0)?.map(|t| Reader::new(t).single(0x18).and_then(generalized_time)).transpose()?;
    let mut sct_list = None;
    if let Some(extensions) = single.optional(0xa1)? {
        let mut extensions = Reader::new(Reader::new(extensions).single(0x30)?);
        while !extensions.is_empty() {
            let mut extension = Reader::new(extensions.read(0x30)?);
            let oid = extension.read(0x06)?;
            extension.optional(0x01)?; // critical
            let value = extension.single(0x04)?;
            if oid == sct::OCSP_OID {
                sct_list = Some(value);
            }
        }
    }
    Ok(SingleResponse {
        hash_oid,
        issuer_name_hash,
        issuer_key_hash,
        serial,
        status,
        this_update,
        next_update,
        sct_list,
    })
}

/// `YYYYMMDDHHMMSS[.fff]Z`.
fn generalized_time(text: &[u8]) -> Result<OffsetDateTime, OcspError> {
    let text = std::str::from_utf8(text).map_err(|_| MALFORMED)?;
    let text = text.strip_suffix('Z').ok_or(MALFORMED)?;
    let (main, _fraction) = text.split_once('.').unwrap_or((text, ""));
    if main.len() != 14 || !main.bytes().all(|b| b.is_ascii_digit()) {
        return Err(MALFORMED);
    }
    let number = |range: std::ops::Range<usize>| main[range].parse::<u16>().map_err(|_| MALFORMED);
    let month =
        time::Month::try_from(u8::try_from(number(4..6)?).map_err(|_| MALFORMED)?).map_err(|_| MALFORMED)?;
    let date = time::Date::from_calendar_date(i32::from(number(0..4)?), month, small(number(6..8)?)?)
        .map_err(|_| MALFORMED)?;
    let time = time::Time::from_hms(small(number(8..10)?)?, small(number(10..12)?)?, small(number(12..14)?)?)
        .map_err(|_| MALFORMED)?;
    Ok(date.with_time(time).assume_utc())
}

fn small(n: u16) -> Result<u8, OcspError> {
    u8::try_from(n).map_err(|_| MALFORMED)
}

/// DER tag-length-value.
fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | u8::try_from(bytes.len() - skip).unwrap_or(0));
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

/// Minimal DER reader over a sequence of TLVs (single-byte tags, definite lengths).
pub(crate) struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Reader { data }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub(crate) fn peek(&self) -> Option<u8> {
        self.data.first().copied()
    }

    /// The next TLV: its whole encoding, tag and content.
    pub(crate) fn next(&mut self) -> Result<(&'a [u8], u8, &'a [u8]), OcspError> {
        let (&tag, rest) = self.data.split_first().ok_or(MALFORMED)?;
        let (&first, rest) = rest.split_first().ok_or(MALFORMED)?;
        let (len, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 || rest.len() < count {
                return Err(MALFORMED);
            }
            let (bytes, rest) = rest.split_at(count);
            (bytes.iter().fold(0, |len, &b| (len << 8) | usize::from(b)), rest)
        };
        if rest.len() < len {
            return Err(MALFORMED);
        }
        let header = self.data.len() - rest.len();
        let whole = &self.data[..header + len];
        let content = &rest[..len];
        self.data = &rest[len..];
        Ok((whole, tag, content))
    }

    pub(crate) fn any(&mut self) -> Result<(u8, &'a [u8]), OcspError> {
        self.next().map(|(_, tag, content)| (tag, content))
    }

    /// The content of the next TLV, which must have `tag`.
    pub(crate) fn read(&mut self, tag: u8) -> Result<&'a [u8], OcspError> {
        self.read_with_header(tag).map(|(_, content)| content)
    }

    /// The whole encoding and the content of the next TLV, which must have `tag`.
    pub(crate) fn read_with_header(&mut self, tag: u8) -> Result<(&'a [u8], &'a [u8]), OcspError> {
        match self.next()? {
            (whole, t, content) if t == tag => Ok((whole, content)),
            _ => Err(MALFORMED),
        }
    }

    /// The content of the next TLV if it has `tag`.
    pub(crate) fn optional(&mut self, tag: u8) -> Result<Option<&'a [u8]>, OcspError> {
        if self.peek() == Some(tag) { self.read(tag).map(Some) } else { Ok(None) }
    }

    /// The content of the only TLV, which must have `tag`.
    pub(crate) fn single(mut self, tag: u8) -> Result<&'a [u8], OcspError> {
        let content = self.read(tag)?;
        if self.is_empty() { Ok(content) } else { Err(MALFORMED) }
    }
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;
    use tls_check_testkit::Pki;
    use tls_check_testkit::ct::{self, sct_list};
    use tls_check_testkit::ocsp::{Response, Signer, Status, unsuccessful};

    use super::*;

    const URL: &str = "http://ocsp.example.test/";

    fn now() -> OffsetDateTime {
        datetime!(2026-12-04 12:00 UTC)
    }

    fn pki() -> Pki {
        Pki::with_ocsp_url(&["example.com"], URL)
    }

    fn good() -> Response {
        Response::new(Status::Good, datetime!(2026-12-04 00:00 UTC), datetime!(2026-12-11 00:00 UTC))
    }

    fn evaluate(pki: &Pki, response: &Response) -> Result<OcspResponse, OcspError> {
        evaluate_ocsp(&pki.ocsp(response), &pki.leaf, &pki.intermediate, now())
    }

    #[test]
    fn responder_url_comes_from_the_aia_extension() {
        assert_eq!(ocsp_responder(&pki().leaf).as_deref(), Some(URL));
        assert_eq!(ocsp_responder(&Pki::new(&["example.com"]).leaf), None);
        assert_eq!(ocsp_responder(b"garbage"), None);
    }

    #[test]
    fn issuer_is_found_by_name_and_signature() {
        let pki = pki();
        let other = Pki::new(&["example.com"]);
        assert_eq!(find_issuer(&[pki.leaf.clone(), pki.intermediate.clone()]), Some(1));
        assert_eq!(find_issuer(&[pki.leaf.clone(), pki.root.clone(), pki.intermediate.clone()]), Some(2));
        // same subject name, different key
        assert_eq!(find_issuer(&[pki.leaf.clone(), other.intermediate.clone()]), None);
        assert_eq!(find_issuer(std::slice::from_ref(&pki.leaf)), None);
        assert_eq!(find_issuer(&[]), None);
    }

    #[test]
    fn good_response() {
        let pki = pki();
        let response = evaluate(&pki, &good()).unwrap();
        assert_eq!(
            response,
            OcspResponse {
                status: CertStatus::Good,
                this_update: datetime!(2026-12-04 00:00 UTC),
                next_update: Some(datetime!(2026-12-11 00:00 UTC)),
                scts: Ok(Vec::new()),
            }
        );
    }

    #[test]
    fn scts_of_the_single_response_extension() {
        let pki = pki();
        let at = datetime!(2026-12-01 00:00 UTC);
        let list = sct_list(&[ct::Sct::new([7; 32], at)]);
        let response = evaluate(&pki, &Response { sct_list: Some(list), ..good() }).unwrap();
        assert_eq!(response.scts, Ok(vec![Sct { log_id: [7; 32], timestamp: at }]));
        let malformed = Response { sct_list: Some(vec![0, 5, 1]), ..good() };
        assert_eq!(evaluate(&pki, &malformed).unwrap().scts, Err(SctError));
    }

    #[test]
    fn revoked_response_with_and_without_reason() {
        let pki = pki();
        let at = datetime!(2026-11-01 08:30:15 UTC);
        let revoked = Response { status: Status::Revoked(at, Some(1)), ..good() };
        let status = evaluate(&pki, &revoked).unwrap().status;
        assert_eq!(status, CertStatus::Revoked { at, reason: Some(RevocationReason(1)) });
        let revoked = Response { status: Status::Revoked(at, None), ..good() };
        assert_eq!(evaluate(&pki, &revoked).unwrap().status, CertStatus::Revoked { at, reason: None });
    }

    #[test]
    fn unknown_response() {
        let pki = pki();
        let unknown = Response { status: Status::Unknown, ..good() };
        assert_eq!(evaluate(&pki, &unknown).unwrap().status, CertStatus::Unknown);
    }

    #[test]
    fn sha256_cert_id_and_missing_next_update() {
        let pki = pki();
        let response = Response { sha256_cert_id: true, next_update: None, ..good() };
        let response = evaluate(&pki, &response).unwrap();
        assert_eq!((response.status, response.next_update), (CertStatus::Good, None));
    }

    #[test]
    fn delegated_responder_needs_the_ocsp_signing_usage() {
        let pki = pki();
        assert!(evaluate(&pki, &Response { signer: Signer::Delegated, ..good() }).is_ok());
        let without_eku = Response { signer: Signer::DelegatedWithoutEku, ..good() };
        assert_eq!(evaluate(&pki, &without_eku), Err(OcspError::BadSignature));
    }

    #[test]
    fn unrelated_signer_is_rejected() {
        let pki = pki();
        assert_eq!(
            evaluate(&pki, &Response { signer: Signer::Unrelated, ..good() }),
            Err(OcspError::BadSignature)
        );
    }

    #[test]
    fn response_for_another_issuer_does_not_verify() {
        let pki = pki();
        let other = Pki::new(&["example.com"]);
        let result = evaluate_ocsp(&pki.ocsp(&good()), &pki.leaf, &other.intermediate, now());
        assert_eq!(result, Err(OcspError::BadSignature));
    }

    #[test]
    fn response_about_another_certificate() {
        let pki = pki();
        let other_serial = Response { serial: Some(vec![0x01, 0x02, 0x03]), ..good() };
        assert_eq!(evaluate(&pki, &other_serial), Err(OcspError::NotForCertificate));
    }

    #[test]
    fn validity_period_is_checked() {
        let pki = pki();
        let expired =
            Response::new(Status::Good, datetime!(2026-11-20 00:00 UTC), datetime!(2026-11-27 00:00 UTC));
        assert_eq!(evaluate(&pki, &expired), Err(OcspError::Expired(datetime!(2026-11-27 00:00 UTC))));
        let future =
            Response::new(Status::Good, datetime!(2026-12-04 12:10 UTC), datetime!(2026-12-11 00:00 UTC));
        assert_eq!(evaluate(&pki, &future), Err(OcspError::NotYetValid(datetime!(2026-12-04 12:10 UTC))));
        let skewed =
            Response::new(Status::Good, datetime!(2026-12-04 12:04 UTC), datetime!(2026-12-11 00:00 UTC));
        assert!(evaluate(&pki, &skewed).is_ok());
    }

    #[test]
    fn unsuccessful_and_malformed_responses() {
        let pki = pki();
        let eval = |der: &[u8]| evaluate_ocsp(der, &pki.leaf, &pki.intermediate, now());
        assert_eq!(eval(&unsuccessful(3)), Err(OcspError::Unsuccessful(3)));
        assert_eq!(eval(b""), Err(OcspError::Malformed));
        assert_eq!(eval(b"garbage"), Err(OcspError::Malformed));
        let mut truncated = pki.ocsp(&good());
        truncated.pop();
        assert_eq!(eval(&truncated), Err(OcspError::Malformed));
        let mut trailing = pki.ocsp(&good());
        trailing.push(0);
        assert_eq!(eval(&trailing), Err(OcspError::Malformed));
        assert_eq!(
            evaluate_ocsp(&pki.ocsp(&good()), b"garbage", &pki.intermediate, now()),
            Err(OcspError::BadCertificate)
        );
    }

    #[test]
    fn non_basic_response_type_is_unsupported() {
        let pki = pki();
        let mut der = pki.ocsp(&good());
        // id-pkix-ocsp-basic (…48.1.1) → …48.1.9
        let position = der.windows(3).position(|w| w == [0x30, 0x01, 0x01]).unwrap();
        der[position + 2] = 0x09;
        assert_eq!(evaluate_ocsp(&der, &pki.leaf, &pki.intermediate, now()), Err(OcspError::UnsupportedType));
    }

    #[test]
    fn request_contains_the_sha1_cert_id() {
        let pki = pki();
        let request = ocsp_request(&pki.leaf, &pki.intermediate).unwrap();
        let ids = CertIds::new(&pki.leaf, &pki.intermediate).unwrap();
        let cert_id = ids.encode(HashAlg::Sha1);
        // OCSPRequest { TBSRequest { requestList { Request { CertID } } } }
        let expected = der_tlv(0x30, &der_tlv(0x30, &der_tlv(0x30, &der_tlv(0x30, &cert_id))));
        assert_eq!(request, expected);
        assert_eq!(ocsp_request(b"garbage", &pki.intermediate), Err(OcspError::BadCertificate));
    }

    #[test]
    fn error_messages() {
        let messages = [
            (OcspError::Malformed, "malformed response"),
            (OcspError::Unsuccessful(3), "responder status tryLater"),
            (OcspError::Unsuccessful(6), "responder status unauthorized"),
            (OcspError::Unsuccessful(9), "responder status 9"),
            (OcspError::UnsupportedType, "unsupported response type"),
            (OcspError::BadCertificate, "certificate cannot be parsed"),
            (OcspError::NotForCertificate, "response is not about this certificate"),
            (OcspError::BadSignature, "signature does not verify"),
            (OcspError::Expired(datetime!(2026-11-27 00:00 UTC)), "expired at 2026-11-27T00:00:00Z"),
            (
                OcspError::NotYetValid(datetime!(2026-12-05 00:00 UTC)),
                "not valid before 2026-12-05T00:00:00Z",
            ),
        ];
        for (error, message) in messages {
            assert_eq!(error.to_string(), message);
        }
    }

    #[test]
    fn revocation_reason_names() {
        assert_eq!(RevocationReason(1).name(), "keyCompromise");
        assert_eq!(RevocationReason(4).name(), "superseded");
        assert_eq!(RevocationReason(7).name(), "reason 7");
    }

    #[test]
    fn generalized_time_with_fraction_and_invalid_values() {
        assert_eq!(generalized_time(b"20261204120000.123Z"), Ok(datetime!(2026-12-04 12:00 UTC)));
        assert_eq!(generalized_time(b"20261204120000"), Err(OcspError::Malformed));
        assert_eq!(generalized_time(b"20261304120000Z"), Err(OcspError::Malformed));
        assert_eq!(generalized_time(b"2026120412000xZ"), Err(OcspError::Malformed));
    }

    #[test]
    fn long_der_lengths() {
        let content = vec![0x42; 300];
        let der = der_tlv(0x04, &content);
        assert_eq!(&der[..4], &[0x04, 0x82, 0x01, 0x2c]);
        assert_eq!(Reader::new(&der).single(0x04), Ok(&content[..]));
        assert_eq!(Reader::new(&[0x04, 0x80]).single(0x04), Err(OcspError::Malformed));
    }
}

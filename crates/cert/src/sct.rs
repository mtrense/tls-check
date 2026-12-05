//! Certificate Transparency (RFC 6962): the signed certificate timestamps (SCTs) delivered with a
//! certificate — embedded in the certificate (extension 1.3.6.1.4.1.11129.2.4.2) or in a stapled OCSP
//! response (single-response extension 1.3.6.1.4.1.11129.2.4.5). SCTs in the TLS extension are not seen
//! (rustls does not request them).
//!
//! Only the log id and the timestamp are read; signatures are not verified.

use std::fmt;

use time::OffsetDateTime;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

use crate::ocsp::Reader;

/// DER content of the OID of the embedded SCT list extension (1.3.6.1.4.1.11129.2.4.2).
const EMBEDDED_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02];
/// DER content of the OID of the OCSP SCT list extension (1.3.6.1.4.1.11129.2.4.5).
pub(crate) const OCSP_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x05];

/// A version 1 signed certificate timestamp: which log promised to include the certificate, and when.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sct {
    /// SHA-256 hash of the log's public key.
    pub log_id: [u8; 32],
    pub timestamp: OffsetDateTime,
}

impl Sct {
    /// The log id in standard base64 (with padding), as CT log lists name logs.
    pub fn log_id_base64(&self) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(44);
        for chunk in self.log_id.chunks(3) {
            let byte = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
            let n = (byte(0) << 16) | (byte(1) << 8) | byte(2);
            for i in 0..4 {
                out.push(if i <= chunk.len() {
                    char::from(ALPHABET[(n >> (18 - 6 * i)) as usize & 0x3f])
                } else {
                    '='
                });
            }
        }
        out
    }
}

/// An SCT list cannot be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SctError;

impl fmt::Display for SctError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("malformed SCT list")
    }
}

impl std::error::Error for SctError {}

/// The SCTs embedded in the certificate `der`; empty if it has no SCT extension (or cannot be parsed).
///
/// # Errors
///
/// [`SctError`] if the extension is malformed or holds an SCT of a version other than 1.
pub fn embedded_scts(der: &[u8]) -> Result<Vec<Sct>, SctError> {
    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        return Ok(Vec::new());
    };
    let Some(extension) = cert.extensions().iter().find(|ext| ext.oid.as_bytes() == EMBEDDED_OID) else {
        return Ok(Vec::new());
    };
    from_extension_value(extension.value)
}

/// The SCTs of an extension value (the content of `extnValue`): an OCTET STRING holding the TLS-encoded list.
pub(crate) fn from_extension_value(value: &[u8]) -> Result<Vec<Sct>, SctError> {
    let list = Reader::new(value).single(0x04).map_err(|_| SctError)?;
    parse_list(list)
}

/// The SCTs of a TLS-encoded `SignedCertificateTimestampList` as sent in the `signed_certificate_timestamp`
/// TLS extension (RFC 6962 §3.3.1).
///
/// # Errors
///
/// [`SctError`] if the list is malformed or holds an SCT of a version other than 1.
pub fn tls_extension_scts(list: &[u8]) -> Result<Vec<Sct>, SctError> {
    parse_list(list)
}

/// Parses a TLS-encoded `SignedCertificateTimestampList`.
fn parse_list(data: &[u8]) -> Result<Vec<Sct>, SctError> {
    let mut outer = Tls(data);
    let mut list = Tls(outer.vector()?);
    if !outer.0.is_empty() {
        return Err(SctError);
    }
    let mut scts = Vec::new();
    while !list.0.is_empty() {
        scts.push(parse_sct(list.vector()?)?);
    }
    Ok(scts)
}

fn parse_sct(data: &[u8]) -> Result<Sct, SctError> {
    let mut sct = Tls(data);
    if sct.take(1)? != [0] {
        return Err(SctError);
    }
    let log_id = sct.take(32)?.try_into().map_err(|_| SctError)?;
    let millis = u64::from_be_bytes(sct.take(8)?.try_into().map_err(|_| SctError)?);
    sct.vector()?; // extensions
    sct.take(2)?; // hash and signature algorithm
    sct.vector()?; // signature
    if !sct.0.is_empty() {
        return Err(SctError);
    }
    let timestamp =
        OffsetDateTime::from_unix_timestamp_nanos(i128::from(millis) * 1_000_000).map_err(|_| SctError)?;
    Ok(Sct { log_id, timestamp })
}

/// Reader of TLS presentation-language data.
struct Tls<'a>(&'a [u8]);

impl<'a> Tls<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], SctError> {
        if self.0.len() < n {
            return Err(SctError);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    /// A vector with a 2-byte length.
    fn vector(&mut self) -> Result<&'a [u8], SctError> {
        let [high, low] = self.take(2)? else { return Err(SctError) };
        self.take(usize::from(u16::from_be_bytes([*high, *low])))
    }
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;
    use tls_check_testkit::Pki;
    use tls_check_testkit::ct::{self, list, sct_list};

    use super::*;

    fn sct(id: u8, timestamp: OffsetDateTime) -> ct::Sct {
        ct::Sct::new([id; 32], timestamp)
    }

    #[test]
    fn embedded_scts_are_read_in_order() {
        let pki = Pki::with_scts(
            &["example.test"],
            &[sct(1, datetime!(2026-01-01 12:00:00.123 UTC)), sct(2, datetime!(2026-01-02 00:00 UTC))],
        );
        assert_eq!(
            embedded_scts(&pki.leaf),
            Ok(vec![
                Sct { log_id: [1; 32], timestamp: datetime!(2026-01-01 12:00:00.123 UTC) },
                Sct { log_id: [2; 32], timestamp: datetime!(2026-01-02 00:00 UTC) },
            ])
        );
    }

    #[test]
    fn certificate_without_extension_has_none() {
        let pki = Pki::new(&["example.test"]);
        assert_eq!(embedded_scts(&pki.leaf), Ok(Vec::new()));
        assert_eq!(embedded_scts(b"not a certificate"), Ok(Vec::new()));
    }

    #[test]
    fn malformed_lists_are_errors() {
        let good = sct(1, datetime!(2026-01-01 00:00 UTC)).encode();
        let mut v2 = good.clone();
        v2[0] = 1;
        let malformed = [
            list(&[good[..40].to_vec()]),                            // truncated SCT
            list(&[[&good[..], &[0]].concat()]),                     // trailing byte in the SCT
            [&list(std::slice::from_ref(&good))[..], &[0]].concat(), // trailing byte after the list
            vec![0x00],                                              // truncated length
            list(&[v2]),                                             // unknown version
        ];
        for list in malformed {
            let pki = Pki::with_sct_list(&["example.test"], &list);
            assert_eq!(embedded_scts(&pki.leaf), Err(SctError), "{list:02x?}");
        }
        assert_eq!(from_extension_value(&[0x05, 0x00]), Err(SctError), "no OCTET STRING");
        assert_eq!(SctError.to_string(), "malformed SCT list");
    }

    #[test]
    fn log_id_in_base64() {
        let mut log_id = [0; 32];
        log_id[..4].copy_from_slice(&[0xd7, 0x6d, 0x7d, 0x10]);
        log_id[31] = 0xff;
        let sct = Sct { log_id, timestamp: OffsetDateTime::UNIX_EPOCH };
        assert_eq!(sct.log_id_base64(), "1219EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP8=");
        assert_eq!(sct.log_id_base64(), ct::base64(&log_id));
    }

    #[test]
    fn tls_extension_lists_are_read_without_the_octet_string() {
        let scts = [sct(1, datetime!(2026-01-01 00:00 UTC)), sct(2, datetime!(2026-01-02 00:00 UTC))];
        let parsed = tls_extension_scts(&sct_list(&scts)).unwrap();
        assert_eq!(parsed.iter().map(|s| s.log_id[0]).collect::<Vec<_>>(), [1, 2]);
        assert_eq!(tls_extension_scts(&ct::extension_value(&sct_list(&scts))), Err(SctError));
        assert_eq!(tls_extension_scts(&[0, 3, 0, 1]), Err(SctError));
    }

    #[test]
    fn empty_list_has_no_scts() {
        assert_eq!(from_extension_value(&ct::extension_value(&sct_list(&[]))), Ok(Vec::new()));
    }
}

//! Authority Information Access fixtures: the AIA extension (OCSP responder, CA issuers) and PKCS#7
//! "certs-only" bundles as CAs serve them at `caIssuers` URLs (`.p7c`). Written from RFC 5280 / RFC 5652,
//! independent of the parser in `tls-check-cert`.

use rcgen::CustomExtension;

use crate::ocsp::tlv;

/// `id-ad-ocsp` (1.3.6.1.5.5.7.48.1), DER-encoded with tag and length.
pub(crate) const ID_AD_OCSP: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];
/// `id-ad-caIssuers` (1.3.6.1.5.5.7.48.2), DER-encoded with tag and length.
pub(crate) const ID_AD_CA_ISSUERS: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02];

/// The Authority Information Access extension with one access description per `(method, url)`; `method`
/// is [`ID_AD_OCSP`] or [`ID_AD_CA_ISSUERS`].
pub(crate) fn extension(descriptions: &[(&[u8], &str)]) -> CustomExtension {
    let descriptions: Vec<u8> = descriptions
        .iter()
        .flat_map(|(method, url)| tlv(0x30, &[*method, &tlv(0x86, url.as_bytes())].concat()))
        .collect();
    CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 1], tlv(0x30, &descriptions))
}

/// A DER PKCS#7 `ContentInfo` with a degenerate ("certs-only") `SignedData` holding `certificates`.
pub fn pkcs7_certs_only(certificates: &[&[u8]]) -> Vec<u8> {
    const SIGNED_DATA: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    const DATA: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
    let signed_data = tlv(
        0x30,
        &[
            &[0x02, 0x01, 0x01][..],            // version 1
            &tlv(0x31, &[]),                    // digestAlgorithms
            &tlv(0x30, DATA),                   // encapContentInfo without content
            &tlv(0xa0, &certificates.concat()), // [0] IMPLICIT certificates
            &tlv(0x31, &[]),                    // signerInfos
        ]
        .concat(),
    );
    tlv(0x30, &[SIGNED_DATA, &tlv(0xa0, &signed_data)].concat())
}

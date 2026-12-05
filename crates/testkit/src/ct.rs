//! Certificate Transparency fixtures: TLS-encoded `SignedCertificateTimestampList`s (RFC 6962 §3.3) for the
//! leaf's SCT extension and OCSP responses, and the CT log list (v3 JSON, as published by Google). Written
//! from RFC 6962, independent of the parser in `tls-check-cert`.

use rcgen::CustomExtension;
use time::OffsetDateTime;

use crate::ocsp::tlv;

/// OID of the embedded SCT list extension (1.3.6.1.4.1.11129.2.4.2).
pub const EMBEDDED_SCT_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 11129, 2, 4, 2];

/// One SCT: the 32-byte log id and the timestamp; the signature is a dummy (SCTs are not verified).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sct {
    pub log_id: [u8; 32],
    pub timestamp: OffsetDateTime,
}

impl Sct {
    pub fn new(log_id: [u8; 32], timestamp: OffsetDateTime) -> Self {
        Sct { log_id, timestamp }
    }

    /// The `SignedCertificateTimestamp` (v1, no extensions, ECDSA-SHA256 dummy signature).
    pub fn encode(&self) -> Vec<u8> {
        let millis = u64::try_from(self.timestamp.unix_timestamp_nanos() / 1_000_000).unwrap();
        let signature = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];
        [
            &[0][..],                  // version v1
            &self.log_id,              // log id
            &millis.to_be_bytes(),     // timestamp
            &[0, 0],                   // no extensions
            &[4, 3],                   // sha256, ecdsa
            &u16_len(signature.len()), // signature length
            &signature,
        ]
        .concat()
    }
}

/// The TLS-encoded `SignedCertificateTimestampList` of `scts`.
pub fn sct_list(scts: &[Sct]) -> Vec<u8> {
    list(&scts.iter().map(Sct::encode).collect::<Vec<_>>())
}

/// The TLS-encoded list of arbitrary `SerializedSCT`s (e.g. malformed ones).
pub fn list(serialized: &[Vec<u8>]) -> Vec<u8> {
    let items: Vec<u8> = serialized.iter().flat_map(|sct| [&u16_len(sct.len())[..], sct].concat()).collect();
    [&u16_len(items.len())[..], &items].concat()
}

/// The extension value as carried in certificates and OCSP responses: the TLS list in an OCTET STRING.
pub fn extension_value(list: &[u8]) -> Vec<u8> {
    tlv(0x04, list)
}

/// The leaf's embedded SCT list extension holding the TLS-encoded `list`.
pub(crate) fn extension(list: &[u8]) -> CustomExtension {
    CustomExtension::from_oid_content(EMBEDDED_SCT_OID, extension_value(list))
}

fn u16_len(len: usize) -> [u8; 2] {
    u16::try_from(len).unwrap().to_be_bytes()
}

/// A log of a [`log_list`] operator: description, log id and state (`"usable"`, `"retired"`, …) since
/// `state_since` (RFC 3339).
#[derive(Debug, Clone, Copy)]
pub struct Log<'a> {
    pub description: &'a str,
    pub log_id: [u8; 32],
    pub state: &'a str,
    pub state_since: &'a str,
    /// Listed under `tiled_logs` (static CT API) instead of `logs`.
    pub tiled: bool,
}

/// A v3 log list JSON document with the `operators` (name, logs).
pub fn log_list(operators: &[(&str, &[Log<'_>])]) -> Vec<u8> {
    let operators: Vec<String> = operators
        .iter()
        .map(|(name, logs)| {
            let render = |tiled: bool| {
                logs.iter()
                    .filter(|log| log.tiled == tiled)
                    .map(|log| {
                        format!(
                            r#"{{"description": "{}", "log_id": "{}", "key": "AAAA", "mmd": 86400, "state": {{"{}": {{"timestamp": "{}"}}}}}}"#,
                            log.description,
                            base64(&log.log_id),
                            log.state,
                            log.state_since
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            format!(
                r#"{{"name": "{name}", "email": ["ct@example.test"], "logs": [{}], "tiled_logs": [{}]}}"#,
                render(false),
                render(true)
            )
        })
        .collect();
    format!(
        r#"{{"version": "1.0", "log_list_timestamp": "2026-01-01T00:00:00Z", "operators": [{}]}}"#,
        operators.join(", ")
    )
    .into_bytes()
}

/// Standard base64 with padding.
pub fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let bytes = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(bytes[0]) << 16) | (u32::from(bytes[1]) << 8) | u32::from(bytes[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 0x3f) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

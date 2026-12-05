//! `ClientHello` builder (RFC 5246 §7.4.1.2, RFC 8446 §4.1.2, `SSLv3` RFC 6101 §5.6.1.2).
//!
//! Nothing is validated beyond what the wire format needs (length limits): the prober deliberately sends
//! legacy, inconsistent or unusual hellos, e.g. a TLS 1.3 `supported_versions` with an `SSLv3` record
//! version, or DEFLATE compression.

use std::fmt;

/// Maximum length of a TLS record fragment (2^14); longer handshake messages are split across records.
pub const MAX_FRAGMENT_LEN: usize = 1 << 14;

const CONTENT_TYPE_HANDSHAKE: u8 = 22;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;

/// A `ClientHello` as it goes on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    /// Version in the record header (e.g. `0x0301` for compatibility, `0x0300` for `SSLv3`).
    pub record_version: u16,
    /// `client_version` / `legacy_version` in the handshake message (`0x0303` for TLS 1.2 and 1.3).
    pub version: u16,
    pub random: [u8; 32],
    /// At most 32 bytes; TLS 1.3 middlebox compatibility mode sends 32 random bytes.
    pub session_id: Vec<u8>,
    /// Cipher suite IDs in preference order, including signaling values such as `0x00ff`.
    pub cipher_suites: Vec<u16>,
    /// Compression methods (`0` = null, `1` = DEFLATE).
    pub compression_methods: Vec<u8>,
    /// Extensions in wire order; with none, the extensions block is omitted entirely (`SSLv3` style).
    pub extensions: Vec<Extension>,
}

/// A `ClientHello` extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Extension {
    /// `server_name` (0) with a single `host_name` entry (RFC 6066 §3).
    ServerName(String),
    /// `supported_groups` (10), named group IDs (RFC 8422 §5.1.1, RFC 7919).
    SupportedGroups(Vec<u16>),
    /// `ec_point_formats` (11) (RFC 8422 §5.1.2), usually `[0]` (uncompressed).
    EcPointFormats(Vec<u8>),
    /// `signature_algorithms` (13), signature scheme IDs (RFC 8446 §4.2.3).
    SignatureAlgorithms(Vec<u16>),
    /// `padding` (21) with the given number of zero bytes (RFC 7685).
    Padding(usize),
    /// `supported_versions` (43), version IDs (RFC 8446 §4.2.1).
    SupportedVersions(Vec<u16>),
    /// `key_share` (51) client shares (RFC 8446 §4.2.8); an empty list asks for a `HelloRetryRequest`.
    KeyShare(Vec<KeyShareEntry>),
    /// `renegotiation_info` (65281) with the given `renegotiated_connection` (empty initially, RFC 5746).
    RenegotiationInfo(Vec<u8>),
    /// Any other extension, `data` sent as is.
    Raw { kind: u16, data: Vec<u8> },
}

/// One `KeyShareEntry`: named group and the public key bytes sent for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyShareEntry {
    pub group: u16,
    pub key_exchange: Vec<u8>,
}

/// A field exceeds the length its wire encoding allows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodeError {
    pub field: &'static str,
    pub len: usize,
    pub max: usize,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ClientHello {} too long: {} bytes (max {})", self.field, self.len, self.max)
    }
}

impl std::error::Error for EncodeError {}

impl ClientHello {
    /// The handshake message (type, 24-bit length, body) without record framing.
    ///
    /// # Errors
    ///
    /// When a field exceeds its length limit, see [`EncodeError`].
    pub fn handshake_message(&self) -> Result<Vec<u8>, EncodeError> {
        let mut body = Vec::with_capacity(512);
        body.extend(self.version.to_be_bytes());
        body.extend(self.random);
        put_bytes(&mut body, "session_id", &self.session_id, 32)?;
        put_u16_list(&mut body, "cipher_suites", &self.cipher_suites)?;
        put_u8_list(&mut body, "compression_methods", &self.compression_methods)?;
        if !self.extensions.is_empty() {
            let mut block = Vec::new();
            for extension in &self.extensions {
                extension.encode(&mut block)?;
            }
            put_u16_prefixed(&mut body, "extensions", &block)?;
        }
        // Every part is length-limited above, so the body stays far below 2^24.
        let len = u32::try_from(body.len()).unwrap_or(u32::MAX).to_be_bytes();
        let mut message = Vec::with_capacity(4 + body.len());
        message.push(HANDSHAKE_CLIENT_HELLO);
        message.extend(&len[1..]);
        message.extend(body);
        Ok(message)
    }

    /// The handshake message framed into handshake records of at most [`MAX_FRAGMENT_LEN`] bytes each.
    ///
    /// # Errors
    ///
    /// When a field exceeds its length limit, see [`EncodeError`].
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let message = self.handshake_message()?;
        let mut records = Vec::with_capacity(message.len() + 5);
        for fragment in message.chunks(MAX_FRAGMENT_LEN) {
            records.push(CONTENT_TYPE_HANDSHAKE);
            records.extend(self.record_version.to_be_bytes());
            put_u16_prefixed(&mut records, "record", fragment)?;
        }
        Ok(records)
    }
}

impl Extension {
    /// The extension type on the wire.
    pub fn kind(&self) -> u16 {
        match self {
            Extension::ServerName(_) => 0,
            Extension::SupportedGroups(_) => 10,
            Extension::EcPointFormats(_) => 11,
            Extension::SignatureAlgorithms(_) => 13,
            Extension::Padding(_) => 21,
            Extension::SupportedVersions(_) => 43,
            Extension::KeyShare(_) => 51,
            Extension::RenegotiationInfo(_) => 0xff01,
            Extension::Raw { kind, .. } => *kind,
        }
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let mut data = Vec::new();
        match self {
            Extension::ServerName(name) => {
                let mut entry = vec![0];
                put_u16_prefixed(&mut entry, "server_name", name.as_bytes())?;
                put_u16_prefixed(&mut data, "server_name", &entry)?;
            }
            Extension::SupportedGroups(groups) => put_u16_list(&mut data, "supported_groups", groups)?,
            Extension::EcPointFormats(formats) => put_u8_list(&mut data, "ec_point_formats", formats)?,
            Extension::SignatureAlgorithms(schemes) => {
                put_u16_list(&mut data, "signature_algorithms", schemes)?;
            }
            Extension::Padding(len) => data.resize(*len, 0),
            Extension::SupportedVersions(versions) => {
                let mut list = Vec::with_capacity(versions.len() * 2);
                list.extend(versions.iter().flat_map(|v| v.to_be_bytes()));
                put_bytes(&mut data, "supported_versions", &list, 255)?;
            }
            Extension::KeyShare(shares) => {
                let mut list = Vec::new();
                for share in shares {
                    list.extend(share.group.to_be_bytes());
                    put_u16_prefixed(&mut list, "key_exchange", &share.key_exchange)?;
                }
                put_u16_prefixed(&mut data, "key_share", &list)?;
            }
            Extension::RenegotiationInfo(connection) => {
                put_bytes(&mut data, "renegotiation_info", connection, 255)?;
            }
            Extension::Raw { data: raw, .. } => data.extend(raw),
        }
        out.extend(self.kind().to_be_bytes());
        put_u16_prefixed(out, "extension data", &data)
    }
}

/// `bytes` with a one-byte length prefix, at most `max` bytes.
fn put_bytes(out: &mut Vec<u8>, field: &'static str, bytes: &[u8], max: usize) -> Result<(), EncodeError> {
    match u8::try_from(bytes.len()) {
        Ok(len) if bytes.len() <= max => {
            out.push(len);
            out.extend(bytes);
            Ok(())
        }
        _ => Err(EncodeError { field, len: bytes.len(), max }),
    }
}

fn put_u8_list(out: &mut Vec<u8>, field: &'static str, items: &[u8]) -> Result<(), EncodeError> {
    put_bytes(out, field, items, 255)
}

/// `bytes` with a two-byte length prefix.
fn put_u16_prefixed(out: &mut Vec<u8>, field: &'static str, bytes: &[u8]) -> Result<(), EncodeError> {
    let len = u16::try_from(bytes.len()).map_err(|_| EncodeError {
        field,
        len: bytes.len(),
        max: usize::from(u16::MAX),
    })?;
    out.extend(len.to_be_bytes());
    out.extend(bytes);
    Ok(())
}

fn put_u16_list(out: &mut Vec<u8>, field: &'static str, items: &[u16]) -> Result<(), EncodeError> {
    let bytes: Vec<u8> = items.iter().flat_map(|item| item.to_be_bytes()).collect();
    put_u16_prefixed(out, field, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sslv3() -> ClientHello {
        ClientHello {
            record_version: 0x0300,
            version: 0x0300,
            random: [0xaa; 32],
            session_id: Vec::new(),
            cipher_suites: vec![0x000a, 0x002f],
            compression_methods: vec![0],
            extensions: Vec::new(),
        }
    }

    /// The encoding of `extension` alone: type, length, data.
    fn ext(extension: Extension) -> Vec<u8> {
        let hello = ClientHello { extensions: vec![extension], ..sslv3() };
        let message = hello.handshake_message().unwrap();
        // header 4 + version 2 + random 32 + session id 1 + ciphers 2+4 + compression 1+1 + extensions length 2
        let block = &message[49..];
        assert_eq!(usize::from(u16::from_be_bytes([message[47], message[48]])), block.len());
        block.to_vec()
    }

    #[test]
    fn sslv3_hello_without_extensions_omits_the_extensions_block() {
        let mut expected = vec![0x16, 0x03, 0x00, 0x00, 0x2f, 0x01, 0x00, 0x00, 0x2b, 0x03, 0x00];
        expected.extend([0xaa; 32]);
        expected.extend([0x00, 0x00, 0x04, 0x00, 0x0a, 0x00, 0x2f, 0x01, 0x00]);
        assert_eq!(sslv3().encode().unwrap(), expected);
    }

    #[test]
    fn handshake_message_is_the_record_payload() {
        let hello = sslv3();
        assert_eq!(hello.encode().unwrap()[5..], hello.handshake_message().unwrap());
    }

    #[test]
    fn session_id_and_compression_methods_are_length_prefixed() {
        let hello = ClientHello {
            record_version: 0x0301,
            version: 0x0303,
            session_id: vec![1, 2, 3],
            cipher_suites: vec![0xc02f],
            compression_methods: vec![1, 0],
            ..sslv3()
        };
        let message = hello.handshake_message().unwrap();
        assert_eq!(message[4..6], [0x03, 0x03]);
        assert_eq!(message[38..], [3, 1, 2, 3, 0x00, 0x02, 0xc0, 0x2f, 2, 1, 0]);
        assert_eq!(hello.encode().unwrap()[..3], [0x16, 0x03, 0x01]);
    }

    #[test]
    fn server_name_is_a_single_host_name_entry() {
        assert_eq!(
            ext(Extension::ServerName("a.io".into())),
            [0x00, 0x00, 0x00, 0x09, 0x00, 0x07, 0x00, 0x00, 0x04, b'a', b'.', b'i', b'o']
        );
    }

    #[test]
    fn supported_groups_and_signature_algorithms_are_u16_lists() {
        assert_eq!(
            ext(Extension::SupportedGroups(vec![0x001d, 0x11ec])),
            [0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x11, 0xec]
        );
        assert_eq!(
            ext(Extension::SignatureAlgorithms(vec![0x0403])),
            [0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03]
        );
    }

    #[test]
    fn supported_versions_has_a_one_byte_length() {
        assert_eq!(
            ext(Extension::SupportedVersions(vec![0x0304, 0x0303])),
            [0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]
        );
    }

    #[test]
    fn key_share_entries_carry_group_and_key() {
        let shares = vec![
            KeyShareEntry { group: 0x001d, key_exchange: vec![9; 3] },
            KeyShareEntry { group: 0x0017, key_exchange: vec![4] },
        ];
        assert_eq!(
            ext(Extension::KeyShare(shares)),
            [0x00, 0x33, 0x00, 0x0e, 0x00, 0x0c, 0x00, 0x1d, 0x00, 0x03, 9, 9, 9, 0x00, 0x17, 0x00, 0x01, 4]
        );
        assert_eq!(ext(Extension::KeyShare(Vec::new())), [0x00, 0x33, 0x00, 0x02, 0x00, 0x00]);
    }

    #[test]
    fn ec_point_formats_and_renegotiation_info_have_one_byte_lengths() {
        assert_eq!(ext(Extension::EcPointFormats(vec![0])), [0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
        assert_eq!(ext(Extension::RenegotiationInfo(Vec::new())), [0xff, 0x01, 0x00, 0x01, 0x00]);
        assert_eq!(ext(Extension::RenegotiationInfo(vec![7, 8])), [0xff, 0x01, 0x00, 0x03, 0x02, 7, 8]);
    }

    #[test]
    fn padding_and_raw_extensions() {
        assert_eq!(ext(Extension::Padding(3)), [0x00, 0x15, 0x00, 0x03, 0, 0, 0]);
        assert_eq!(ext(Extension::Raw { kind: 0x0012, data: Vec::new() }), [0x00, 0x12, 0x00, 0x00]);
        assert_eq!(
            ext(Extension::Raw { kind: 0x0005, data: vec![1, 0, 0, 0, 0] }),
            [0x00, 0x05, 0x00, 0x05, 1, 0, 0, 0, 0]
        );
    }

    #[test]
    fn extensions_keep_their_order() {
        let hello = ClientHello {
            extensions: vec![Extension::Padding(0), Extension::EcPointFormats(vec![0])],
            ..sslv3()
        };
        let message = hello.handshake_message().unwrap();
        assert_eq!(message[47..], [0x00, 0x0a, 0x00, 0x15, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    }

    #[test]
    fn long_hellos_are_split_into_records_of_at_most_two_to_the_fourteen_bytes() {
        let hello = ClientHello { extensions: vec![Extension::Padding(20_000)], ..sslv3() };
        let message = hello.handshake_message().unwrap();
        let records = hello.encode().unwrap();
        let first = &records[..5 + MAX_FRAGMENT_LEN];
        assert_eq!(first[..5], [0x16, 0x03, 0x00, 0x40, 0x00]);
        let second = &records[5 + MAX_FRAGMENT_LEN..];
        let rest = message.len() - MAX_FRAGMENT_LEN;
        assert_eq!(second[..3], [0x16, 0x03, 0x00]);
        assert_eq!(usize::from(u16::from_be_bytes([second[3], second[4]])), rest);
        assert_eq!([&first[5..], &second[5..]].concat(), message);
    }

    #[test]
    fn handshake_length_is_24_bit() {
        let hello = ClientHello { extensions: vec![Extension::Padding(60_000)], ..sslv3() };
        let message = hello.handshake_message().unwrap();
        let len = usize::from(message[1]) << 16 | usize::from(message[2]) << 8 | usize::from(message[3]);
        assert_eq!(len, message.len() - 4);
    }

    #[test]
    fn oversized_fields_are_rejected() {
        let cases = [
            (ClientHello { session_id: vec![0; 33], ..sslv3() }, "session_id", 33, 32),
            (ClientHello { cipher_suites: vec![0; 32_768], ..sslv3() }, "cipher_suites", 65_536, 65_535),
            (ClientHello { compression_methods: vec![0; 256], ..sslv3() }, "compression_methods", 256, 255),
            (
                ClientHello { extensions: vec![Extension::Padding(65_536)], ..sslv3() },
                "extension data",
                65_536,
                65_535,
            ),
            (
                ClientHello {
                    extensions: vec![Extension::Padding(40_000), Extension::Padding(40_000)],
                    ..sslv3()
                },
                "extensions",
                80_008,
                65_535,
            ),
            (
                ClientHello { extensions: vec![Extension::SupportedVersions(vec![0; 128])], ..sslv3() },
                "supported_versions",
                256,
                255,
            ),
        ];
        for (hello, field, len, max) in cases {
            let error = hello.encode().unwrap_err();
            assert_eq!(error, EncodeError { field, len, max });
        }
        assert_eq!(
            EncodeError { field: "session_id", len: 33, max: 32 }.to_string(),
            "ClientHello session_id too long: 33 bytes (max 32)"
        );
    }

    /// rustls' server side must accept what we build as a well-formed `ClientHello`.
    #[test]
    fn rustls_parses_a_tls13_hello() {
        let hello = ClientHello {
            record_version: 0x0301,
            version: 0x0303,
            random: [7; 32],
            session_id: vec![1; 32],
            cipher_suites: vec![0x1301, 0x1302, 0xc02f, 0x00ff],
            compression_methods: vec![0],
            extensions: vec![
                Extension::ServerName("example.com".into()),
                Extension::SupportedGroups(vec![0x001d, 0x0017]),
                Extension::EcPointFormats(vec![0]),
                Extension::SignatureAlgorithms(vec![0x0403, 0x0804]),
                Extension::SupportedVersions(vec![0x0304, 0x0303]),
                Extension::KeyShare(vec![KeyShareEntry { group: 0x001d, key_exchange: vec![9; 32] }]),
                Extension::RenegotiationInfo(Vec::new()),
                Extension::Padding(100),
            ],
        };
        let mut acceptor = rustls::server::Acceptor::default();
        let bytes = hello.encode().unwrap();
        acceptor.read_tls(&mut bytes.as_slice()).unwrap();
        let accepted = acceptor.accept().unwrap().expect("complete ClientHello");
        let parsed = accepted.client_hello();
        assert_eq!(parsed.server_name(), Some("example.com"));
        let suites: Vec<u16> = parsed.cipher_suites().iter().map(|s| u16::from(*s)).collect();
        assert_eq!(suites, [0x1301, 0x1302, 0xc02f, 0x00ff]);
        let schemes: Vec<u16> = parsed.signature_schemes().iter().map(|s| u16::from(*s)).collect();
        assert_eq!(schemes, [0x0403, 0x0804]);
        let groups: Vec<u16> = parsed.named_groups().unwrap().iter().map(|g| u16::from(*g)).collect();
        assert_eq!(groups, [0x001d, 0x0017]);
    }
}

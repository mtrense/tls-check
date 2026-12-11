//! Parser for the server's first answer to a `ClientHello`: `ServerHello` (RFC 5246 §7.4.1.3, RFC 8446
//! §4.1.3, `SSLv3` RFC 6101 §5.6.1.3), `HelloRetryRequest` (RFC 8446 §4.1.4) or an alert (RFC 8446 §6).
//!
//! The prober never completes a handshake: [`ServerResponse::parse`] reads only the first handshake message
//! and ignores whatever follows it; [`ServerFlight::parse`] reads on to the TLS ≤ 1.2 `ServerKeyExchange`
//! for the key exchange group or DH parameters.

use std::fmt;

use tls_check_model::registry::{Authentication, CipherSuite, KeyExchange};

use crate::client_hello::KeyShareEntry;

pub(crate) const CONTENT_TYPE_ALERT: u8 = 21;
pub(crate) const CONTENT_TYPE_HANDSHAKE: u8 = 22;
const HANDSHAKE_SERVER_HELLO: u8 = 2;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_KEY_SHARE: u16 = 51;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;
/// Longest record fragment a peer may send (2^14 plus the expansion allowed for compressed/encrypted
/// records, RFC 5246 §6.2.3); anything longer is not TLS.
pub(crate) const MAX_RECORD_LEN: usize = (1 << 14) + 2048;

/// `ServerHello.random` of a `HelloRetryRequest`: SHA-256 of `"HelloRetryRequest"` (RFC 8446 §4.1.3).
pub const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2,
    0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// The server's answer to a `ClientHello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerResponse {
    ServerHello(ServerHello),
    /// A `ServerHello` carrying [`HELLO_RETRY_REQUEST_RANDOM`]: the server wants another `ClientHello`
    /// (TLS 1.3 is supported, the offered key shares did not fit).
    HelloRetryRequest(ServerHello),
    Alert(Alert),
}

/// A `ServerHello` (or `HelloRetryRequest`) as received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    /// Version in the header of the first record.
    pub record_version: u16,
    /// `server_version` / `legacy_version` (`0x0303` for TLS 1.3, see [`ServerHello::selected_version`]).
    pub version: u16,
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub cipher_suite: u16,
    pub compression_method: u8,
    /// Extensions in wire order; empty when the server sent no extensions block (`SSLv3` style).
    pub extensions: Vec<RawExtension>,
}

/// A server extension, `data` undecoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawExtension {
    pub kind: u16,
    pub data: Vec<u8>,
}

/// A TLS alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Alert {
    /// `1` = warning, `2` = fatal.
    pub level: u8,
    pub description: u8,
}

/// The bytes received are not a well-formed answer to a `ClientHello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// A record of a type other than handshake or alert (e.g. an HTTP or `SSLv2` reply).
    UnexpectedContentType(u8),
    /// A handshake message other than `ServerHello` came first.
    UnexpectedMessage(u8),
    /// A record longer than TLS allows.
    RecordTooLong(usize),
    /// A field is truncated, too long or inconsistent; names the field.
    Malformed(&'static str),
    /// The `ServerKeyExchange` parameters are truncated or invalid.
    MalformedKeyExchange,
    /// The `Certificate` message is truncated or inconsistent.
    MalformedCertificate,
    /// The answer to an `SSLv2` hello is malformed; names the problem.
    Ssl2(&'static str),
    /// The encrypted TLS 1.3 handshake cannot be read (unusable key share or suite, decryption failed).
    Tls13(&'static str),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::UnexpectedContentType(kind) => write!(f, "not a TLS record (content type {kind})"),
            ParseError::UnexpectedMessage(kind) => {
                write!(f, "expected ServerHello, got handshake message type {kind}")
            }
            ParseError::RecordTooLong(len) => write!(f, "TLS record too long: {len} bytes"),
            ParseError::Malformed(field) => write!(f, "malformed ServerHello: {field}"),
            ParseError::MalformedKeyExchange => f.write_str("malformed ServerKeyExchange"),
            ParseError::MalformedCertificate => f.write_str("malformed Certificate message"),
            ParseError::Ssl2(problem) => write!(f, "malformed SSLv2 answer: {problem}"),
            ParseError::Tls13(reason) => write!(f, "encrypted TLS 1.3 handshake: {reason}"),
        }
    }
}

impl std::error::Error for ParseError {}

impl ServerResponse {
    /// Parses the server's answer from the start of `received` (everything read so far).
    ///
    /// `Ok(None)`: incomplete, read more and call again with all bytes received.
    ///
    /// # Errors
    ///
    /// When the bytes cannot be the answer to a `ClientHello`, see [`ParseError`].
    pub fn parse(received: &[u8]) -> Result<Option<ServerResponse>, ParseError> {
        let walked = walk(received, |record_version, _, body| {
            ServerHello::parse(record_version, body).map(|hello| Some(hello.into_response()))
        })?;
        Ok(walked.map(|walked| match walked {
            Walked::Alert(alert) => ServerResponse::Alert(alert),
            Walked::Done(response) => response,
        }))
    }
}

/// The server's answer to a `ClientHello` up to its key exchange parameters: for TLS ≤ 1.2 the messages
/// after the `ServerHello` are read up to the `ServerKeyExchange` (or `ServerHelloDone`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerFlight {
    pub response: ServerResponse,
    /// The ECDHE/DHE parameters of the `ServerKeyExchange`; `None` for an alert, a `HelloRetryRequest`,
    /// TLS 1.3 (encrypted after the `ServerHello`) and key exchanges without (parsed) parameters.
    pub key_exchange: Option<ServerKeyExchange>,
    /// TLS 1.2: the signature algorithm the `ServerKeyExchange` is signed with (`signature_algorithms`
    /// code point); `None` before TLS 1.2 (no algorithm field), for anonymous suites and whenever
    /// `key_exchange` is not `NamedCurve`/`FiniteField`.
    pub signature_scheme: Option<u16>,
}

/// Key exchange parameters of a TLS ≤ 1.2 `ServerKeyExchange` (RFC 8422 §5.4, RFC 5246 §7.4.3); the public
/// value and signature are not kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerKeyExchange {
    /// ECDHE on a named curve (`supported_groups` code point).
    NamedCurve(u16),
    /// ECDHE on explicit curve parameters: `curve_type` 1 (`explicit_prime`) or 2 (`explicit_char2`).
    ExplicitCurve(u8),
    /// DHE: prime `p` and generator `g`, big-endian as sent.
    FiniteField { prime: Vec<u8>, generator: Vec<u8> },
}

const HANDSHAKE_SERVER_KEY_EXCHANGE: u8 = 12;
const HANDSHAKE_SERVER_HELLO_DONE: u8 = 14;
const CURVE_TYPE_NAMED: u8 = 3;

impl ServerFlight {
    /// Parses the server's answer from the start of `received` like [`ServerResponse::parse`], but reads
    /// on to the `ServerKeyExchange` after a TLS ≤ 1.2 `ServerHello`.
    ///
    /// # Errors
    ///
    /// See [`ParseError`]; also when the `ServerKeyExchange` is malformed.
    pub fn parse(received: &[u8]) -> Result<Option<ServerFlight>, ParseError> {
        let mut first: Option<ServerHello> = None;
        let walked = walk(received, |record_version, kind, body| {
            let Some(hello) = first.take() else {
                let hello = ServerHello::parse(record_version, body)?;
                if hello.is_hello_retry_request() || hello.selected_version() > TLS12 {
                    return Ok(Some(ServerFlight {
                        response: hello.into_response(),
                        key_exchange: None,
                        signature_scheme: None,
                    }));
                }
                first = Some(hello);
                return Ok(None);
            };
            let (key_exchange, signature_scheme) = match kind {
                HANDSHAKE_SERVER_KEY_EXCHANGE => {
                    ServerKeyExchange::parse(hello.selected_version(), hello.cipher_suite, body)?
                }
                HANDSHAKE_SERVER_HELLO_DONE => (None, None),
                _ => {
                    first = Some(hello);
                    return Ok(None);
                }
            };
            Ok(Some(ServerFlight {
                response: ServerResponse::ServerHello(hello),
                key_exchange,
                signature_scheme,
            }))
        })?;
        Ok(walked.map(|walked| match walked {
            Walked::Alert(alert) => ServerFlight {
                response: ServerResponse::Alert(alert),
                key_exchange: None,
                signature_scheme: None,
            },
            Walked::Done(flight) => flight,
        }))
    }
}

impl ServerHello {
    /// Parses the server's answer from the start of `received` like [`ServerResponse::parse`], but reads
    /// on to the `ServerHelloDone` after a TLS ≤ 1.2 `ServerHello` (whatever comes in between is skipped).
    ///
    /// # Errors
    ///
    /// See [`ParseError`].
    pub(crate) fn parse_through_hello_done(received: &[u8]) -> Result<Option<ServerResponse>, ParseError> {
        Ok(CertificateFlight::parse_through_hello_done(received)?.map(|flight| flight.response))
    }
}

impl ServerKeyExchange {
    /// The parameters and (TLS 1.2) signature algorithm; `None` parameters when the suite's key exchange
    /// is not ECDHE/DHE (or the suite is unknown).
    fn parse(
        version: u16,
        cipher_suite: u16,
        body: &[u8],
    ) -> Result<(Option<ServerKeyExchange>, Option<u16>), ParseError> {
        let malformed = |_| ParseError::MalformedKeyExchange;
        let mut reader = Reader(body);
        let Some(suite) = CipherSuite::from_id(cipher_suite) else { return Ok((None, None)) };
        let params = match suite.kx {
            KeyExchange::Ecdhe => match reader.u8("curve_type").map_err(malformed)? {
                CURVE_TYPE_NAMED => {
                    let curve = reader.u16("named_curve").map_err(malformed)?;
                    reader.u8_prefixed("point").map_err(malformed)?;
                    ServerKeyExchange::NamedCurve(curve)
                }
                curve_type @ (1 | 2) => {
                    return Ok((Some(ServerKeyExchange::ExplicitCurve(curve_type)), None));
                }
                _ => return Err(ParseError::MalformedKeyExchange),
            },
            KeyExchange::Dhe => {
                let prime = reader.u16_prefixed("dh_p").map_err(malformed)?;
                let generator = reader.u16_prefixed("dh_g").map_err(malformed)?;
                if prime.is_empty() || generator.is_empty() {
                    return Err(ParseError::MalformedKeyExchange);
                }
                reader.u16_prefixed("dh_Ys").map_err(malformed)?;
                ServerKeyExchange::FiniteField { prime: prime.to_vec(), generator: generator.to_vec() }
            }
            _ => return Ok((None, None)),
        };
        if version < TLS12 || suite.auth == Authentication::Anonymous {
            return Ok((Some(params), None));
        }
        let scheme = reader.u16("signature algorithm").map_err(malformed)?;
        reader.u16_prefixed("signature").map_err(malformed)?;
        Ok((Some(params), Some(scheme)))
    }

    /// Size of the DH prime in bits (leading zero bits not counted); `None` for ECDHE.
    pub fn prime_bits(&self) -> Option<u32> {
        let ServerKeyExchange::FiniteField { prime, .. } = self else { return None };
        let Some(at) = prime.iter().position(|byte| *byte != 0) else { return Some(0) };
        let bytes = u32::try_from(prime.len() - at).ok()?;
        Some(bytes * 8 - prime[at].leading_zeros())
    }
}

const TLS12: u16 = 0x0303;
const HANDSHAKE_CERTIFICATE: u8 = 11;

/// The server's answer to a TLS ≤ 1.2 `ClientHello` up to its `Certificate` message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CertificateFlight {
    pub(crate) response: ServerResponse,
    /// The certificates (DER) of the `Certificate` message, leaf first; empty for an alert, a
    /// `HelloRetryRequest`, TLS 1.3 and a flight without `Certificate` (anonymous and PSK suites).
    pub(crate) certificates: Vec<Vec<u8>>,
}

impl CertificateFlight {
    /// Parses the server's answer from the start of `received`, reading on after a TLS ≤ 1.2 `ServerHello`
    /// to the `Certificate` message (or the `ServerKeyExchange`/`ServerHelloDone` without one).
    pub(crate) fn parse(received: &[u8]) -> Result<Option<CertificateFlight>, ParseError> {
        let mut first: Option<ServerHello> = None;
        let walked = walk(received, |record_version, kind, body| {
            let Some(hello) = first.take() else {
                let hello = ServerHello::parse(record_version, body)?;
                if hello.is_hello_retry_request() || hello.selected_version() > TLS12 {
                    return Ok(Some(CertificateFlight {
                        response: hello.into_response(),
                        certificates: Vec::new(),
                    }));
                }
                first = Some(hello);
                return Ok(None);
            };
            let certificates = match kind {
                HANDSHAKE_CERTIFICATE => tls12_certificates(body)?,
                HANDSHAKE_SERVER_KEY_EXCHANGE | HANDSHAKE_SERVER_HELLO_DONE => Vec::new(),
                _ => {
                    first = Some(hello);
                    return Ok(None);
                }
            };
            Ok(Some(CertificateFlight { response: ServerResponse::ServerHello(hello), certificates }))
        })?;
        Ok(walked.map(|walked| match walked {
            Walked::Alert(alert) => {
                CertificateFlight { response: ServerResponse::Alert(alert), certificates: Vec::new() }
            }
            Walked::Done(flight) => flight,
        }))
    }
}

impl CertificateFlight {
    /// Like [`CertificateFlight::parse`], but reads on to the `ServerHelloDone` after a TLS ≤ 1.2
    /// `ServerHello` (keeping the certificates of a `Certificate` message on the way).
    pub(crate) fn parse_through_hello_done(received: &[u8]) -> Result<Option<CertificateFlight>, ParseError> {
        let mut first: Option<ServerHello> = None;
        let mut certificates = Vec::new();
        let walked = walk(received, |record_version, kind, body| {
            let Some(hello) = first.take() else {
                let hello = ServerHello::parse(record_version, body)?;
                if hello.is_hello_retry_request() || hello.selected_version() > TLS12 {
                    return Ok(Some(CertificateFlight {
                        response: hello.into_response(),
                        certificates: Vec::new(),
                    }));
                }
                first = Some(hello);
                return Ok(None);
            };
            match kind {
                HANDSHAKE_SERVER_HELLO_DONE => {
                    return Ok(Some(CertificateFlight {
                        response: ServerResponse::ServerHello(hello),
                        certificates: std::mem::take(&mut certificates),
                    }));
                }
                HANDSHAKE_CERTIFICATE => certificates = tls12_certificates(body)?,
                _ => {}
            }
            first = Some(hello);
            Ok(None)
        })?;
        Ok(walked.map(|walked| match walked {
            Walked::Alert(alert) => {
                CertificateFlight { response: ServerResponse::Alert(alert), certificates: Vec::new() }
            }
            Walked::Done(flight) => flight,
        }))
    }
}

/// The certificates of a TLS ≤ 1.2 `Certificate` message body (RFC 5246 §7.4.2).
fn tls12_certificates(body: &[u8]) -> Result<Vec<Vec<u8>>, ParseError> {
    let malformed = |_| ParseError::MalformedCertificate;
    let mut message = Reader(body);
    let mut list = Reader(message.u24_prefixed("certificate_list").map_err(malformed)?);
    if !message.is_empty() {
        return Err(ParseError::MalformedCertificate);
    }
    let mut certificates = Vec::new();
    while !list.is_empty() {
        let der = list.u24_prefixed("ASN.1Cert").map_err(malformed)?;
        if der.is_empty() {
            return Err(ParseError::MalformedCertificate);
        }
        certificates.push(der.to_vec());
    }
    Ok(certificates)
}

/// How [`walk`] ended.
enum Walked<T> {
    /// The first record was an alert.
    Alert(Alert),
    /// The visitor was done.
    Done(T),
}

/// Reassembles the handshake messages from the records in `received` and hands each complete one to
/// `visit(version of the first record, message type, body)` until it returns `Some`; the first message must
/// be a `ServerHello`, an alert is only accepted as the first record. `Ok(None)`: incomplete.
fn walk<T>(
    received: &[u8],
    mut visit: impl FnMut(u16, u8, &[u8]) -> Result<Option<T>, ParseError>,
) -> Result<Option<Walked<T>>, ParseError> {
    let mut rest = received;
    let mut record_version = None;
    let mut handshake = Vec::new();
    let mut consumed = 0;
    loop {
        let Some(&content_type) = rest.first() else { return Ok(None) };
        if content_type != CONTENT_TYPE_HANDSHAKE && content_type != CONTENT_TYPE_ALERT {
            return Err(ParseError::UnexpectedContentType(content_type));
        }
        if !handshake.is_empty() && content_type != CONTENT_TYPE_HANDSHAKE {
            return Err(ParseError::Malformed("handshake record"));
        }
        let Some(header) = rest.get(..5) else { return Ok(None) };
        let version = u16::from_be_bytes([header[1], header[2]]);
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if len > MAX_RECORD_LEN {
            return Err(ParseError::RecordTooLong(len));
        }
        let Some(fragment) = rest.get(5..5 + len) else { return Ok(None) };
        rest = &rest[5 + len..];
        if content_type == CONTENT_TYPE_ALERT {
            let &[level, description] = fragment else { return Err(ParseError::Malformed("alert")) };
            return Ok(Some(Walked::Alert(Alert { level, description })));
        }
        if fragment.is_empty() {
            return Err(ParseError::Malformed("handshake record"));
        }
        let record_version = *record_version.get_or_insert(version);
        handshake.extend_from_slice(fragment);
        if handshake[0] != HANDSHAKE_SERVER_HELLO {
            return Err(ParseError::UnexpectedMessage(handshake[0]));
        }
        while let Some(header) = handshake.get(consumed..consumed + 4) {
            let kind = header[0];
            let body_len =
                usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]);
            let Some(body) = handshake.get(consumed + 4..consumed + 4 + body_len) else { break };
            consumed += 4 + body_len;
            if let Some(done) = visit(record_version, kind, body)? {
                return Ok(Some(Walked::Done(done)));
            }
        }
    }
}

/// Reads length-prefixed fields off the front of a byte slice.
pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn take(&mut self, len: usize, field: &'static str) -> Result<&'a [u8], ParseError> {
        if self.0.len() < len {
            return Err(ParseError::Malformed(field));
        }
        let (head, tail) = self.0.split_at(len);
        self.0 = tail;
        Ok(head)
    }

    pub(crate) fn u8(&mut self, field: &'static str) -> Result<u8, ParseError> {
        Ok(self.take(1, field)?[0])
    }

    pub(crate) fn u16(&mut self, field: &'static str) -> Result<u16, ParseError> {
        let bytes = self.take(2, field)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// Bytes with a one-byte length prefix.
    pub(crate) fn u8_prefixed(&mut self, field: &'static str) -> Result<&'a [u8], ParseError> {
        let len = self.u8(field)?;
        self.take(usize::from(len), field)
    }

    /// Bytes with a two-byte length prefix.
    pub(crate) fn u16_prefixed(&mut self, field: &'static str) -> Result<&'a [u8], ParseError> {
        let len = self.u16(field)?;
        self.take(usize::from(len), field)
    }

    /// Bytes with a three-byte length prefix.
    pub(crate) fn u24_prefixed(&mut self, field: &'static str) -> Result<&'a [u8], ParseError> {
        let len = self.take(3, field)?;
        self.take(usize::from(len[0]) << 16 | usize::from(len[1]) << 8 | usize::from(len[2]), field)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl ServerHello {
    pub(crate) fn parse(record_version: u16, body: &[u8]) -> Result<ServerHello, ParseError> {
        let mut reader = Reader(body);
        let version = reader.u16("version")?;
        let random: [u8; 32] =
            reader.take(32, "random")?.try_into().map_err(|_| ParseError::Malformed("random"))?;
        let session_id = reader.u8_prefixed("session_id")?;
        if session_id.len() > 32 {
            return Err(ParseError::Malformed("session_id"));
        }
        let cipher_suite = reader.u16("cipher_suite")?;
        let compression_method = reader.u8("compression_method")?;
        let mut extensions = Vec::new();
        if !reader.is_empty() {
            let mut block = Reader(reader.u16_prefixed("extensions")?);
            if !reader.is_empty() {
                return Err(ParseError::Malformed("extensions"));
            }
            while !block.is_empty() {
                let kind = block.u16("extension")?;
                let data = block.u16_prefixed("extension")?;
                extensions.push(RawExtension { kind, data: data.to_vec() });
            }
        }
        let hello = ServerHello {
            record_version,
            version,
            random,
            session_id: session_id.to_vec(),
            cipher_suite,
            compression_method,
            extensions,
        };
        hello.validate_extensions()?;
        Ok(hello)
    }

    /// Checks the extensions the accessors decode, so that they cannot fail on a parsed hello.
    fn validate_extensions(&self) -> Result<(), ParseError> {
        if self.extension(EXT_SUPPORTED_VERSIONS).is_some_and(|data| data.len() != 2) {
            return Err(ParseError::Malformed("supported_versions"));
        }
        if let Some(data) = self.extension(EXT_KEY_SHARE) {
            let valid = if self.is_hello_retry_request() {
                data.len() == 2
            } else {
                let mut reader = Reader(data);
                reader.u16("key_share").and_then(|_| reader.u16_prefixed("key_share")).is_ok()
                    && reader.is_empty()
            };
            if !valid {
                return Err(ParseError::Malformed("key_share"));
            }
        }
        if let Some(data) = self.extension(EXT_RENEGOTIATION_INFO) {
            let mut reader = Reader(data);
            if reader.u8_prefixed("renegotiation_info").is_err() || !reader.is_empty() {
                return Err(ParseError::Malformed("renegotiation_info"));
            }
        }
        Ok(())
    }

    pub(crate) fn into_response(self) -> ServerResponse {
        if self.is_hello_retry_request() {
            ServerResponse::HelloRetryRequest(self)
        } else {
            ServerResponse::ServerHello(self)
        }
    }

    /// Whether this is a `HelloRetryRequest` (random is [`HELLO_RETRY_REQUEST_RANDOM`]).
    pub fn is_hello_retry_request(&self) -> bool {
        self.random == HELLO_RETRY_REQUEST_RANDOM
    }

    /// Data of the first extension of type `kind`.
    pub fn extension(&self, kind: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|extension| extension.kind == kind)
            .map(|extension| extension.data.as_slice())
    }

    /// The negotiated version: `supported_versions` if present (TLS 1.3), else [`ServerHello::version`].
    pub fn selected_version(&self) -> u16 {
        match self.extension(EXT_SUPPORTED_VERSIONS) {
            Some(&[high, low]) => u16::from_be_bytes([high, low]),
            _ => self.version,
        }
    }

    /// The group of the `key_share` extension (selected key share, or the group a `HelloRetryRequest` asks
    /// for).
    pub fn key_share_group(&self) -> Option<u16> {
        match self.extension(EXT_KEY_SHARE)? {
            &[high, low, ..] => Some(u16::from_be_bytes([high, low])),
            _ => None,
        }
    }

    /// The server's key share (`None` for a `HelloRetryRequest`, which names the group only).
    pub fn key_share(&self) -> Option<KeyShareEntry> {
        if self.is_hello_retry_request() {
            return None;
        }
        let mut reader = Reader(self.extension(EXT_KEY_SHARE)?);
        let group = reader.u16("key_share").ok()?;
        let key_exchange = reader.u16_prefixed("key_share").ok()?.to_vec();
        Some(KeyShareEntry { group, key_exchange })
    }

    /// `renegotiated_connection` of `renegotiation_info` (empty in an initial handshake, RFC 5746); `None`
    /// when the server sent no `renegotiation_info`.
    pub fn renegotiation_info(&self) -> Option<&[u8]> {
        Reader(self.extension(EXT_RENEGOTIATION_INFO)?).u8_prefixed("renegotiation_info").ok()
    }
}

impl Alert {
    /// Name of the alert description (RFC 8446 §6, RFC 5246 §7.2, RFC 6101), `None` when unknown.
    pub fn name(&self) -> Option<&'static str> {
        Some(match self.description {
            0 => "close_notify",
            10 => "unexpected_message",
            20 => "bad_record_mac",
            21 => "decryption_failed",
            22 => "record_overflow",
            30 => "decompression_failure",
            40 => "handshake_failure",
            41 => "no_certificate",
            42 => "bad_certificate",
            43 => "unsupported_certificate",
            44 => "certificate_revoked",
            45 => "certificate_expired",
            46 => "certificate_unknown",
            47 => "illegal_parameter",
            48 => "unknown_ca",
            49 => "access_denied",
            50 => "decode_error",
            51 => "decrypt_error",
            60 => "export_restriction",
            70 => "protocol_version",
            71 => "insufficient_security",
            80 => "internal_error",
            86 => "inappropriate_fallback",
            90 => "user_canceled",
            100 => "no_renegotiation",
            109 => "missing_extension",
            110 => "unsupported_extension",
            111 => "certificate_unobtainable",
            112 => "unrecognized_name",
            113 => "bad_certificate_status_response",
            114 => "bad_certificate_hash_value",
            115 => "unknown_psk_identity",
            116 => "certificate_required",
            120 => "no_application_protocol",
            121 => "ech_required",
            _ => return None,
        })
    }
}

impl fmt::Display for Alert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.level {
            1 => f.write_str("warning alert ")?,
            2 => f.write_str("fatal alert ")?,
            level => write!(f, "level {level} alert ")?,
        }
        match self.name() {
            Some(name) => write!(f, "{name} ({})", self.description),
            None => write!(f, "{}", self.description),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client_hello::{ClientHello, Extension};

    /// Record of `content_type` and `version` around `fragment`.
    fn record(content_type: u8, version: u16, fragment: &[u8]) -> Vec<u8> {
        let mut out = vec![content_type];
        out.extend(version.to_be_bytes());
        out.extend(u16::try_from(fragment.len()).unwrap().to_be_bytes());
        out.extend(fragment);
        out
    }

    /// Handshake message of `kind` around `body`.
    fn message(kind: u8, body: &[u8]) -> Vec<u8> {
        let len = u32::try_from(body.len()).unwrap().to_be_bytes();
        let mut out = vec![kind];
        out.extend(&len[1..]);
        out.extend(body);
        out
    }

    /// `ServerHello` body; `extensions` `None` omits the block.
    fn hello_body(version: u16, random: [u8; 32], suite: u16, extensions: Option<&[u8]>) -> Vec<u8> {
        let mut body = version.to_be_bytes().to_vec();
        body.extend(random);
        body.extend([2, 0xee, 0xff]);
        body.extend(suite.to_be_bytes());
        body.push(0);
        if let Some(block) = extensions {
            body.extend(u16::try_from(block.len()).unwrap().to_be_bytes());
            body.extend(block);
        }
        body
    }

    fn ext(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut out = kind.to_be_bytes().to_vec();
        out.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
        out.extend(data);
        out
    }

    fn hello(response: ServerResponse) -> ServerHello {
        match response {
            ServerResponse::ServerHello(hello) => hello,
            other => panic!("expected ServerHello, got {other:?}"),
        }
    }

    #[test]
    fn sslv3_server_hello_without_extensions() {
        let bytes = record(22, 0x0300, &message(2, &hello_body(0x0300, [5; 32], 0x000a, None)));
        let parsed = hello(ServerResponse::parse(&bytes).unwrap().unwrap());
        assert_eq!(
            parsed,
            ServerHello {
                record_version: 0x0300,
                version: 0x0300,
                random: [5; 32],
                session_id: vec![0xee, 0xff],
                cipher_suite: 0x000a,
                compression_method: 0,
                extensions: Vec::new(),
            }
        );
        assert_eq!(parsed.selected_version(), 0x0300);
        assert_eq!(parsed.renegotiation_info(), None);
        assert_eq!(parsed.key_share_group(), None);
        assert!(!parsed.is_hello_retry_request());
    }

    #[test]
    fn tls12_server_hello_with_extensions_followed_by_more_messages() {
        let block = [ext(0xff01, &[0]), ext(11, &[1, 0])].concat();
        let mut flight = message(2, &hello_body(0x0303, [1; 32], 0xc02f, Some(&block)));
        flight.extend(message(11, &[0, 0, 0])); // Certificate in the same record, ignored
        let bytes = record(22, 0x0303, &flight);
        let parsed = hello(ServerResponse::parse(&bytes).unwrap().unwrap());
        assert_eq!(parsed.selected_version(), 0x0303);
        assert_eq!(parsed.cipher_suite, 0xc02f);
        assert_eq!(parsed.renegotiation_info(), Some(&[][..]));
        assert_eq!(parsed.extension(11), Some(&[1, 0][..]));
        assert_eq!(parsed.extension(12), None);
        assert_eq!(
            parsed.extensions,
            [RawExtension { kind: 0xff01, data: vec![0] }, RawExtension { kind: 11, data: vec![1, 0] }]
        );
    }

    #[test]
    fn tls13_server_hello_selects_version_and_key_share() {
        let mut share = vec![0x00, 0x1d, 0x00, 0x03];
        share.extend([9, 9, 9]);
        let block = [ext(43, &[0x03, 0x04]), ext(51, &share)].concat();
        let bytes = record(22, 0x0303, &message(2, &hello_body(0x0303, [1; 32], 0x1301, Some(&block))));
        let parsed = hello(ServerResponse::parse(&bytes).unwrap().unwrap());
        assert_eq!(parsed.version, 0x0303);
        assert_eq!(parsed.selected_version(), 0x0304);
        assert_eq!(parsed.key_share_group(), Some(0x001d));
        assert_eq!(parsed.key_share(), Some(KeyShareEntry { group: 0x001d, key_exchange: vec![9, 9, 9] }));
    }

    #[test]
    fn hello_retry_request_names_the_group_only() {
        let block = [ext(43, &[0x03, 0x04]), ext(51, &[0x11, 0xec]), ext(44, &[0, 2, 7, 7])].concat();
        let body = hello_body(0x0303, HELLO_RETRY_REQUEST_RANDOM, 0x1302, Some(&block));
        let bytes = record(22, 0x0303, &message(2, &body));
        let ServerResponse::HelloRetryRequest(retry) = ServerResponse::parse(&bytes).unwrap().unwrap() else {
            panic!("expected HelloRetryRequest");
        };
        assert!(retry.is_hello_retry_request());
        assert_eq!(retry.selected_version(), 0x0304);
        assert_eq!(retry.key_share_group(), Some(0x11ec));
        assert_eq!(retry.key_share(), None);
        assert_eq!(retry.extension(44), Some(&[0, 2, 7, 7][..]));
    }

    #[test]
    fn alerts() {
        let bytes = record(21, 0x0301, &[2, 40]);
        let response = ServerResponse::parse(&bytes).unwrap().unwrap();
        let alert = Alert { level: 2, description: 40 };
        assert_eq!(response, ServerResponse::Alert(alert));
        assert_eq!(alert.name(), Some("handshake_failure"));
        assert_eq!(alert.to_string(), "fatal alert handshake_failure (40)");
        let warning = Alert { level: 1, description: 112 };
        assert_eq!(warning.to_string(), "warning alert unrecognized_name (112)");
        let unknown = Alert { level: 9, description: 200 };
        assert_eq!(unknown.name(), None);
        assert_eq!(unknown.to_string(), "level 9 alert 200");
        for (description, name) in [
            (41, "no_certificate"),
            (70, "protocol_version"),
            (71, "insufficient_security"),
            (86, "inappropriate_fallback"),
            (109, "missing_extension"),
            (120, "no_application_protocol"),
        ] {
            assert_eq!(Alert { level: 2, description }.name(), Some(name));
        }
    }

    #[test]
    fn every_registered_alert_has_a_distinct_name() {
        let names: std::collections::BTreeSet<_> =
            (0..=255).filter_map(|description| Alert { level: 2, description }.name()).collect();
        assert_eq!(names.len(), 35);
    }

    #[test]
    fn incomplete_input_asks_for_more() {
        let block = [ext(43, &[0x03, 0x04])].concat();
        let bytes = record(22, 0x0303, &message(2, &hello_body(0x0303, [1; 32], 0x1301, Some(&block))));
        for len in 0..bytes.len() {
            assert_eq!(ServerResponse::parse(&bytes[..len]), Ok(None), "prefix of {len} bytes");
        }
        assert_eq!(ServerResponse::parse(&record(21, 0x0303, &[2, 40])[..6]), Ok(None));
    }

    #[test]
    fn server_hello_split_across_records() {
        let hello_message = message(2, &hello_body(0x0303, [3; 32], 0x009c, None));
        // split inside the body and inside the handshake header
        for at in [10, 2] {
            let (first, second) = hello_message.split_at(at);
            let bytes = [record(22, 0x0303, first), record(22, 0x0302, second)].concat();
            let parsed = hello(ServerResponse::parse(&bytes).unwrap().unwrap());
            assert_eq!(parsed.cipher_suite, 0x009c);
            assert_eq!(parsed.record_version, 0x0303, "version of the first record");
            assert_eq!(ServerResponse::parse(&bytes[..bytes.len() - 1]), Ok(None));
        }
    }

    #[test]
    fn not_tls() {
        assert_eq!(
            ServerResponse::parse(b"HTTP/1.1 400 Bad Request\r\n"),
            Err(ParseError::UnexpectedContentType(b'H'))
        );
        assert_eq!(
            ServerResponse::parse(&record(23, 0x0303, &[1, 2])),
            Err(ParseError::UnexpectedContentType(23))
        );
        assert_eq!(ServerResponse::parse(&[22, 3, 3, 0x48, 0x01]), Err(ParseError::RecordTooLong(0x4801)));
        assert_eq!(
            ServerResponse::parse(&record(22, 0x0303, &message(11, &[0, 0, 0]))),
            Err(ParseError::UnexpectedMessage(11))
        );
    }

    #[test]
    fn malformed_messages() {
        let malformed = |bytes: &[u8]| match ServerResponse::parse(bytes) {
            Err(ParseError::Malformed(field)) => field,
            other => panic!("expected Malformed, got {other:?}"),
        };
        let hello = |body: &[u8]| record(22, 0x0303, &message(2, body));
        let ok = hello_body(0x0303, [1; 32], 0x1301, None);
        assert_eq!(malformed(&record(21, 0x0303, &[2])), "alert");
        assert_eq!(malformed(&record(21, 0x0303, &[2, 40, 0])), "alert");
        assert_eq!(malformed(&record(22, 0x0303, &[])), "handshake record");
        assert_eq!(malformed(&hello(&ok[..30])), "random");
        assert_eq!(malformed(&hello(&ok[..34])), "session_id");
        assert_eq!(malformed(&hello(&ok[..37])), "cipher_suite");
        assert_eq!(malformed(&hello(&ok[..39])), "compression_method");
        assert_eq!(malformed(&hello(&[ok.as_slice(), &[0]].concat())), "extensions");
        assert_eq!(malformed(&hello(&[ok.as_slice(), &[0, 5, 0, 1, 0]].concat())), "extensions");
        assert_eq!(malformed(&hello(&[ok.as_slice(), &[0, 0, 9]].concat())), "extensions");
        assert_eq!(malformed(&hello(&[ok.as_slice(), &[0, 1, 0]].concat())), "extension");
        assert_eq!(malformed(&hello(&[ok.as_slice(), &[0, 4, 0, 1, 0, 1]].concat())), "extension");
        let with = |extension: Vec<u8>, random: [u8; 32]| {
            let block = extension;
            hello(&hello_body(0x0303, random, 0x1301, Some(&block)))
        };
        let mut session_id_too_long = ok.clone();
        session_id_too_long[34] = 33;
        session_id_too_long.extend([0; 33]);
        assert_eq!(malformed(&hello(&session_id_too_long)), "session_id");
        assert_eq!(malformed(&with(ext(43, &[3]), [1; 32])), "supported_versions");
        assert_eq!(malformed(&with(ext(51, &[0, 0x1d, 0, 2, 1]), [1; 32])), "key_share");
        assert_eq!(malformed(&with(ext(51, &[0, 0x1d]), [1; 32])), "key_share");
        assert_eq!(malformed(&with(ext(51, &[0, 0x1d, 0]), HELLO_RETRY_REQUEST_RANDOM)), "key_share");
        assert_eq!(malformed(&with(ext(0xff01, &[1]), [1; 32])), "renegotiation_info");
        // an alert in the middle of a split handshake message
        let hello_message = message(2, &ok);
        let bytes = [record(22, 0x0303, &hello_message[..10]), record(21, 0x0303, &[2, 40])].concat();
        assert_eq!(malformed(&bytes), "handshake record");
    }

    // ServerHello flight up to the ServerKeyExchange (TLS ≤ 1.2).

    /// `ServerKeyExchange` body with ECDHE `named_curve` `group` and a dummy point and signature.
    fn ecdhe_params(group: u16) -> Vec<u8> {
        [&[3][..], &group.to_be_bytes(), &[2, 4, 4], &[4, 3, 0, 1, 0xaa]].concat()
    }

    /// `ServerKeyExchange` body with DHE `prime`, generator 2, a dummy public value and signature.
    fn dhe_params(prime: &[u8]) -> Vec<u8> {
        let len = u16::try_from(prime.len()).unwrap().to_be_bytes();
        [&len[..], prime, &[0, 1, 2], &[0, 2, 7, 7], &[4, 1, 0, 1, 0xaa]].concat()
    }

    fn flight(bytes: &[u8]) -> ServerFlight {
        ServerFlight::parse(bytes).unwrap().expect("complete flight")
    }

    #[test]
    fn flight_reads_the_ecdhe_curve_after_the_certificate() {
        let mut messages = message(2, &hello_body(0x0303, [1; 32], 0xc02f, None));
        messages.extend(message(11, &[0, 0, 3, 0, 0, 0]));
        messages.extend(message(12, &ecdhe_params(0x0017)));
        // split across records at an arbitrary point
        let bytes = [record(22, 0x0303, &messages[..50]), record(22, 0x0303, &messages[50..])].concat();
        let parsed = flight(&bytes);
        assert_eq!(hello(parsed.response).cipher_suite, 0xc02f);
        assert_eq!(parsed.key_exchange, Some(ServerKeyExchange::NamedCurve(0x0017)));
        assert_eq!(parsed.signature_scheme, Some(0x0403));
        for len in 0..bytes.len() {
            assert_eq!(ServerFlight::parse(&bytes[..len]), Ok(None), "prefix of {len} bytes");
        }
        let done = [bytes.as_slice(), &record(22, 0x0303, &message(14, &[]))].concat();
        assert_eq!(flight(&done).key_exchange, Some(ServerKeyExchange::NamedCurve(0x0017)));
    }

    #[test]
    fn flight_reads_the_dh_prime() {
        let prime = [[0x7f].as_slice(), &[0xff; 127]].concat();
        let mut messages = message(2, &hello_body(0x0301, [1; 32], 0x0033, None));
        messages.extend(message(12, &dhe_params(&prime)));
        let parsed = flight(&record(22, 0x0301, &messages));
        let kx = parsed.key_exchange.unwrap();
        assert_eq!(kx, ServerKeyExchange::FiniteField { prime: prime.clone(), generator: vec![2] });
        assert_eq!(kx.prime_bits(), Some(1023));
        assert_eq!(parsed.signature_scheme, None, "no signature algorithm before TLS 1.2");
        assert_eq!(ServerKeyExchange::NamedCurve(0x0017).prime_bits(), None);
        let padded = ServerKeyExchange::FiniteField {
            prime: [&[0, 0, 1][..], &[0; 255]].concat(),
            generator: vec![2],
        };
        assert_eq!(padded.prime_bits(), Some(2041), "leading zero bytes do not count");
    }

    #[test]
    fn flight_reads_the_tls12_signature_algorithm() {
        let prime = [0xff; 64];
        let mut messages = message(2, &hello_body(0x0303, [1; 32], 0x009e, None));
        messages.extend(message(12, &dhe_params(&prime)));
        let parsed = flight(&record(22, 0x0303, &messages));
        assert_eq!(parsed.signature_scheme, Some(0x0401));
        // ECDH_anon: no signature at all
        let mut messages = message(2, &hello_body(0x0303, [1; 32], 0xc018, None));
        messages.extend(message(12, &[3, 0, 0x17, 1, 4]));
        let parsed = flight(&record(22, 0x0303, &messages));
        assert_eq!(parsed.key_exchange, Some(ServerKeyExchange::NamedCurve(0x0017)));
        assert_eq!(parsed.signature_scheme, None);
    }

    #[test]
    fn flight_explicit_curve() {
        let mut messages = message(2, &hello_body(0x0303, [1; 32], 0xc013, None));
        messages.extend(message(12, &[1, 0, 0]));
        let parsed = flight(&record(22, 0x0303, &messages));
        assert_eq!(parsed.key_exchange, Some(ServerKeyExchange::ExplicitCurve(1)));
        assert_eq!(parsed.signature_scheme, None, "explicit curve parameters are not parsed");
    }

    #[test]
    fn flight_without_key_exchange() {
        // RSA key transport: Certificate, ServerHelloDone
        let mut messages = message(2, &hello_body(0x0303, [1; 32], 0x002f, None));
        messages.extend(message(11, &[0, 0, 0]));
        messages.extend(message(14, &[]));
        assert_eq!(flight(&record(22, 0x0303, &messages)).key_exchange, None);
        // RSA_EXPORT with a temporary RSA key: not parsed
        let mut messages = message(2, &hello_body(0x0300, [1; 32], 0x0003, None));
        messages.extend(message(12, &[0, 1, 0xff, 0, 1, 3]));
        assert_eq!(flight(&record(22, 0x0300, &messages)).key_exchange, None);
    }

    #[test]
    fn through_hello_done_reads_the_whole_flight() {
        let mut messages = message(2, &hello_body(0x0303, [1; 32], 0xc02f, Some(&ext(15, &[1]))));
        messages.extend(message(11, &[0, 0, 4, 0, 0, 1, 0xaa]));
        messages.extend(message(12, &ecdhe_params(0x0017)));
        messages.extend(message(14, &[]));
        let bytes = [record(22, 0x0303, &messages[..60]), record(22, 0x0303, &messages[60..])].concat();
        for len in 0..bytes.len() {
            assert_eq!(
                ServerHello::parse_through_hello_done(&bytes[..len]),
                Ok(None),
                "prefix of {len} bytes"
            );
        }
        let parsed = hello(ServerHello::parse_through_hello_done(&bytes).unwrap().unwrap());
        assert_eq!((parsed.cipher_suite, parsed.extension(15)), (0xc02f, Some(&[1][..])));
    }

    #[test]
    fn certificates_through_hello_done() {
        let certificate = tls_check_testkit::raw::tls12_certificate(&[b"leaf", b"issuer"]);
        let mut messages = message(2, &hello_body(0x0303, [1; 32], 0x002f, None));
        messages.extend(message(11, &certificate));
        messages.extend(message(14, &[]));
        let bytes = [record(22, 0x0303, &messages[..50]), record(22, 0x0303, &messages[50..])].concat();
        for len in 0..bytes.len() {
            assert_eq!(CertificateFlight::parse_through_hello_done(&bytes[..len]), Ok(None), "{len} bytes");
        }
        let parsed = CertificateFlight::parse_through_hello_done(&bytes).unwrap().unwrap();
        assert_eq!(parsed.certificates, [b"leaf".to_vec(), b"issuer".to_vec()]);
        assert_eq!(hello(parsed.response).cipher_suite, 0x002f);
        // anonymous suite: no Certificate
        let mut messages = message(2, &hello_body(0x0303, [1; 32], 0x0034, None));
        messages.extend(message(12, &[0, 1, 0xff, 0, 1, 2, 0, 1, 1]));
        messages.extend(message(14, &[]));
        let parsed = CertificateFlight::parse_through_hello_done(&record(22, 0x0303, &messages)).unwrap();
        assert_eq!(parsed.unwrap().certificates, Vec::<Vec<u8>>::new());
        let alert = CertificateFlight::parse_through_hello_done(&record(21, 0x0303, &[2, 40])).unwrap();
        assert_eq!(
            alert,
            Some(CertificateFlight {
                response: ServerResponse::Alert(Alert { level: 2, description: 40 }),
                certificates: Vec::new()
            })
        );
        let mut messages = message(2, &hello_body(0x0303, [1; 32], 0x002f, None));
        messages.extend(message(11, &[0, 0, 9]));
        assert_eq!(
            CertificateFlight::parse_through_hello_done(&record(22, 0x0303, &messages)),
            Err(ParseError::MalformedCertificate)
        );
    }

    #[test]
    fn through_hello_done_ends_at_tls13_hello_retry_and_alert() {
        let block = ext(43, &[3, 4]);
        let tls13 = record(22, 0x0303, &message(2, &hello_body(0x0303, [1; 32], 0x1301, Some(&block))));
        let parsed = ServerHello::parse_through_hello_done(&tls13).unwrap().unwrap();
        assert_eq!(hello(parsed).selected_version(), 0x0304);
        let retry = record(
            22,
            0x0303,
            &message(2, &hello_body(0x0303, HELLO_RETRY_REQUEST_RANDOM, 0x1301, Some(&block))),
        );
        let parsed = ServerHello::parse_through_hello_done(&retry).unwrap().unwrap();
        assert!(matches!(parsed, ServerResponse::HelloRetryRequest(_)));
        let alert = ServerHello::parse_through_hello_done(&record(21, 0x0303, &[2, 40])).unwrap().unwrap();
        assert_eq!(alert, ServerResponse::Alert(Alert { level: 2, description: 40 }));
    }

    #[test]
    fn flight_ends_at_tls13_hello_retry_and_alert() {
        let block = ext(43, &[3, 4]);
        let tls13 = record(22, 0x0303, &message(2, &hello_body(0x0303, [1; 32], 0x1301, Some(&block))));
        let parsed = flight(&tls13);
        assert_eq!(hello(parsed.response).selected_version(), 0x0304);
        assert_eq!(parsed.key_exchange, None);
        let block = [ext(43, &[3, 4]), ext(51, &[0, 0x17])].concat();
        let retry = record(
            22,
            0x0303,
            &message(2, &hello_body(0x0303, HELLO_RETRY_REQUEST_RANDOM, 0x1301, Some(&block))),
        );
        assert!(matches!(flight(&retry).response, ServerResponse::HelloRetryRequest(_)));
        assert_eq!(
            flight(&record(21, 0x0303, &[2, 40])).response,
            ServerResponse::Alert(Alert { level: 2, description: 40 })
        );
    }

    #[test]
    fn flight_errors() {
        let hello_record = |suite| record(22, 0x0303, &message(2, &hello_body(0x0303, [1; 32], suite, None)));
        let with = |suite, kx: &[u8]| [hello_record(suite), record(22, 0x0303, &message(12, kx))].concat();
        let error = |bytes: &[u8]| ServerFlight::parse(bytes).unwrap_err();
        assert_eq!(error(&with(0xc02f, &[3, 0])), ParseError::MalformedKeyExchange);
        assert_eq!(error(&with(0xc02f, &[4, 0, 0x17])), ParseError::MalformedKeyExchange);
        assert_eq!(error(&with(0x0033, &[0, 0])), ParseError::MalformedKeyExchange, "empty prime");
        assert_eq!(error(&with(0x0033, &[0, 9, 1])), ParseError::MalformedKeyExchange);
        assert_eq!(error(&with(0x0033, &[0, 1, 0xff])), ParseError::MalformedKeyExchange, "no generator");
        let no_signature = [3, 0, 0x17, 1, 4];
        assert_eq!(error(&with(0xc02f, &no_signature)), ParseError::MalformedKeyExchange);
        let short_signature = [&no_signature[..], &[4, 1, 0, 2, 0xaa]].concat();
        assert_eq!(error(&with(0xc02f, &short_signature)), ParseError::MalformedKeyExchange);
        assert_eq!(
            error(&with(0xc02f, &[3, 0, 0x17, 2, 4])),
            ParseError::MalformedKeyExchange,
            "short point"
        );
        // an alert after the ServerHello
        let bytes = [hello_record(0xc02f), record(21, 0x0303, &[2, 80])].concat();
        assert_eq!(error(&bytes), ParseError::Malformed("handshake record"));
        assert_eq!(error(b"HTTP/1.1 400"), ParseError::UnexpectedContentType(72));
        assert_eq!(ParseError::MalformedKeyExchange.to_string(), "malformed ServerKeyExchange");
    }

    #[test]
    fn rustls_tls12_flight_names_the_curve() {
        let mut hello = client_hello(&[0x0303], &[0xc02b, 0xc02f], x25519_share());
        hello.extensions[1] = Extension::SupportedGroups(vec![0x0018, 0x0017]);
        let answer = rustls_answer(&hello);
        let parsed = flight(&answer);
        assert!([0xc02b, 0xc02f].contains(&self::hello(parsed.response).cipher_suite));
        let Some(ServerKeyExchange::NamedCurve(group)) = parsed.key_exchange else {
            panic!("named curve expected, got {:?}", parsed.key_exchange)
        };
        assert!([0x0017, 0x0018].contains(&group));
        // the self-signed test certificate has an ECDSA P-256 key
        assert_eq!(parsed.signature_scheme, Some(0x0403));
    }

    #[test]
    fn parse_error_messages() {
        assert_eq!(ParseError::UnexpectedContentType(72).to_string(), "not a TLS record (content type 72)");
        assert_eq!(
            ParseError::UnexpectedMessage(11).to_string(),
            "expected ServerHello, got handshake message type 11"
        );
        assert_eq!(ParseError::RecordTooLong(20_000).to_string(), "TLS record too long: 20000 bytes");
        assert_eq!(ParseError::Malformed("key_share").to_string(), "malformed ServerHello: key_share");
        assert_eq!(
            ParseError::Tls13("record decryption failed").to_string(),
            "encrypted TLS 1.3 handshake: record decryption failed"
        );
    }

    // Cross-checks against rustls' server side, answering ClientHellos built by `ClientHello`.

    fn rustls_answer(hello: &ClientHello) -> Vec<u8> {
        let identity = tls_check_testkit::self_signed(&["example.com"]);
        let config = rustls::ServerConfig::builder_with_protocol_versions(&[
            &rustls::version::TLS13,
            &rustls::version::TLS12,
        ])
        .with_no_client_auth()
        .with_single_cert(identity.chain, identity.key)
        .unwrap();
        let mut server = rustls::ServerConnection::new(std::sync::Arc::new(config)).unwrap();
        let bytes = hello.encode().unwrap();
        server.read_tls(&mut bytes.as_slice()).unwrap();
        let _ = server.process_new_packets(); // a rejected hello queues an alert
        let mut out = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut out).unwrap();
        }
        out
    }

    fn client_hello(versions: &[u16], suites: &[u16], shares: Vec<KeyShareEntry>) -> ClientHello {
        ClientHello {
            record_version: 0x0301,
            version: 0x0303,
            random: [7; 32],
            session_id: vec![1; 32],
            cipher_suites: suites.to_vec(),
            compression_methods: vec![0],
            extensions: vec![
                Extension::ServerName("example.com".into()),
                Extension::SupportedGroups(vec![0x001d, 0x0017]),
                Extension::EcPointFormats(vec![0]),
                Extension::SignatureAlgorithms(vec![0x0403, 0x0804, 0x0401]),
                Extension::SupportedVersions(versions.to_vec()),
                Extension::KeyShare(shares),
                Extension::RenegotiationInfo(Vec::new()),
            ],
        }
    }

    fn x25519_share() -> Vec<KeyShareEntry> {
        vec![KeyShareEntry { group: 0x001d, key_exchange: vec![9; 32] }]
    }

    #[test]
    fn rustls_tls13_server_hello() {
        let answer = rustls_answer(&client_hello(&[0x0304], &[0x1301, 0x1302], x25519_share()));
        let parsed = hello(ServerResponse::parse(&answer).unwrap().unwrap());
        assert_eq!(parsed.selected_version(), 0x0304);
        assert_eq!(parsed.session_id, [1; 32]);
        assert!([0x1301, 0x1302].contains(&parsed.cipher_suite));
        assert_eq!(parsed.key_share_group(), Some(0x001d));
        assert_eq!(parsed.key_share().unwrap().key_exchange.len(), 32);
    }

    #[test]
    fn rustls_hello_retry_request_for_an_empty_key_share() {
        let answer = rustls_answer(&client_hello(&[0x0304], &[0x1301], Vec::new()));
        let ServerResponse::HelloRetryRequest(retry) = ServerResponse::parse(&answer).unwrap().unwrap()
        else {
            panic!("expected HelloRetryRequest");
        };
        assert_eq!(retry.selected_version(), 0x0304);
        assert_eq!(retry.cipher_suite, 0x1301);
        assert!([0x001d, 0x0017].contains(&retry.key_share_group().unwrap()));
    }

    #[test]
    fn rustls_tls12_server_hello() {
        let answer = rustls_answer(&client_hello(&[0x0303], &[0xc02b, 0xc02c], x25519_share()));
        let parsed = hello(ServerResponse::parse(&answer).unwrap().unwrap());
        assert_eq!(parsed.selected_version(), 0x0303);
        assert_eq!(parsed.extension(EXT_SUPPORTED_VERSIONS), None);
        assert!([0xc02b, 0xc02c].contains(&parsed.cipher_suite));
        assert_eq!(parsed.renegotiation_info(), Some(&[][..]));
    }

    #[test]
    fn rustls_alert_for_no_common_cipher_suite() {
        let answer = rustls_answer(&client_hello(&[0x0303], &[0x000a], x25519_share()));
        assert_eq!(
            ServerResponse::parse(&answer).unwrap().unwrap(),
            ServerResponse::Alert(Alert { level: 2, description: 40 })
        );
    }
}

//! TLS 1.3 client side up to the server's `CertificateVerify`: ECDHE with the client's own key shares, the
//! handshake key schedule (RFC 8446 §7.1) and decryption of the server's handshake records (§5.2), so the
//! encrypted messages after the `ServerHello` (`EncryptedExtensions`, `Certificate`, `CertificateVerify`,
//! `Finished`) can be read. The handshake is never completed and nothing is verified (no `Finished` MAC,
//! no signature): the prober only looks at what the server chose.
//!
//! Supported: key shares x25519, secp256r1, secp384r1; suites `TLS_AES_128_GCM_SHA256`,
//! `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` ([`SUITES`], [`GROUPS`]).

use aws_lc_rs::aead::{
    AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey,
};
use aws_lc_rs::agreement::{self, ECDH_P256, ECDH_P384, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::{digest, hmac};

use crate::client_hello::KeyShareEntry;
use crate::server_hello::{Alert, ParseError, ServerHello, ServerResponse};

/// The suites whose handshake records can be decrypted.
pub(crate) const SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];
/// The groups [`KeyShares`] has keys for: x25519, secp256r1, secp384r1.
pub(crate) const GROUPS: [u16; 3] = [0x001d, 0x0017, 0x0018];

const CONTENT_TYPE_CHANGE_CIPHER_SPEC: u8 = 20;
const CONTENT_TYPE_ALERT: u8 = 21;
const CONTENT_TYPE_HANDSHAKE: u8 = 22;
const CONTENT_TYPE_APPLICATION_DATA: u8 = 23;
const HANDSHAKE_SERVER_HELLO: u8 = 2;
const HANDSHAKE_CERTIFICATE_VERIFY: u8 = 15;
const HANDSHAKE_FINISHED: u8 = 20;
const TLS13: u16 = 0x0304;
/// Longest TLS 1.3 ciphertext fragment (2^14 + 256, RFC 8446 §5.2).
const MAX_CIPHERTEXT_LEN: usize = (1 << 14) + 256;

/// The client's ephemeral private keys, one per group of [`GROUPS`].
pub(crate) struct KeyShares(Vec<(u16, PrivateKey)>);

impl KeyShares {
    /// Fresh random keys for every group of [`GROUPS`].
    pub(crate) fn generate() -> Result<KeyShares, String> {
        let algorithms = [&X25519, &ECDH_P256, &ECDH_P384];
        let keys = GROUPS
            .iter()
            .zip(algorithms)
            .map(|(group, algorithm)| {
                PrivateKey::generate(algorithm).map(|key| (*group, key)).map_err(|_| "key generation failed")
            })
            .collect::<Result<_, _>>()?;
        Ok(KeyShares(keys))
    }

    /// The `key_share` entries (public keys) to send.
    pub(crate) fn entries(&self) -> Vec<KeyShareEntry> {
        self.0
            .iter()
            .filter_map(|(group, key)| {
                let public = key.compute_public_key().ok()?;
                Some(KeyShareEntry { group: *group, key_exchange: public.as_ref().to_vec() })
            })
            .collect()
    }

    fn agree(&self, share: &KeyShareEntry) -> Result<Vec<u8>, ParseError> {
        let (_, key) = self
            .0
            .iter()
            .find(|(group, _)| *group == share.group)
            .ok_or(ParseError::Tls13("key share for a group that was not offered"))?;
        let peer = UnparsedPublicKey::new(key.algorithm(), &share.key_exchange);
        agreement::agree(key, peer, ParseError::Tls13("invalid server key share"), |secret| {
            Ok(secret.to_vec())
        })
    }
}

/// A handshake message, body without the 4-byte header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HandshakeMessage {
    pub(crate) kind: u8,
    pub(crate) body: Vec<u8>,
}

/// The server's answer to a TLS 1.3 `ClientHello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Tls13Flight {
    /// Nothing to decrypt: an alert, a `HelloRetryRequest` or a `ServerHello` for another version.
    Plain(ServerResponse),
    /// An alert after the `ServerHello` (encrypted or not).
    Alert(Alert),
    /// The decrypted handshake messages after the `ServerHello`, up to the `CertificateVerify` (or a
    /// `Finished` without one).
    Handshake { server_hello: ServerHello, messages: Vec<HandshakeMessage> },
}

impl Tls13Flight {
    /// The signature scheme of the `CertificateVerify`.
    pub(crate) fn certificate_verify_scheme(&self) -> Option<u16> {
        let Tls13Flight::Handshake { messages, .. } = self else { return None };
        let message = messages.iter().find(|m| m.kind == HANDSHAKE_CERTIFICATE_VERIFY)?;
        match message.body.as_slice() {
            &[high, low, ..] => Some(u16::from_be_bytes([high, low])),
            _ => None,
        }
    }
}

/// Parses (and decrypts) the server's answer from the start of `received`; `client_hello` is the
/// `ClientHello` handshake message as sent (for the transcript), `keys` hold its key shares.
/// `Ok(None)`: incomplete.
pub(crate) fn parse(
    client_hello: &[u8],
    keys: &KeyShares,
    received: &[u8],
) -> Result<Option<Tls13Flight>, ParseError> {
    let mut rest = received;
    let mut plain = Vec::new();
    let mut record_version = None;
    let server_hello_len = loop {
        if let Some(&content_type) = rest.first()
            && content_type != CONTENT_TYPE_HANDSHAKE
            && content_type != CONTENT_TYPE_ALERT
        {
            return Err(ParseError::UnexpectedContentType(content_type));
        }
        let Some(Record { content_type, version, fragment, rest: tail }) = next_record(rest)? else {
            return Ok(None);
        };
        rest = tail;
        match content_type {
            CONTENT_TYPE_ALERT if plain.is_empty() => {
                return alert(fragment).map(|a| Some(Tls13Flight::Plain(ServerResponse::Alert(a))));
            }
            CONTENT_TYPE_HANDSHAKE => {}
            CONTENT_TYPE_ALERT => return Err(ParseError::Malformed("handshake record")),
            other => return Err(ParseError::UnexpectedContentType(other)),
        }
        if fragment.is_empty() {
            return Err(ParseError::Malformed("handshake record"));
        }
        record_version.get_or_insert(version);
        plain.extend_from_slice(fragment);
        if plain[0] != HANDSHAKE_SERVER_HELLO {
            return Err(ParseError::UnexpectedMessage(plain[0]));
        }
        if let Some(len) = message_len(&plain)
            && plain.len() >= len
        {
            break len;
        }
    };
    let server_hello_message = &plain[..server_hello_len];
    let hello = ServerHello::parse(record_version.unwrap_or_default(), &server_hello_message[4..])?;
    if hello.is_hello_retry_request() || hello.selected_version() != TLS13 {
        return Ok(Some(Tls13Flight::Plain(hello.into_response())));
    }
    if plain.len() > server_hello_len {
        return Err(ParseError::Malformed("handshake record"));
    }
    let share = hello.key_share().ok_or(ParseError::Malformed("key_share"))?;
    let shared = keys.agree(&share)?;
    let transcript = [client_hello, server_hello_message].concat();
    let decrypter = Decrypter::new(hello.cipher_suite, &shared, &transcript)?;

    let mut handshake = Vec::new();
    let mut sequence = 0;
    while let Some(Record { content_type, fragment, rest: tail, .. }) = next_record(rest)? {
        let header = &rest[..5];
        rest = tail;
        match content_type {
            CONTENT_TYPE_CHANGE_CIPHER_SPEC => continue,
            CONTENT_TYPE_ALERT => return alert(fragment).map(|a| Some(Tls13Flight::Alert(a))),
            CONTENT_TYPE_APPLICATION_DATA => {}
            other => return Err(ParseError::UnexpectedContentType(other)),
        }
        if fragment.len() > MAX_CIPHERTEXT_LEN {
            return Err(ParseError::RecordTooLong(fragment.len()));
        }
        let (inner_type, content) = decrypter.open(sequence, header, fragment)?;
        sequence += 1;
        match inner_type {
            CONTENT_TYPE_HANDSHAKE => handshake.extend_from_slice(&content),
            CONTENT_TYPE_ALERT => return alert(&content).map(|a| Some(Tls13Flight::Alert(a))),
            other => return Err(ParseError::UnexpectedContentType(other)),
        }
        let messages = split_messages(&handshake);
        if messages.iter().any(|m| matches!(m.kind, HANDSHAKE_CERTIFICATE_VERIFY | HANDSHAKE_FINISHED)) {
            return Ok(Some(Tls13Flight::Handshake { server_hello: hello, messages }));
        }
    }
    Ok(None)
}

/// A record split off the front of the bytes received.
struct Record<'a> {
    content_type: u8,
    version: u16,
    fragment: &'a [u8],
    /// The bytes after the record.
    rest: &'a [u8],
}

/// The first record of `bytes`; `None` = incomplete.
fn next_record(bytes: &[u8]) -> Result<Option<Record<'_>>, ParseError> {
    let Some(header) = bytes.get(..5) else { return Ok(None) };
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if len > MAX_CIPHERTEXT_LEN + 2048 {
        return Err(ParseError::RecordTooLong(len));
    }
    let Some(fragment) = bytes.get(5..5 + len) else { return Ok(None) };
    Ok(Some(Record {
        content_type: header[0],
        version: u16::from_be_bytes([header[1], header[2]]),
        fragment,
        rest: &bytes[5 + len..],
    }))
}

fn alert(fragment: &[u8]) -> Result<Alert, ParseError> {
    let &[level, description] = fragment else { return Err(ParseError::Malformed("alert")) };
    Ok(Alert { level, description })
}

/// Length of the handshake message at the start of `bytes` incl. its header, once the header is complete.
fn message_len(bytes: &[u8]) -> Option<usize> {
    let header = bytes.get(..4)?;
    Some(4 + (usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3])))
}

/// The complete handshake messages at the start of `bytes`.
fn split_messages(mut bytes: &[u8]) -> Vec<HandshakeMessage> {
    let mut messages = Vec::new();
    while let Some(len) = message_len(bytes)
        && bytes.len() >= len
    {
        messages.push(HandshakeMessage { kind: bytes[0], body: bytes[4..len].to_vec() });
        bytes = &bytes[len..];
    }
    messages
}

/// The server's handshake traffic key and IV.
struct Decrypter {
    key: LessSafeKey,
    iv: [u8; NONCE_LEN],
}

impl Decrypter {
    fn new(cipher_suite: u16, shared: &[u8], transcript: &[u8]) -> Result<Decrypter, ParseError> {
        let (hash, hmac, aead) = match cipher_suite {
            0x1301 => (&digest::SHA256, hmac::HMAC_SHA256, &AES_128_GCM),
            0x1302 => (&digest::SHA384, hmac::HMAC_SHA384, &AES_256_GCM),
            0x1303 => (&digest::SHA256, hmac::HMAC_SHA256, &CHACHA20_POLY1305),
            _ => return Err(ParseError::Tls13("cipher suite not supported by the prober")),
        };
        let len = hash.output_len();
        let early = extract(hmac, &vec![0; len], &vec![0; len]);
        let derived = expand_label(hmac, &early, "derived", digest::digest(hash, b"").as_ref(), len);
        let handshake = extract(hmac, &derived, shared);
        let traffic =
            expand_label(hmac, &handshake, "s hs traffic", digest::digest(hash, transcript).as_ref(), len);
        let key = expand_label(hmac, &traffic, "key", &[], aead.key_len());
        let iv = expand_label(hmac, &traffic, "iv", &[], NONCE_LEN);
        let key = UnboundKey::new(aead, &key).map_err(|_| ParseError::Tls13("key setup failed"))?;
        Ok(Decrypter { key: LessSafeKey::new(key), iv: iv.try_into().unwrap_or_default() })
    }

    /// Decrypts record number `sequence`; the inner content type and the content without padding.
    fn open(&self, sequence: u64, header: &[u8], fragment: &[u8]) -> Result<(u8, Vec<u8>), ParseError> {
        let mut nonce = self.iv;
        for (byte, seq) in nonce[NONCE_LEN - 8..].iter_mut().zip(sequence.to_be_bytes()) {
            *byte ^= seq;
        }
        let mut buffer = fragment.to_vec();
        let plain = self
            .key
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(header), &mut buffer)
            .map_err(|_| ParseError::Tls13("record decryption failed"))?;
        let end = plain
            .iter()
            .rposition(|byte| *byte != 0)
            .ok_or(ParseError::Tls13("record without content type"))?;
        Ok((plain[end], plain[..end].to_vec()))
    }
}

/// The server side of [`parse`] for tests: `handshake` (messages after the `ServerHello`) encrypted into
/// one record with the server handshake traffic key of `cipher_suite`, the ECDHE `shared` secret and the
/// `transcript` (`ClientHello` and `ServerHello` messages).
#[cfg(test)]
pub(crate) fn seal_server_handshake(
    cipher_suite: u16,
    shared: &[u8],
    transcript: &[u8],
    handshake: &[u8],
) -> Vec<u8> {
    let decrypter = Decrypter::new(cipher_suite, shared, transcript).unwrap();
    let mut sealed = [handshake, &[CONTENT_TYPE_HANDSHAKE]].concat();
    let len = u16::try_from(sealed.len() + decrypter.key.algorithm().tag_len()).unwrap().to_be_bytes();
    let header = [CONTENT_TYPE_APPLICATION_DATA, 3, 3, len[0], len[1]];
    let nonce = Nonce::assume_unique_for_key(decrypter.iv);
    decrypter.key.seal_in_place_append_tag(nonce, Aad::from(header), &mut sealed).unwrap();
    [&header[..], &sealed].concat()
}

/// HKDF-Extract (RFC 5869).
fn extract(algorithm: hmac::Algorithm, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(algorithm, salt), ikm).as_ref().to_vec()
}

/// HKDF-Expand-Label (RFC 8446 §7.1) for outputs up to the hash length (one HKDF-Expand block).
fn expand_label(
    algorithm: hmac::Algorithm,
    secret: &[u8],
    label: &str,
    context: &[u8],
    len: usize,
) -> Vec<u8> {
    let label = [b"tls13 ", label.as_bytes()].concat();
    let mut info = Vec::with_capacity(4 + label.len() + context.len() + 1);
    info.extend(u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes());
    info.push(u8::try_from(label.len()).unwrap_or(u8::MAX));
    info.extend(label);
    info.push(u8::try_from(context.len()).unwrap_or(u8::MAX));
    info.extend(context);
    info.push(1);
    let mut block = hmac::sign(&hmac::Key::new(algorithm, secret), &info).as_ref().to_vec();
    block.truncate(len);
    block
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::aead::NONCE_LEN;

    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    // RFC 8448 §3 "Simple 1-RTT Handshake": x25519, TLS_AES_128_GCM_SHA256, RSA certificate.
    fn rfc8448() -> (KeyShares, Vec<u8>, Vec<u8>, Vec<u8>) {
        let private = hex(include_str!("../testdata/rfc8448/client_private.hex"));
        let key = PrivateKey::from_private_key(&X25519, &private).unwrap();
        let client_hello = hex(include_str!("../testdata/rfc8448/client_hello.hex"))[5..].to_vec();
        let server_hello = hex(include_str!("../testdata/rfc8448/server_hello.hex"));
        let flight = hex(include_str!("../testdata/rfc8448/server_flight.hex"));
        (KeyShares(vec![(0x001d, key)]), client_hello, server_hello, flight)
    }

    #[test]
    fn key_schedule_matches_rfc8448() {
        let len = 32;
        let early = extract(hmac::HMAC_SHA256, &[0; 32], &[0; 32]);
        assert_eq!(early, hex("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"));
        let empty = digest::digest(&digest::SHA256, b"");
        let derived = expand_label(hmac::HMAC_SHA256, &early, "derived", empty.as_ref(), len);
        assert_eq!(derived, hex("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"));
        let traffic = hex("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38");
        assert_eq!(
            expand_label(hmac::HMAC_SHA256, &traffic, "key", &[], 16),
            hex("3fce516009c21727d0f2e4e86ee403bc")
        );
        assert_eq!(
            expand_label(hmac::HMAC_SHA256, &traffic, "iv", &[], NONCE_LEN),
            hex("5d313eb2671276ee13000b30")
        );
    }

    #[test]
    fn decrypts_the_rfc8448_server_flight() {
        let (keys, client_hello, server_hello, flight) = rfc8448();
        let received = [server_hello, flight].concat();
        let parsed = parse(&client_hello, &keys, &received).unwrap().expect("complete flight");
        let Tls13Flight::Handshake { server_hello, messages } = &parsed else { panic!("{parsed:?}") };
        assert_eq!(server_hello.cipher_suite, 0x1301);
        let kinds: Vec<u8> = messages.iter().map(|m| m.kind).collect();
        // EncryptedExtensions, Certificate, CertificateVerify (all in one record, Finished too)
        assert_eq!(kinds, [8, 11, 15, 20]);
        assert_eq!(parsed.certificate_verify_scheme(), Some(0x0804));
        for len in 0..received.len() {
            assert_eq!(parse(&client_hello, &keys, &received[..len]), Ok(None), "prefix of {len} bytes");
        }
    }

    #[test]
    fn change_cipher_spec_is_skipped() {
        let (keys, client_hello, server_hello, flight) = rfc8448();
        let received = [server_hello, vec![20, 3, 3, 0, 1, 1], flight].concat();
        let parsed = parse(&client_hello, &keys, &received).unwrap().unwrap();
        assert_eq!(parsed.certificate_verify_scheme(), Some(0x0804));
    }

    #[test]
    fn tampered_records_and_wrong_keys_fail() {
        let (keys, client_hello, server_hello, mut flight) = rfc8448();
        flight[100] ^= 1;
        let received = [server_hello.clone(), flight].concat();
        assert_eq!(
            parse(&client_hello, &keys, &received),
            Err(ParseError::Tls13("record decryption failed"))
        );
        let other = KeyShares::generate().unwrap();
        let (_, _, _, flight) = rfc8448();
        let received = [server_hello, flight].concat();
        assert_eq!(
            parse(&client_hello, &other, &received),
            Err(ParseError::Tls13("record decryption failed"))
        );
        let only_p256 = KeyShares(other.0.into_iter().filter(|(g, _)| *g == 0x0017).collect());
        assert_eq!(
            parse(&client_hello, &only_p256, &received),
            Err(ParseError::Tls13("key share for a group that was not offered"))
        );
    }

    #[test]
    fn plain_answers_are_not_decrypted() {
        use crate::test_support::{alert, hello_retry, server_hello};
        let keys = KeyShares::generate().unwrap();
        let parse = |bytes: &[u8]| parse(&[], &keys, bytes).unwrap().unwrap();
        assert_eq!(
            parse(&alert(40)),
            Tls13Flight::Plain(ServerResponse::Alert(Alert { level: 2, description: 40 }))
        );
        assert!(matches!(
            parse(&hello_retry(0x1301, 0x0017)),
            Tls13Flight::Plain(ServerResponse::HelloRetryRequest(_))
        ));
        let Tls13Flight::Plain(ServerResponse::ServerHello(hello)) = parse(&server_hello(0x0303, 0xc02f))
        else {
            panic!("TLS 1.2 ServerHello expected")
        };
        assert_eq!(hello.cipher_suite, 0xc02f);
    }

    #[test]
    fn alerts_after_the_server_hello() {
        let (keys, client_hello, server_hello, _) = rfc8448();
        // a plaintext alert
        let received = [server_hello.clone(), vec![21, 3, 3, 0, 2, 2, 40]].concat();
        let parsed = parse(&client_hello, &keys, &received).unwrap().unwrap();
        assert_eq!(parsed, Tls13Flight::Alert(Alert { level: 2, description: 40 }));
        assert_eq!(parsed.certificate_verify_scheme(), None);
        // an encrypted alert, sealed with the RFC's server handshake key
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_128_GCM, &hex("3fce516009c21727d0f2e4e86ee403bc")).unwrap(),
        );
        let nonce: [u8; NONCE_LEN] = hex("5d313eb2671276ee13000b30").try_into().unwrap();
        let mut sealed = vec![2, 40, 21, 0, 0];
        let header = [23, 3, 3, 0, u8::try_from(sealed.len() + 16).unwrap()];
        key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(header), &mut sealed)
            .unwrap();
        let received = [server_hello, header.to_vec(), sealed].concat();
        let parsed = parse(&client_hello, &keys, &received).unwrap().unwrap();
        assert_eq!(parsed, Tls13Flight::Alert(Alert { level: 2, description: 40 }));
    }

    #[test]
    fn malformed_answers() {
        let (keys, client_hello, server_hello, _) = rfc8448();
        let parse = |bytes: &[u8]| parse(&client_hello, &keys, bytes);
        assert_eq!(parse(b"HTTP/1.1 400 Bad"), Err(ParseError::UnexpectedContentType(72)));
        let handshake = |body: &[u8]| [&[22, 3, 3, 0, u8::try_from(body.len()).unwrap()][..], body].concat();
        assert_eq!(parse(&handshake(&[11, 0, 0, 0])), Err(ParseError::UnexpectedMessage(11)));
        let application_data = [server_hello, vec![24, 3, 3, 0, 1, 0]].concat();
        assert_eq!(parse(&application_data), Err(ParseError::UnexpectedContentType(24)));
    }

    #[test]
    fn key_shares_cover_the_groups() {
        let keys = KeyShares::generate().unwrap();
        let entries = keys.entries();
        let groups: Vec<u16> = entries.iter().map(|e| e.group).collect();
        assert_eq!(groups, GROUPS);
        let lens: Vec<usize> = entries.iter().map(|e| e.key_exchange.len()).collect();
        // x25519 raw, P-256/P-384 uncompressed points
        assert_eq!(lens, [32, 65, 97]);
    }
}

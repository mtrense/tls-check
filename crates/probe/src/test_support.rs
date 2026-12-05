//! Scripted servers on in-memory streams and TLS byte builders for the probe tests.

use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use crate::Connect;

#[derive(Debug, Clone)]
pub(crate) enum Reply {
    Bytes(Vec<u8>),
    Close,
    Hang,
}

type Respond = dyn Fn(usize, &[u8]) -> Reply + Send + Sync;

/// Answers each connection's hello with the responder's reply and records the hellos received.
#[derive(Clone)]
pub(crate) struct Scripted {
    respond: Arc<Respond>,
    pub(crate) hellos: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Scripted {
    /// Connection n gets `replies[n]`, the last one repeated.
    pub(crate) fn new(replies: Vec<Reply>) -> Self {
        Scripted::responding(move |index, _| replies[index.min(replies.len() - 1)].clone())
    }

    /// `respond(connection index, hello record)` decides the reply.
    pub(crate) fn responding(respond: impl Fn(usize, &[u8]) -> Reply + Send + Sync + 'static) -> Self {
        Scripted { respond: Arc::new(respond), hellos: Arc::default() }
    }

    pub(crate) fn connections(&self) -> usize {
        self.hellos.lock().unwrap().len()
    }

    /// The cipher suites of every hello received, in connection order.
    pub(crate) fn offered(&self) -> Vec<Vec<u16>> {
        self.hellos.lock().unwrap().iter().map(|hello| sent_suites(hello)).collect()
    }
}

impl Connect for Scripted {
    type Stream = DuplexStream;

    fn connect(&self) -> impl Future<Output = io::Result<DuplexStream>> + Send {
        let (client, mut server) = tokio::io::duplex(1 << 16);
        let index = {
            let mut hellos = self.hellos.lock().unwrap();
            hellos.push(Vec::new());
            hellos.len() - 1
        };
        let respond = Arc::clone(&self.respond);
        let hellos = Arc::clone(&self.hellos);
        tokio::spawn(async move {
            let mut header = [0; 5];
            server.read_exact(&mut header).await.unwrap();
            let mut body = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
            server.read_exact(&mut body).await.unwrap();
            let hello = [&header[..], &body].concat();
            let reply = respond(index, &hello);
            hellos.lock().unwrap()[index] = hello;
            match reply {
                Reply::Bytes(bytes) => {
                    let _ = server.write_all(&bytes).await;
                }
                Reply::Close => {}
                Reply::Hang => std::future::pending().await,
            }
        });
        std::future::ready(Ok(client))
    }
}

pub(crate) fn record(content_type: u8, fragment: &[u8]) -> Vec<u8> {
    let len = u16::try_from(fragment.len()).unwrap().to_be_bytes();
    [&[content_type, 3, 3][..], &len, fragment].concat()
}

/// A `ServerHello` selecting `version` and `suite`; TLS 1.3 (`0x0304`) via `supported_versions`.
pub(crate) fn server_hello(version: u16, suite: u16) -> Vec<u8> {
    let mut body = version.min(0x0303).to_be_bytes().to_vec();
    body.extend([1; 32]);
    body.push(0); // session_id
    body.extend(suite.to_be_bytes());
    body.push(0); // compression
    if version == 0x0304 {
        body.extend(6_u16.to_be_bytes()); // extensions length
        body.extend(43_u16.to_be_bytes()); // supported_versions
        body.extend(2_u16.to_be_bytes());
        body.extend(version.to_be_bytes());
    }
    let len = u32::try_from(body.len()).unwrap().to_be_bytes();
    record(22, &[&[2][..], &len[1..], &body].concat())
}

pub(crate) fn alert(description: u8) -> Vec<u8> {
    record(21, &[2, description])
}

/// The cipher suites of a `ClientHello` record.
pub(crate) fn sent_suites(hello: &[u8]) -> Vec<u16> {
    // record header 5, handshake header 4, version 2, random 32, session_id (length + bytes)
    let at = 5 + 4 + 2 + 32;
    let at = at + 1 + usize::from(hello[at]);
    let len = usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
    hello[at + 2..at + 2 + len].chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect()
}

/// A TLS 1.3 `HelloRetryRequest` choosing `suite` and asking for `group`.
pub(crate) fn hello_retry(suite: u16, group: u16) -> Vec<u8> {
    tls13_answer(crate::HELLO_RETRY_REQUEST_RANDOM, suite, &group.to_be_bytes())
}

/// A TLS 1.3 `ServerHello` choosing `suite` with a (dummy) key share of `group`.
pub(crate) fn tls13_server_hello(suite: u16, group: u16) -> Vec<u8> {
    tls13_answer([1; 32], suite, &[&group.to_be_bytes()[..], &[0, 2, 9, 9]].concat())
}

fn tls13_answer(random: [u8; 32], suite: u16, key_share: &[u8]) -> Vec<u8> {
    let mut body = 0x0303_u16.to_be_bytes().to_vec();
    body.extend(random);
    body.push(0); // session_id
    body.extend(suite.to_be_bytes());
    body.push(0); // compression
    body.extend(u16::try_from(10 + key_share.len()).unwrap().to_be_bytes()); // extensions length
    body.extend([0, 43, 0, 2, 3, 4]); // supported_versions: TLS 1.3
    body.extend([0, 51]); // key_share
    body.extend(u16::try_from(key_share.len()).unwrap().to_be_bytes());
    body.extend(key_share);
    let len = u32::try_from(body.len()).unwrap().to_be_bytes();
    record(22, &[&[2][..], &len[1..], &body].concat())
}

/// A TLS ≤ 1.2 flight: `ServerHello` for `version`/`suite`, `ServerKeyExchange` with `key_exchange` as its
/// body, `ServerHelloDone`.
pub(crate) fn key_exchange_flight(version: u16, suite: u16, key_exchange: &[u8]) -> Vec<u8> {
    let message = |kind: u8, body: &[u8]| {
        let len = u32::try_from(body.len()).unwrap().to_be_bytes();
        [&[kind][..], &len[1..], body].concat()
    };
    let hello = server_hello(version, suite);
    [hello, record(22, &[message(12, key_exchange), message(14, &[])].concat())].concat()
}

/// `ServerKeyExchange` body for ECDHE on `group` (dummy point and signature).
pub(crate) fn ecdhe_params(group: u16) -> Vec<u8> {
    [&[3][..], &group.to_be_bytes(), &[1, 4], &[4, 3, 0, 1, 0xaa]].concat()
}

/// `ServerKeyExchange` body for DHE with a prime of `bits` bits (generator 2, dummy value and signature).
pub(crate) fn dhe_params(bits: usize) -> Vec<u8> {
    let prime = vec![0xff; bits / 8];
    let len = u16::try_from(prime.len()).unwrap().to_be_bytes();
    [&len[..], &prime, &[0, 1, 2], &[0, 1, 5], &[4, 1, 0, 1, 0xaa]].concat()
}

/// Data of the extension `kind` of a `ClientHello` record.
pub(crate) fn sent_extension(hello: &[u8], kind: u16) -> Option<Vec<u8>> {
    let u16_at = |at: usize| usize::from(u16::from_be_bytes([hello[at], hello[at + 1]]));
    let at = 5 + 4 + 2 + 32;
    let at = at + 1 + usize::from(hello[at]); // session_id
    let at = at + 2 + u16_at(at); // cipher_suites
    let at = at + 1 + usize::from(hello[at]); // compression_methods
    if at >= hello.len() {
        return None;
    }
    let end = at + 2 + u16_at(at);
    let mut at = at + 2;
    while at < end {
        let len = u16_at(at + 2);
        if u16_at(at) == usize::from(kind) {
            return Some(hello[at + 4..at + 4 + len].to_vec());
        }
        at += 4 + len;
    }
    None
}

/// The `supported_groups` of a `ClientHello` record (empty without the extension).
pub(crate) fn sent_groups(hello: &[u8]) -> Vec<u16> {
    sent_extension(hello, 10)
        .map_or_else(Vec::new, |data| data[2..].chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect())
}

/// `ServerKeyExchange` body for ECDHE on `group`, signed (dummy signature) with `scheme` (TLS 1.2).
pub(crate) fn signed_ecdhe_params(group: u16, scheme: u16) -> Vec<u8> {
    [&[3][..], &group.to_be_bytes(), &[1, 4], &scheme.to_be_bytes(), &[0, 1, 0xaa]].concat()
}

/// The `signature_algorithms` of a `ClientHello` record (empty without the extension).
pub(crate) fn sent_signature_schemes(hello: &[u8]) -> Vec<u16> {
    sent_extension(hello, 13)
        .map_or_else(Vec::new, |data| data[2..].chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect())
}

/// A TLS ≤ 1.2 `ServerHello` for `version`/`suite` with `compression` and the extensions `(kind, data)`
/// (none: the extensions block is omitted).
pub(crate) fn legacy_server_hello(
    version: u16,
    suite: u16,
    compression: u8,
    extensions: &[(u16, &[u8])],
) -> Vec<u8> {
    let mut body = version.to_be_bytes().to_vec();
    body.extend([1; 32]);
    body.push(0); // session_id
    body.extend(suite.to_be_bytes());
    body.push(compression);
    if !extensions.is_empty() {
        let block: Vec<u8> = extensions
            .iter()
            .flat_map(|(kind, data)| {
                [&kind.to_be_bytes()[..], &u16::try_from(data.len()).unwrap().to_be_bytes(), data].concat()
            })
            .collect();
        body.extend(u16::try_from(block.len()).unwrap().to_be_bytes());
        body.extend(block);
    }
    let len = u32::try_from(body.len()).unwrap().to_be_bytes();
    record(22, &[&[2][..], &len[1..], &body].concat())
}

/// The compression methods of a `ClientHello` record.
pub(crate) fn sent_compression_methods(hello: &[u8]) -> Vec<u8> {
    let at = 5 + 4 + 2 + 32;
    let at = at + 1 + usize::from(hello[at]); // session_id
    let at = at + 2 + usize::from(u16::from_be_bytes([hello[at], hello[at + 1]])); // cipher_suites
    hello[at + 1..at + 1 + usize::from(hello[at])].to_vec()
}

/// A handshake message: type, 3-byte length, body.
pub(crate) fn handshake_message(kind: u8, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(body.len()).unwrap().to_be_bytes();
    [&[kind][..], &len[1..], body].concat()
}

/// A TLS 1.3 server's answer to the `ClientHello` record `hello`: a `ServerHello` choosing `suite` and
/// x25519 (fresh server key, the client's x25519 share), then `messages` (type, body) in one record
/// encrypted with the server handshake traffic key.
pub(crate) fn tls13_flight(hello: &[u8], suite: u16, messages: &[(u8, Vec<u8>)]) -> Vec<u8> {
    use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
    let client_shares = sent_extension(hello, 51).expect("key_share");
    let u16_at = |at: usize| usize::from(u16::from_be_bytes([client_shares[at], client_shares[at + 1]]));
    let mut at = 2;
    let client_key = loop {
        let len = u16_at(at + 2);
        if u16_at(at) == 0x001d {
            break &client_shares[at + 4..at + 4 + len];
        }
        at += 4 + len;
    };
    let server = PrivateKey::generate(&X25519).unwrap();
    let public = server.compute_public_key().unwrap();
    let shared =
        agreement::agree(&server, UnparsedPublicKey::new(&X25519, client_key), (), |s| Ok(s.to_vec()))
            .unwrap();
    let key_share = [&0x001d_u16.to_be_bytes()[..], &[0, 32], public.as_ref()].concat();
    let server_hello = tls13_answer([1; 32], suite, &key_share);
    let transcript = [&hello[5..], &server_hello[5..]].concat();
    let handshake: Vec<u8> =
        messages.iter().flat_map(|(kind, body)| handshake_message(*kind, body)).collect();
    [server_hello, crate::tls13::seal_server_handshake(suite, &shared, &transcript, &handshake)].concat()
}

/// Extensions as `(kind, data)`.
pub(crate) type Extensions<'a> = &'a [(u16, &'a [u8])];

/// A TLS 1.3 `Certificate` message body (empty request context) with `entries` (DER, extensions).
pub(crate) fn tls13_certificate(entries: &[(&[u8], Extensions<'_>)]) -> Vec<u8> {
    let u24 = |len: usize| u32::try_from(len).unwrap().to_be_bytes()[1..].to_vec();
    let list: Vec<u8> = entries
        .iter()
        .flat_map(|(der, extensions)| {
            let block: Vec<u8> = extensions
                .iter()
                .flat_map(|(kind, data)| {
                    [&kind.to_be_bytes()[..], &u16::try_from(data.len()).unwrap().to_be_bytes(), data]
                        .concat()
                })
                .collect();
            [u24(der.len()), der.to_vec(), u16::try_from(block.len()).unwrap().to_be_bytes().to_vec(), block]
                .concat()
        })
        .collect();
    [vec![0], u24(list.len()), list].concat()
}

/// A TLS ≤ 1.2 `Certificate` message body with `certificates` (DER).
pub(crate) fn tls12_certificate(certificates: &[&[u8]]) -> Vec<u8> {
    let u24 = |len: usize| u32::try_from(len).unwrap().to_be_bytes()[1..].to_vec();
    let list: Vec<u8> = certificates.iter().flat_map(|der| [u24(der.len()), der.to_vec()].concat()).collect();
    [u24(list.len()), list].concat()
}

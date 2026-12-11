//! Raw TLS servers replaying canned answers to a `ClientHello`, and byte builders for such answers.
//!
//! A [`Scripted`] server reads one TLS record (the client's hello) per connection, records it and answers
//! with the [`Reply`] its responder picks for the connection — on in-memory streams ([`Scripted::answer`])
//! or on a loopback TCP port ([`Scripted::serve_loopback`]). The builders produce `ServerHello`s, alerts
//! and further handshake messages; the `sent_*` readers take a `ClientHello` record apart.

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;

use crate::BUFFER;

/// `ServerHello.random` of a TLS 1.3 `HelloRetryRequest` (RFC 8446, section 4.1.3).
pub const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2,
    0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// A [`Scripted`] server's answer to one connection's hello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// Send these bytes, then close.
    Bytes(Vec<u8>),
    /// Close without an answer.
    Close,
    /// Keep the connection open without answering.
    Hang,
    /// A conversation: the first reply answers the hello, each further one the next record the client sends
    /// (recorded in [`Scripted::followups`]); `Bytes` keeps the connection open unless it is the last step,
    /// `Close` and `Hang` end the dialog. Dialogs do not nest.
    Dialog(Vec<Reply>),
}

type Respond = dyn Fn(usize, &[u8]) -> Reply + Send + Sync;

/// Answers each connection's hello with the responder's reply and records the hellos received.
///
/// Clones share the responder and the record.
#[derive(Clone)]
pub struct Scripted {
    respond: Arc<Respond>,
    /// The hello record of every connection, in connection order (empty while not yet or never received).
    pub hellos: Arc<Mutex<Vec<Vec<u8>>>>,
    /// The records clients sent after their hello in a [`Reply::Dialog`], over all connections in arrival
    /// order.
    pub followups: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl std::fmt::Debug for Scripted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scripted").field("connections", &self.connections()).finish_non_exhaustive()
    }
}

impl Scripted {
    /// Connection n gets `replies[n]`, the last one repeated.
    pub fn new(replies: Vec<Reply>) -> Self {
        assert!(!replies.is_empty(), "at least one reply");
        Scripted::responding(move |index, _| replies[index.min(replies.len() - 1)].clone())
    }

    /// `respond(connection index, hello record)` decides the reply.
    pub fn responding(respond: impl Fn(usize, &[u8]) -> Reply + Send + Sync + 'static) -> Self {
        Scripted { respond: Arc::new(respond), hellos: Arc::default(), followups: Arc::default() }
    }

    /// Connections seen so far.
    pub fn connections(&self) -> usize {
        self.hellos.lock().unwrap().len()
    }

    /// The cipher suites of every hello received, in connection order.
    pub fn offered(&self) -> Vec<Vec<u16>> {
        self.hellos.lock().unwrap().iter().filter(|hello| !hello.is_empty()).map(|h| sent_suites(h)).collect()
    }

    /// Serves one connection on `stream` (counted right away, in call order); the task ends after the reply
    /// (never for [`Reply::Hang`]) or when the client closes before sending a whole record.
    pub fn answer<S>(&self, stream: S) -> JoinHandle<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let index = {
            let mut hellos = self.hellos.lock().unwrap();
            hellos.push(Vec::new());
            hellos.len() - 1
        };
        let server = self.clone();
        tokio::spawn(async move { server.play(index, stream).await })
    }

    /// A fresh connection on an in-memory stream; returns the client end (see [`Scripted::answer`]).
    pub fn duplex(&self) -> DuplexStream {
        let (client, server) = tokio::io::duplex(BUFFER);
        self.answer(server);
        client
    }

    /// Serves every connection to a fresh `127.0.0.1` port from a separate thread (with its own runtime, so
    /// callers need none) for the rest of the test process; returns the port.
    pub fn serve_loopback(&self) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let server = self.clone();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                while let Ok((tcp, _)) = listener.accept().await {
                    server.answer(tcp);
                }
            });
        });
        port
    }

    async fn play<S: AsyncRead + AsyncWrite + Unpin>(&self, index: usize, mut stream: S) {
        let Some(hello) = read_record(&mut stream).await else { return };
        let reply = (self.respond)(index, &hello);
        self.hellos.lock().unwrap()[index] = hello;
        let steps = match reply {
            Reply::Dialog(steps) => steps,
            single => vec![single],
        };
        for (step, reply) in steps.into_iter().enumerate() {
            if step > 0 {
                let Some(record) = read_record(&mut stream).await else { return };
                self.followups.lock().unwrap().push(record);
            }
            match reply {
                Reply::Bytes(bytes) => {
                    if stream.write_all(&bytes).await.is_err() {
                        return;
                    }
                }
                Reply::Close => return,
                Reply::Hang => hang(&mut stream).await,
                Reply::Dialog(_) => panic!("dialogs do not nest"),
            }
        }
        let _ = stream.shutdown().await;
    }
}

/// Keeps the stream open until the client closes it, then forever.
async fn hang<S: AsyncRead + Unpin>(stream: &mut S) {
    let mut rest = Vec::new();
    let _ = stream.read_to_end(&mut rest).await;
    std::future::pending::<()>().await;
}

/// One TLS record (header and fragment), or an `SSLv2` record with a 2-byte header (high bit set); `None`
/// if the stream ends first.
async fn read_record<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
    let mut first = [0; 2];
    stream.read_exact(&mut first).await.ok()?;
    let (header, len) = if first[0] & 0x80 == 0 {
        let mut rest = [0; 3];
        stream.read_exact(&mut rest).await.ok()?;
        ([&first[..], &rest].concat(), u16::from_be_bytes([rest[1], rest[2]]))
    } else {
        (first.to_vec(), u16::from_be_bytes([first[0] & 0x7f, first[1]]))
    };
    let mut fragment = vec![0; usize::from(len)];
    stream.read_exact(&mut fragment).await.ok()?;
    Some([&header[..], &fragment].concat())
}

/// An `SSLv2` record with a 2-byte header around `message`.
pub fn ssl2_record(message: &[u8]) -> Vec<u8> {
    let len = u16::try_from(message.len()).unwrap();
    assert!(len < 0x8000, "SSLv2 record too long");
    [&(len | 0x8000).to_be_bytes()[..], message].concat()
}

fn ssl2_specs(specs: &[u32]) -> Vec<u8> {
    specs.iter().flat_map(|s| s.to_be_bytes()[1..].to_vec()).collect()
}

/// An `SSLv2` `CLIENT-HELLO` record (version `0x0002`, no session id, 16-byte challenge) offering `specs`.
pub fn ssl2_client_hello_record(specs: &[u32]) -> Vec<u8> {
    let specs = ssl2_specs(specs);
    let mut message = vec![1, 0, 2];
    message.extend(u16::try_from(specs.len()).unwrap().to_be_bytes());
    message.extend([0, 0, 0, 16]);
    message.extend(specs);
    message.extend([7; 16]);
    ssl2_record(&message)
}

/// An `SSLv2` `SERVER-HELLO` record: no session id hit, an X.509 `certificate`, `version`, `specs` and a
/// 16-byte connection id.
pub fn ssl2_server_hello(version: u16, specs: &[u32], certificate: &[u8]) -> Vec<u8> {
    let specs = ssl2_specs(specs);
    let mut message = vec![4, 0, 1];
    message.extend(version.to_be_bytes());
    message.extend(u16::try_from(certificate.len()).unwrap().to_be_bytes());
    message.extend(u16::try_from(specs.len()).unwrap().to_be_bytes());
    message.extend(16_u16.to_be_bytes());
    message.extend(certificate);
    message.extend(specs);
    message.extend([9; 16]);
    ssl2_record(&message)
}

/// An `SSLv2` `ERROR` record with `code` (e.g. 1 = `NO-CIPHER-ERROR`).
pub fn ssl2_error(code: u16) -> Vec<u8> {
    ssl2_record(&[&[0][..], &code.to_be_bytes()].concat())
}

/// The cipher specs of an `SSLv2` `CLIENT-HELLO` record (2-byte header).
pub fn sent_ssl2_cipher_specs(hello: &[u8]) -> Vec<u32> {
    let len = u16_at(hello, 5);
    hello[11..11 + len].chunks(3).map(|c| u32::from_be_bytes([0, c[0], c[1], c[2]])).collect()
}

/// A TLS record (record version TLS 1.2).
pub fn record(content_type: u8, fragment: &[u8]) -> Vec<u8> {
    let len = u16::try_from(fragment.len()).unwrap().to_be_bytes();
    [&[content_type, 3, 3][..], &len, fragment].concat()
}

/// A handshake message: type, 3-byte length, body.
pub fn handshake_message(kind: u8, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(body.len()).unwrap().to_be_bytes();
    [&[kind][..], &len[1..], body].concat()
}

/// A `ServerHello` selecting `version` and `suite`; TLS 1.3 (`0x0304`) via `supported_versions`.
pub fn server_hello(version: u16, suite: u16) -> Vec<u8> {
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
    record(22, &handshake_message(2, &body))
}

/// A TLS ≤ 1.2 `ServerHello` for `version`/`suite` with `compression` and the extensions `(kind, data)`
/// (none: the extensions block is omitted).
pub fn legacy_server_hello(version: u16, suite: u16, compression: u8, extensions: Extensions<'_>) -> Vec<u8> {
    let mut body = version.to_be_bytes().to_vec();
    body.extend([1; 32]);
    body.push(0); // session_id
    body.extend(suite.to_be_bytes());
    body.push(compression);
    if !extensions.is_empty() {
        let block = extension_block(extensions);
        body.extend(u16::try_from(block.len()).unwrap().to_be_bytes());
        body.extend(block);
    }
    record(22, &handshake_message(2, &body))
}

/// A TLS ≤ 1.2 flight up to `ServerHelloDone`: `ServerHello` for `version`/`suite` with the extensions
/// `(kind, data)`, then `ServerHelloDone` in a record of its own (no certificate or key exchange).
pub fn hello_done_flight(version: u16, suite: u16, extensions: Extensions<'_>) -> Vec<u8> {
    let hello = legacy_server_hello(version, suite, 0, extensions);
    [hello, record(22, &handshake_message(14, &[]))].concat()
}

/// A heartbeat record (RFC 6520): message `kind` (1 request, 2 response), `payload_length` as given
/// (may claim more than `payload`), `payload`, then `padding` zero bytes.
pub fn heartbeat(kind: u8, payload_length: u16, payload: &[u8], padding: usize) -> Vec<u8> {
    let message = [&[kind][..], &payload_length.to_be_bytes(), payload, &vec![0; padding]].concat();
    record(24, &message)
}

/// A fatal alert record.
pub fn alert(description: u8) -> Vec<u8> {
    record(21, &[2, description])
}

/// A TLS 1.3 `HelloRetryRequest` choosing `suite` and asking for `group`.
pub fn hello_retry(suite: u16, group: u16) -> Vec<u8> {
    tls13_answer(HELLO_RETRY_REQUEST_RANDOM, suite, &group.to_be_bytes())
}

/// A TLS 1.3 `ServerHello` choosing `suite` with a (dummy) key share of `group`.
pub fn tls13_server_hello(suite: u16, group: u16) -> Vec<u8> {
    tls13_answer([1; 32], suite, &[&group.to_be_bytes()[..], &[0, 2, 9, 9]].concat())
}

/// A TLS 1.3 `ServerHello` (or, with [`HELLO_RETRY_REQUEST_RANDOM`], `HelloRetryRequest`) with `random`,
/// `suite` and the `key_share` extension data.
pub fn tls13_answer(random: [u8; 32], suite: u16, key_share: &[u8]) -> Vec<u8> {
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
    record(22, &handshake_message(2, &body))
}

/// A TLS ≤ 1.2 flight: `ServerHello` for `version`/`suite`, `ServerKeyExchange` with `key_exchange` as its
/// body, `ServerHelloDone`.
pub fn key_exchange_flight(version: u16, suite: u16, key_exchange: &[u8]) -> Vec<u8> {
    let hello = server_hello(version, suite);
    [hello, record(22, &[handshake_message(12, key_exchange), handshake_message(14, &[])].concat())].concat()
}

/// `ServerKeyExchange` body for ECDHE on `group` (dummy point and signature).
pub fn ecdhe_params(group: u16) -> Vec<u8> {
    [&[3][..], &group.to_be_bytes(), &[1, 4], &[4, 3, 0, 1, 0xaa]].concat()
}

/// `ServerKeyExchange` body for ECDHE on `group`, signed (dummy signature) with `scheme` (TLS 1.2).
pub fn signed_ecdhe_params(group: u16, scheme: u16) -> Vec<u8> {
    [&[3][..], &group.to_be_bytes(), &[1, 4], &scheme.to_be_bytes(), &[0, 1, 0xaa]].concat()
}

/// `ServerKeyExchange` body for DHE with a prime of `bits` bits (generator 2, dummy value and signature).
pub fn dhe_params(bits: usize) -> Vec<u8> {
    let prime = vec![0xff; bits / 8];
    let len = u16::try_from(prime.len()).unwrap().to_be_bytes();
    [&len[..], &prime, &[0, 1, 2], &[0, 1, 5], &[4, 1, 0, 1, 0xaa]].concat()
}

/// Extensions as `(kind, data)`.
pub type Extensions<'a> = &'a [(u16, &'a [u8])];

fn extension_block(extensions: Extensions<'_>) -> Vec<u8> {
    extensions
        .iter()
        .flat_map(|(kind, data)| {
            [&kind.to_be_bytes()[..], &u16::try_from(data.len()).unwrap().to_be_bytes(), data].concat()
        })
        .collect()
}

fn u24(len: usize) -> Vec<u8> {
    u32::try_from(len).unwrap().to_be_bytes()[1..].to_vec()
}

/// A TLS 1.3 `Certificate` message body (empty request context) with `entries` (DER, extensions).
pub fn tls13_certificate(entries: &[(&[u8], Extensions<'_>)]) -> Vec<u8> {
    let list: Vec<u8> = entries
        .iter()
        .flat_map(|(der, extensions)| {
            let block = extension_block(extensions);
            [u24(der.len()), der.to_vec(), u16::try_from(block.len()).unwrap().to_be_bytes().to_vec(), block]
                .concat()
        })
        .collect();
    [vec![0], u24(list.len()), list].concat()
}

/// A TLS ≤ 1.2 `Certificate` message body with `certificates` (DER).
pub fn tls12_certificate(certificates: &[&[u8]]) -> Vec<u8> {
    let list: Vec<u8> = certificates.iter().flat_map(|der| [u24(der.len()), der.to_vec()].concat()).collect();
    [u24(list.len()), list].concat()
}

/// Offset of the cipher suites in a `ClientHello` record (after header, version, random, session id).
fn suites_at(hello: &[u8]) -> usize {
    // record header 5, handshake header 4, version 2, random 32, session_id (length + bytes)
    let at = 5 + 4 + 2 + 32;
    at + 1 + usize::from(hello[at])
}

fn u16_at(bytes: &[u8], at: usize) -> usize {
    usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]))
}

fn u16_list(bytes: &[u8]) -> Vec<u16> {
    bytes.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect()
}

/// The cipher suites of a `ClientHello` record.
pub fn sent_suites(hello: &[u8]) -> Vec<u16> {
    let at = suites_at(hello);
    u16_list(&hello[at + 2..at + 2 + u16_at(hello, at)])
}

/// The compression methods of a `ClientHello` record.
pub fn sent_compression_methods(hello: &[u8]) -> Vec<u8> {
    let at = suites_at(hello);
    let at = at + 2 + u16_at(hello, at);
    hello[at + 1..at + 1 + usize::from(hello[at])].to_vec()
}

/// Data of the extension `kind` of a `ClientHello` record.
pub fn sent_extension(hello: &[u8], kind: u16) -> Option<Vec<u8>> {
    let at = suites_at(hello);
    let at = at + 2 + u16_at(hello, at); // cipher_suites
    let at = at + 1 + usize::from(hello[at]); // compression_methods
    if at >= hello.len() {
        return None;
    }
    let end = at + 2 + u16_at(hello, at);
    let mut at = at + 2;
    while at < end {
        let len = u16_at(hello, at + 2);
        if u16_at(hello, at) == usize::from(kind) {
            return Some(hello[at + 4..at + 4 + len].to_vec());
        }
        at += 4 + len;
    }
    None
}

/// The `supported_groups` of a `ClientHello` record (empty without the extension).
pub fn sent_groups(hello: &[u8]) -> Vec<u16> {
    sent_extension(hello, 10).map_or_else(Vec::new, |data| u16_list(&data[2..]))
}

/// The `signature_algorithms` of a `ClientHello` record (empty without the extension).
pub fn sent_signature_schemes(hello: &[u8]) -> Vec<u16> {
    sent_extension(hello, 13).map_or_else(Vec::new, |data| u16_list(&data[2..]))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// A `ClientHello` record offering `suites`, compression null, and a `supported_groups` extension.
    fn client_hello(suites: &[u16], groups: &[u16]) -> Vec<u8> {
        let mut body = 0x0303_u16.to_be_bytes().to_vec();
        body.extend([7; 32]);
        body.extend([1, 0xab]); // session_id
        body.extend(u16::try_from(suites.len() * 2).unwrap().to_be_bytes());
        body.extend(suites.iter().flat_map(|s| s.to_be_bytes()));
        body.extend([1, 0]); // compression: null
        let list: Vec<u8> = groups.iter().flat_map(|g| g.to_be_bytes()).collect();
        let data = [&u16::try_from(list.len()).unwrap().to_be_bytes()[..], &list].concat();
        let block = extension_block(&[(10, &data)]);
        body.extend(u16::try_from(block.len()).unwrap().to_be_bytes());
        body.extend(block);
        record(22, &handshake_message(1, &body))
    }

    #[test]
    fn readers_take_a_client_hello_apart() {
        let hello = client_hello(&[0x1301, 0xc02f], &[0x001d, 0x0017]);
        assert_eq!(sent_suites(&hello), [0x1301, 0xc02f]);
        assert_eq!(sent_compression_methods(&hello), [0]);
        assert_eq!(sent_groups(&hello), [0x001d, 0x0017]);
        assert_eq!(sent_signature_schemes(&hello), Vec::<u16>::new());
        assert_eq!(sent_extension(&hello, 13), None);
    }

    #[tokio::test]
    async fn duplex_connections_get_their_reply_and_the_hellos_are_recorded() {
        let server = Scripted::new(vec![Reply::Bytes(alert(40)), Reply::Close]);
        let mut replies = Vec::new();
        for suite in [1, 2, 3] {
            let mut client = server.duplex();
            client.write_all(&client_hello(&[suite], &[])).await.unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            replies.push(reply);
        }
        assert_eq!(replies, [alert(40), vec![], vec![]]);
        assert_eq!(server.connections(), 3);
        assert_eq!(server.offered(), [[1], [2], [3]]);
    }

    #[test]
    fn loopback_connections_are_answered_by_the_responder() {
        use std::io::{Read, Write};
        let server = Scripted::responding(|index, hello| {
            Reply::Bytes(server_hello(0x0303, sent_suites(hello)[0] + u16::try_from(index).unwrap()))
        });
        let port = server.serve_loopback();
        for (index, suite) in [0xc02f, 0x009c].into_iter().enumerate() {
            let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            tcp.write_all(&client_hello(&[suite], &[])).unwrap();
            let mut reply = Vec::new();
            tcp.read_to_end(&mut reply).unwrap();
            assert_eq!(reply, server_hello(0x0303, suite + u16::try_from(index).unwrap()));
        }
        assert_eq!(server.offered(), [[0xc02f], [0x009c]]);
    }

    #[test]
    fn a_hanging_loopback_connection_stays_open() {
        use std::io::{ErrorKind, Read, Write};
        let server = Scripted::new(vec![Reply::Hang]);
        let port = server.serve_loopback();
        let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.write_all(&client_hello(&[1], &[])).unwrap();
        tcp.set_read_timeout(Some(std::time::Duration::from_millis(100))).unwrap();
        let error = tcp.read(&mut [0; 1]).unwrap_err();
        assert!(matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut), "{error}");
    }

    #[tokio::test]
    async fn a_dialog_answers_each_further_record_and_records_it() {
        let server = Scripted::new(vec![Reply::Dialog(vec![
            Reply::Bytes(alert(1)),
            Reply::Bytes(alert(2)),
            Reply::Bytes(alert(3)),
        ])]);
        let mut client = server.duplex();
        client.write_all(&client_hello(&[1], &[])).await.unwrap();
        let mut reply = [0; 7];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[..], alert(1));
        client.write_all(&heartbeat(1, 3, b"abc", 16)).await.unwrap();
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[..], alert(2));
        client.write_all(&record(21, &[1, 0])).await.unwrap();
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, alert(3), "closed after the last step");
        assert_eq!(*server.followups.lock().unwrap(), [heartbeat(1, 3, b"abc", 16), record(21, &[1, 0])]);
        assert_eq!(server.offered(), [[1]]);
    }

    #[tokio::test]
    async fn a_dialog_can_end_by_closing() {
        let server = Scripted::new(vec![Reply::Dialog(vec![Reply::Bytes(alert(1)), Reply::Close])]);
        let mut client = server.duplex();
        client.write_all(&client_hello(&[1], &[])).await.unwrap();
        client.write_all(&heartbeat(1, 0, b"", 16)).await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, alert(1));
    }

    #[test]
    fn heartbeat_and_hello_done_layout() {
        assert_eq!(heartbeat(1, 0x4000, b"ab", 2), [24, 3, 3, 0, 7, 1, 0x40, 0, b'a', b'b', 0, 0]);
        let flight = hello_done_flight(0x0302, 0xc013, &[(15, &[1])]);
        assert_eq!(
            flight[..],
            [legacy_server_hello(0x0302, 0xc013, 0, &[(15, &[1])]), vec![22, 3, 3, 0, 4, 14, 0, 0, 0]]
                .concat()[..]
        );
    }

    #[tokio::test]
    async fn a_client_closing_before_its_hello_is_counted_without_a_hello() {
        let server = Scripted::new(vec![Reply::Close]);
        let mut client = server.duplex();
        client.write_all(&[22, 3, 3, 0, 9, 1]).await.unwrap();
        drop(client);
        tokio::task::yield_now().await;
        assert_eq!(server.connections(), 1);
        assert_eq!(server.offered(), Vec::<Vec<u16>>::new());
    }
}

#[cfg(test)]
mod ssl2_tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn an_ssl2_hello_is_read_as_one_record() {
        let server = Scripted::new(vec![Reply::Bytes(ssl2_error(1))]);
        let mut client = server.duplex();
        let hello = ssl2_client_hello_record(&[0x01_0080, 0x07_00c0]);
        client.write_all(&hello).await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, [0x80, 3, 0, 0, 1]);
        let received = server.hellos.lock().unwrap()[0].clone();
        assert_eq!(received, hello);
        assert_eq!(sent_ssl2_cipher_specs(&received), [0x01_0080, 0x07_00c0]);
    }

    #[test]
    fn ssl2_server_hello_layout() {
        let hello = ssl2_server_hello(0x0002, &[0x01_0080], b"cert");
        // header, type 4, session id hit 0, certificate type 1 (X.509), version, lengths 4 / 3 / 16
        assert_eq!(&hello[..13], [0x80, 34, 4, 0, 1, 0, 2, 0, 4, 0, 3, 0, 16]);
        assert_eq!(&hello[13..17], b"cert");
        assert_eq!(&hello[17..20], [1, 0, 0x80]);
        assert_eq!(hello.len(), 2 + 34);
    }
}

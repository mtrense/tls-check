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

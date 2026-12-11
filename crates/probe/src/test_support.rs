//! The raw servers and byte builders of `tls_check_testkit::raw` for the probe tests, plus the TLS 1.3
//! flight that needs the probe's own key schedule.

use std::future::Future;
use std::io;

pub(crate) use tls_check_testkit::raw::{
    Reply, Scripted, alert, dhe_params, ecdhe_params, handshake_message, heartbeat, hello_done_flight,
    hello_retry, key_exchange_flight, legacy_server_hello, record, sent_compression_methods, sent_extension,
    sent_groups, sent_signature_schemes, sent_ssl2_cipher_specs, sent_suites, server_hello,
    signed_ecdhe_params, ssl2_client_hello_record, ssl2_error, ssl2_record, ssl2_server_hello,
    tls12_certificate, tls13_answer, tls13_certificate, tls13_server_hello,
};
use tokio::io::DuplexStream;

use crate::Connect;

impl Connect for Scripted {
    type Stream = DuplexStream;

    fn connect(&self) -> impl Future<Output = io::Result<DuplexStream>> + Send {
        std::future::ready(Ok(self.duplex()))
    }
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

#[test]
fn hello_retry_random_matches_the_testkit_copy() {
    assert_eq!(crate::HELLO_RETRY_REQUEST_RANDOM, tls_check_testkit::raw::HELLO_RETRY_REQUEST_RANDOM);
}

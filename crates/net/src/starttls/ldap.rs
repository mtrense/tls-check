//! LDAP: `StartTLS` extended operation (RFC 4511 §4.14, RFC 4513 §3).

use std::fmt::Write as _;

use tokio::io::{AsyncRead, AsyncWrite};

use super::{Conversation, StartTlsError};

/// `LDAPMessage { messageID 1, extendedReq { requestName "1.3.6.1.4.1.1466.20037" } }`, BER encoded.
const START_TLS_REQUEST: &[u8] = b"\x30\x1d\x02\x01\x01\x77\x18\x80\x161.3.6.1.4.1.1466.20037";

/// LDAP dialog: sends the `StartTLS` extended request, go-ahead is an extended response with `resultCode`
/// `success` (0).
///
/// # Errors
///
/// [`StartTlsError::NotOffered`] for any other `resultCode` (e.g. `protocolError` (2) from servers without
/// `StartTLS`, `unavailable` (52)), with code and diagnostic message; [`StartTlsError::Unexpected`] for anything
/// but an extended response to message 1 (e.g. a notice of disconnection) or malformed BER.
pub async fn ldap<S>(c: &mut Conversation<S>) -> Result<(), StartTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    c.send(START_TLS_REQUEST).await?;
    let head = c.read_exact(2).await?;
    if head[0] != SEQUENCE {
        return Err(malformed());
    }
    let length = match head[1] {
        short @ 0..=0x7f => usize::from(short),
        long @ 0x81..=0x84 => {
            let bytes = c.read_exact(usize::from(long & 0x7f)).await?;
            let length = bytes.iter().fold(0_u64, |n, &b| n << 8 | u64::from(b));
            usize::try_from(length).map_err(|_| StartTlsError::TooLong(super::MAX_REPLY))?
        }
        _ => return Err(malformed()),
    };
    let message = c.read_exact(length).await?;
    let (id, op, result) = parse_message(&message).ok_or_else(malformed)?;
    if op != EXTENDED_RESPONSE {
        return Err(StartTlsError::Unexpected(format!("LDAP message {id} is not an extended response")));
    }
    let (code, diagnostic) = result.ok_or_else(malformed)?;
    match (id, code) {
        (1, 0) => Ok(()),
        (1, _) => Err(StartTlsError::NotOffered(describe(code, &diagnostic))),
        (0, _) => Err(StartTlsError::Unexpected(format!(
            "unsolicited notification: {}",
            describe(code, &diagnostic)
        ))),
        _ => Err(StartTlsError::Unexpected(format!("response to LDAP message {id}"))),
    }
}

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const ENUMERATED: u8 = 0x0a;
const OCTET_STRING: u8 = 0x04;
/// `[APPLICATION 24]`, constructed.
const EXTENDED_RESPONSE: u8 = 0x78;

fn malformed() -> StartTlsError {
    StartTlsError::Unexpected("malformed LDAP response".to_owned())
}

/// The message ID, the protocol operation's tag and — if it parses as an `LDAPResult` — result code and
/// diagnostic message of the content of an `LDAPMessage` SEQUENCE.
fn parse_message(message: &[u8]) -> Option<(u32, u8, Option<LdapResult>)> {
    let (INTEGER, id, rest) = tlv(message)? else { return None };
    let (op, body, _) = tlv(rest)?;
    Some((integer(id)?, op, parse_result(body)))
}

/// Result code and diagnostic message.
type LdapResult = (u32, String);

/// `LDAPResult`: `resultCode`, `matchedDN`, `diagnosticMessage` (further fields ignored).
fn parse_result(body: &[u8]) -> Option<LdapResult> {
    let (ENUMERATED, code, rest) = tlv(body)? else { return None };
    let (OCTET_STRING, _matched_dn, rest) = tlv(rest)? else { return None };
    let (OCTET_STRING, diagnostic, _) = tlv(rest)? else { return None };
    Some((integer(code)?, String::from_utf8_lossy(diagnostic).into_owned()))
}

/// Splits a BER element (definite length, up to 4 length bytes) off `bytes`: tag, value, rest.
fn tlv(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        0x81..=0x84 => {
            let (length, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
            (length.iter().fold(0, |n, &b| n << 8 | usize::from(b)), rest)
        }
        _ => return None,
    };
    let (value, rest) = rest.split_at_checked(length)?;
    Some((tag, value, rest))
}

/// A non-negative INTEGER/ENUMERATED value of up to 4 bytes.
fn integer(value: &[u8]) -> Option<u32> {
    if value.is_empty() || value.len() > 4 || value[0] & 0x80 != 0 {
        return None;
    }
    Some(value.iter().fold(0, |n, &b| n << 8 | u32::from(b)))
}

/// `resultCode N (name): diagnostic message`.
fn describe(code: u32, diagnostic: &str) -> String {
    let name = match code {
        1 => Some("operationsError"),
        2 => Some("protocolError"),
        51 => Some("busy"),
        52 => Some("unavailable"),
        53 => Some("unwillingToPerform"),
        80 => Some("other"),
        _ => None,
    };
    let mut text = format!("resultCode {code}");
    if let Some(name) = name {
        let _ = write!(text, " ({name})");
    }
    if !diagnostic.is_empty() {
        let _ = write!(text, ": {diagnostic}");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::super::script::{
        Step::{self, Expect, Send},
        run,
    };
    use super::*;

    async fn dialog(steps: &[Step]) -> Result<(), StartTlsError> {
        let (result, received, expected) = run(steps, async |c| ldap(c).await).await;
        assert_eq!(received, expected);
        result
    }

    /// An extended response to message `id` with `result` and diagnostic message `message`, with the outer
    /// length in long form (as Active Directory sends it) if `long`.
    fn response(id: u8, result: u8, message: &str, long: bool) -> &'static [u8] {
        let mut op = vec![0x0a, 0x01, result, 0x04, 0x00, 0x04, u8::try_from(message.len()).unwrap()];
        op.extend_from_slice(message.as_bytes());
        let mut content = vec![0x02, 0x01, id, 0x78, u8::try_from(op.len()).unwrap()];
        content.extend(op);
        let mut bytes = if long {
            vec![0x30, 0x84, 0, 0, 0, u8::try_from(content.len()).unwrap()]
        } else {
            vec![0x30, u8::try_from(content.len()).unwrap()]
        };
        bytes.extend(content);
        Box::leak(bytes.into_boxed_slice())
    }

    #[tokio::test]
    async fn upgrade_after_a_successful_extended_response() {
        assert_eq!(dialog(&[Expect(START_TLS_REQUEST), Send(response(1, 0, "", false))]).await, Ok(()));
        assert_eq!(dialog(&[Expect(START_TLS_REQUEST), Send(response(1, 0, "ok", true))]).await, Ok(()));
    }

    #[tokio::test]
    async fn responses_with_optional_fields_are_accepted() {
        // responseName (0x8a) after the result.
        let bytes = b"\x30\x24\x02\x01\x01\x78\x1f\x0a\x01\x00\x04\x00\x04\x00\x8a\x161.3.6.1.4.1.1466.20037";
        assert_eq!(dialog(&[Expect(START_TLS_REQUEST), Send(bytes)]).await, Ok(()));
    }

    #[tokio::test]
    async fn refusals_are_not_offered() {
        assert_eq!(
            dialog(&[
                Expect(START_TLS_REQUEST),
                Send(response(1, 2, "unsupported extended operation", false))
            ])
            .await,
            Err(StartTlsError::NotOffered(
                "resultCode 2 (protocolError): unsupported extended operation".to_owned()
            ))
        );
        assert_eq!(
            dialog(&[Expect(START_TLS_REQUEST), Send(response(1, 52, "", false))]).await,
            Err(StartTlsError::NotOffered("resultCode 52 (unavailable)".to_owned()))
        );
        assert_eq!(
            dialog(&[Expect(START_TLS_REQUEST), Send(response(1, 99, "x", false))]).await,
            Err(StartTlsError::NotOffered("resultCode 99: x".to_owned()))
        );
    }

    #[tokio::test]
    async fn notices_and_other_messages_are_unexpected() {
        assert_eq!(
            dialog(&[Expect(START_TLS_REQUEST), Send(response(0, 52, "shutting down", false))]).await,
            Err(StartTlsError::Unexpected(
                "unsolicited notification: resultCode 52 (unavailable): shutting down".to_owned()
            ))
        );
        // A bind response (0x61) instead of an extended response.
        let bind = b"\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x00\x04\x00\x04\x00";
        assert_eq!(
            dialog(&[Expect(START_TLS_REQUEST), Send(bind)]).await,
            Err(StartTlsError::Unexpected("LDAP message 1 is not an extended response".to_owned()))
        );
    }

    #[tokio::test]
    async fn malformed_responses_are_unexpected() {
        let malformed = || Err(StartTlsError::Unexpected("malformed LDAP response".to_owned()));
        for bytes in [
            &b"HTTP/1.1 400"[..],                        // not a SEQUENCE
            b"\x30\x85\x00\x00\x00\x00\x01",             // length of length > 4
            b"\x30\x80",                                 // indefinite length
            b"\x30\x03\x02\x05\x01",                     // inner length beyond the message
            b"\x30\x05\x02\x01\x01\x78\x00",             // empty extended response
            b"\x30\x08\x02\x01\x01\x78\x03\x0a\x02\x00", // inner length beyond the operation
        ] {
            let bytes: &'static [u8] = Box::leak(bytes.to_vec().into_boxed_slice());
            assert_eq!(dialog(&[Expect(START_TLS_REQUEST), Send(bytes)]).await, malformed(), "{bytes:x?}");
        }
    }

    #[tokio::test]
    async fn oversized_responses_are_rejected() {
        let steps = [Expect(START_TLS_REQUEST), Send(b"\x30\x84\x7f\xff\xff\xff")];
        assert_eq!(dialog(&steps).await, Err(StartTlsError::TooLong(super::super::MAX_REPLY)));
    }

    #[tokio::test]
    async fn data_after_the_response_is_rejected() {
        let mut bytes = response(1, 0, "", false).to_vec();
        bytes.extend_from_slice(b"\x30\x00");
        let bytes: &'static [u8] = Box::leak(bytes.into_boxed_slice());
        assert_eq!(
            dialog(&[Expect(START_TLS_REQUEST), Send(bytes)]).await,
            Err(StartTlsError::TrailingData(2))
        );
    }
}

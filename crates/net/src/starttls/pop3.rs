//! POP3: `CAPA`, `STLS` (RFC 2595 §4, RFC 2449).

use tokio::io::{AsyncRead, AsyncWrite};

use super::{Conversation, StartTlsError};

/// Most lines a `CAPA` response may have.
const MAX_CAPABILITIES: usize = 1000;

/// POP3 dialog: greeting `+OK`, `CAPA` (must list `STLS`; a refused `CAPA` skips the check), `STLS`,
/// go-ahead `+OK`.
///
/// # Errors
///
/// [`StartTlsError::NotOffered`] if `STLS` is not listed or refused (`-ERR`) with the `CAPA` resp. `STLS`
/// reply; [`StartTlsError::Unexpected`] for any other reply.
pub async fn pop3<S>(c: &mut Conversation<S>) -> Result<(), StartTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let greeting = c.read_line().await?;
    if !is_ok(&greeting) {
        return Err(StartTlsError::Unexpected(greeting));
    }
    c.send(b"CAPA\r\n").await?;
    let status = c.read_line().await?;
    if is_ok(&status) {
        let mut lines = vec![status];
        loop {
            if lines.len() > MAX_CAPABILITIES {
                return Err(StartTlsError::Unexpected(format!(
                    "CAPA response longer than {MAX_CAPABILITIES} lines"
                )));
            }
            let line = c.read_line().await?;
            let end = line == ".";
            lines.push(line);
            if end {
                break;
            }
        }
        let listed = lines[1..]
            .iter()
            .any(|l| l.split_ascii_whitespace().next().is_some_and(|k| k.eq_ignore_ascii_case("STLS")));
        if !listed {
            return Err(StartTlsError::NotOffered(lines.join("\n")));
        }
    } else if !is_err(&status) {
        return Err(StartTlsError::Unexpected(status));
    }
    c.send(b"STLS\r\n").await?;
    match c.read_line().await? {
        reply if is_ok(&reply) => Ok(()),
        reply if is_err(&reply) => Err(StartTlsError::NotOffered(reply)),
        reply => Err(StartTlsError::Unexpected(reply)),
    }
}

/// Positive status indicator.
fn is_ok(line: &str) -> bool {
    line.starts_with("+OK")
}

/// Negative status indicator.
fn is_err(line: &str) -> bool {
    line.starts_with("-ERR")
}

#[cfg(test)]
mod tests {
    use super::super::script::{
        Step::{self, Expect, Send},
        run,
    };
    use super::*;

    const GREETING: &[u8] = b"+OK POP3 ready\r\n";

    async fn dialog(steps: &[Step]) -> Result<(), StartTlsError> {
        let (result, received, expected) = run(steps, async |c| pop3(c).await).await;
        assert_eq!(received, expected);
        result
    }

    #[tokio::test]
    async fn upgrade_after_capa_and_stls() {
        let steps = [
            Send(GREETING),
            Expect(b"CAPA\r\n"),
            Send(b"+OK Capability list follows\r\nTOP\r\nstls\r\nSASL PLAIN\r\n.\r\n"),
            Expect(b"STLS\r\n"),
            Send(b"+OK Begin TLS negotiation\r\n"),
        ];
        assert_eq!(dialog(&steps).await, Ok(()));
    }

    #[tokio::test]
    async fn stls_is_tried_when_capa_is_unknown() {
        let steps = [
            Send(GREETING),
            Expect(b"CAPA\r\n"),
            Send(b"-ERR unknown command\r\n"),
            Expect(b"STLS\r\n"),
            Send(b"+OK\r\n"),
        ];
        assert_eq!(dialog(&steps).await, Ok(()));
    }

    #[tokio::test]
    async fn stls_not_listed() {
        let steps = [Send(GREETING), Expect(b"CAPA\r\n"), Send(b"+OK\r\nTOP\r\nUSER\r\n.\r\n")];
        assert_eq!(dialog(&steps).await, Err(StartTlsError::NotOffered("+OK\nTOP\nUSER\n.".to_owned())));
    }

    #[tokio::test]
    async fn stls_refused() {
        let steps = [
            Send(GREETING),
            Expect(b"CAPA\r\n"),
            Send(b"+OK\r\nSTLS\r\n.\r\n"),
            Expect(b"STLS\r\n"),
            Send(b"-ERR not now\r\n"),
        ];
        assert_eq!(dialog(&steps).await, Err(StartTlsError::NotOffered("-ERR not now".to_owned())));
    }

    #[tokio::test]
    async fn other_replies_are_unexpected() {
        assert_eq!(
            dialog(&[Send(b"-ERR go away\r\n")]).await,
            Err(StartTlsError::Unexpected("-ERR go away".to_owned()))
        );
        assert_eq!(
            dialog(&[Send(GREETING), Expect(b"CAPA\r\n"), Send(b"* OK\r\n")]).await,
            Err(StartTlsError::Unexpected("* OK".to_owned()))
        );
        let steps = [
            Send(GREETING),
            Expect(b"CAPA\r\n"),
            Send(b"+OK\r\nSTLS\r\n.\r\n"),
            Expect(b"STLS\r\n"),
            Send(b"x\r\n"),
        ];
        assert_eq!(dialog(&steps).await, Err(StartTlsError::Unexpected("x".to_owned())));
    }

    #[tokio::test]
    async fn endless_capability_lists_are_rejected() {
        let endless: &'static [u8] = Box::leak(b"X\r\n".repeat(MAX_CAPABILITIES + 1).into_boxed_slice());
        let steps = [Send(GREETING), Expect(b"CAPA\r\n"), Send(b"+OK\r\n"), Send(endless)];
        assert_eq!(
            dialog(&steps).await,
            Err(StartTlsError::Unexpected(format!("CAPA response longer than {MAX_CAPABILITIES} lines")))
        );
    }
}

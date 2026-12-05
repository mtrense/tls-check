//! FTP: `AUTH TLS` (RFC 4217).

use tokio::io::{AsyncRead, AsyncWrite};

use super::reply::read_reply;
use super::{Conversation, StartTlsError};

/// FTP dialog: greeting `220`, `AUTH TLS`, go-ahead `234`.
///
/// # Errors
///
/// [`StartTlsError::NotOffered`] if `AUTH TLS` is refused (`4yz`/`5yz`, e.g. `502`, `504`, `534`) with that
/// reply; [`StartTlsError::Unexpected`] for any other reply.
pub async fn ftp<S>(c: &mut Conversation<S>) -> Result<(), StartTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let greeting = read_reply(c).await?;
    if greeting.code != 220 {
        return Err(StartTlsError::Unexpected(greeting.text()));
    }
    c.send(b"AUTH TLS\r\n").await?;
    match read_reply(c).await? {
        reply if reply.code == 234 => Ok(()),
        reply if reply.is_negative() => Err(StartTlsError::NotOffered(reply.text())),
        reply => Err(StartTlsError::Unexpected(reply.text())),
    }
}

#[cfg(test)]
mod tests {
    use super::super::script::{
        Step::{self, Expect, Send},
        run,
    };
    use super::*;

    const AUTH: &[u8] = b"AUTH TLS\r\n";

    async fn dialog(steps: &[Step]) -> Result<(), StartTlsError> {
        let (result, received, expected) = run(steps, async |c| ftp(c).await).await;
        assert_eq!(received, expected);
        result
    }

    #[tokio::test]
    async fn upgrade_after_auth_tls() {
        let steps =
            [Send(b"220-Welcome\r\n to FTP\r\n220 ready\r\n"), Expect(AUTH), Send(b"234 AUTH TLS ok\r\n")];
        assert_eq!(dialog(&steps).await, Ok(()));
    }

    #[tokio::test]
    async fn auth_tls_refused() {
        for reply in
            [&b"502 not implemented\r\n"[..], b"504 unknown\r\n", b"534 policy\r\n", b"431 later\r\n"]
        {
            let text = String::from_utf8_lossy(&reply[..reply.len() - 2]).into_owned();
            let reply: &'static [u8] = Box::leak(reply.to_vec().into_boxed_slice());
            let steps = [Send(b"220 ready\r\n"), Expect(AUTH), Send(reply)];
            assert_eq!(dialog(&steps).await, Err(StartTlsError::NotOffered(text)));
        }
    }

    #[tokio::test]
    async fn other_replies_are_unexpected() {
        assert_eq!(
            dialog(&[Send(b"421 too many users\r\n")]).await,
            Err(StartTlsError::Unexpected("421 too many users".to_owned()))
        );
        let steps = [Send(b"220 ready\r\n"), Expect(AUTH), Send(b"334 ADAT required\r\n")];
        assert_eq!(dialog(&steps).await, Err(StartTlsError::Unexpected("334 ADAT required".to_owned())));
    }
}

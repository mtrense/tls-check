//! PostgreSQL: `SSLRequest` (PostgreSQL protocol, "SSL Session Encryption").

use tokio::io::{AsyncRead, AsyncWrite};

use super::{Conversation, StartTlsError};

/// Length 8, request code 80877103.
const SSL_REQUEST: &[u8] = b"\x00\x00\x00\x08\x04\xd2\x16\x2f";

/// PostgreSQL dialog: `SSLRequest`, go-ahead `S`.
///
/// # Errors
///
/// [`StartTlsError::NotOffered`] for `N` (SSL not supported); [`StartTlsError::Unexpected`] for anything else
/// (e.g. `E`, an error message from a server too old to know `SSLRequest`).
pub async fn postgres<S>(c: &mut Conversation<S>) -> Result<(), StartTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    c.send(SSL_REQUEST).await?;
    match c.read_exact(1).await?[0] {
        b'S' => Ok(()),
        b'N' => Err(StartTlsError::NotOffered("N".to_owned())),
        other => Err(StartTlsError::Unexpected(other.escape_ascii().to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::super::script::{
        Step::{self, Expect, Send},
        run,
    };
    use super::*;

    async fn dialog(steps: &[Step]) -> Result<(), StartTlsError> {
        let (result, received, expected) = run(steps, async |c| postgres(c).await).await;
        assert_eq!(received, expected);
        result
    }

    #[tokio::test]
    async fn upgrade_after_s() {
        assert_eq!(dialog(&[Expect(SSL_REQUEST), Send(b"S")]).await, Ok(()));
    }

    #[tokio::test]
    async fn n_is_not_offered() {
        assert_eq!(
            dialog(&[Expect(SSL_REQUEST), Send(b"N")]).await,
            Err(StartTlsError::NotOffered("N".to_owned()))
        );
    }

    #[tokio::test]
    async fn anything_else_is_unexpected() {
        assert_eq!(
            dialog(&[Expect(SSL_REQUEST), Send(b"E\x00\x00\x00\x10")]).await,
            Err(StartTlsError::Unexpected("E".to_owned()))
        );
        assert_eq!(
            dialog(&[Expect(SSL_REQUEST), Send(b"\x15\x03\x01")]).await,
            Err(StartTlsError::Unexpected("\\x15".to_owned()))
        );
    }

    #[tokio::test]
    async fn data_after_s_is_rejected() {
        // CVE-2021-23222: a man in the middle injecting a reply after the go-ahead.
        assert_eq!(
            dialog(&[Expect(SSL_REQUEST), Send(b"SZ\x00\x00\x00\x05I")]).await,
            Err(StartTlsError::TrailingData(6))
        );
    }
}

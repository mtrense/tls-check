//! SMTP: `EHLO`, `STARTTLS` (RFC 3207).

use tokio::io::{AsyncRead, AsyncWrite};

use super::reply::{Reply, read_reply};
use super::{Conversation, StartTlsError};

/// SMTP dialog: greeting `220`, `EHLO <client_name>` (the `STARTTLS` keyword must be advertised), `STARTTLS`,
/// go-ahead `220`.
///
/// `client_name` identifies the client in `EHLO` (a domain or address literal, RFC 5321 §4.1.1.1).
///
/// # Errors
///
/// [`StartTlsError::NotOffered`] if `STARTTLS` is not advertised or refused (`4yz`/`5yz`) — with the `EHLO`
/// resp. `STARTTLS` reply; [`StartTlsError::Unexpected`] for any other reply.
pub async fn smtp<S>(c: &mut Conversation<S>, client_name: &str) -> Result<(), StartTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let greeting = read_reply(c).await?;
    if greeting.code != 220 {
        return Err(StartTlsError::Unexpected(greeting.text()));
    }
    c.send(format!("EHLO {client_name}\r\n").as_bytes()).await?;
    let ehlo = read_reply(c).await?;
    if !ehlo.is_positive_completion() {
        return Err(StartTlsError::Unexpected(ehlo.text()));
    }
    if !advertises_starttls(&ehlo) {
        return Err(StartTlsError::NotOffered(ehlo.text()));
    }
    c.send(b"STARTTLS\r\n").await?;
    match read_reply(c).await? {
        reply if reply.code == 220 => Ok(()),
        reply if reply.is_negative() => Err(StartTlsError::NotOffered(reply.text())),
        reply => Err(StartTlsError::Unexpected(reply.text())),
    }
}

/// Whether an `EHLO` reply lists the `STARTTLS` keyword (first word of a line after the first, any case).
fn advertises_starttls(ehlo: &Reply) -> bool {
    ehlo.texts()
        .skip(1)
        .any(|text| text.split_ascii_whitespace().next().is_some_and(|k| k.eq_ignore_ascii_case("STARTTLS")))
}

#[cfg(test)]
mod tests {
    use super::super::script::{
        Step::{Expect, Send},
        run,
    };
    use super::*;

    const GREETING: &[u8] = b"220 mx.example ESMTP\r\n";
    const EHLO: &[u8] = b"EHLO client.example\r\n";
    const CAPABILITIES: &[u8] = b"250-mx.example\r\n250-PIPELINING\r\n250-STARTTLS\r\n250 8BITMIME\r\n";

    async fn dialog(steps: &[super::super::script::Step]) -> Result<(), StartTlsError> {
        let (result, received, expected) = run(steps, async |c| smtp(c, "client.example").await).await;
        assert_eq!(received, expected);
        result
    }

    #[tokio::test]
    async fn upgrade_after_ehlo_and_starttls() {
        let steps = [
            Send(GREETING),
            Expect(EHLO),
            Send(CAPABILITIES),
            Expect(b"STARTTLS\r\n"),
            Send(b"220 2.0.0 Ready to start TLS\r\n"),
        ];
        assert_eq!(dialog(&steps).await, Ok(()));
    }

    #[tokio::test]
    async fn multi_line_greeting_and_lowercase_keyword() {
        let steps = [
            Send(b"220-mx.example\r\n220-no UCE\r\n220 ESMTP\r\n"),
            Expect(EHLO),
            Send(b"250-mx.example\r\n250 starttls\r\n"),
            Expect(b"STARTTLS\r\n"),
            Send(b"220 go\r\n"),
        ];
        assert_eq!(dialog(&steps).await, Ok(()));
    }

    #[tokio::test]
    async fn starttls_not_advertised() {
        let steps = [Send(GREETING), Expect(EHLO), Send(b"250-mx.example\r\n250-STARTTLSX\r\n250 SIZE\r\n")];
        assert_eq!(
            dialog(&steps).await,
            Err(StartTlsError::NotOffered("250-mx.example\n250-STARTTLSX\n250 SIZE".to_owned()))
        );
    }

    #[tokio::test]
    async fn starttls_refused() {
        let steps = [
            Send(GREETING),
            Expect(EHLO),
            Send(CAPABILITIES),
            Expect(b"STARTTLS\r\n"),
            Send(b"454 4.7.0 TLS not available\r\n"),
        ];
        assert_eq!(
            dialog(&steps).await,
            Err(StartTlsError::NotOffered("454 4.7.0 TLS not available".to_owned()))
        );
    }

    #[tokio::test]
    async fn refused_service_and_odd_replies_are_unexpected() {
        assert_eq!(
            dialog(&[Send(b"554 go away\r\n")]).await,
            Err(StartTlsError::Unexpected("554 go away".to_owned()))
        );
        assert_eq!(
            dialog(&[Send(GREETING), Expect(EHLO), Send(b"502 EHLO unknown\r\n")]).await,
            Err(StartTlsError::Unexpected("502 EHLO unknown".to_owned()))
        );
        let steps =
            [Send(GREETING), Expect(EHLO), Send(CAPABILITIES), Expect(b"STARTTLS\r\n"), Send(b"250 ok\r\n")];
        assert_eq!(dialog(&steps).await, Err(StartTlsError::Unexpected("250 ok".to_owned())));
    }

    #[tokio::test]
    async fn data_after_the_go_ahead_is_rejected() {
        let steps = [
            Send(GREETING),
            Expect(EHLO),
            Send(CAPABILITIES),
            Expect(b"STARTTLS\r\n"),
            Send(b"220 go\r\n250 injected\r\n"),
        ];
        assert_eq!(dialog(&steps).await, Err(StartTlsError::TrailingData(14)));
    }
}

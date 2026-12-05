//! IMAP: `CAPABILITY`, `STARTTLS` (RFC 9051 §6.2.1, RFC 3501 §6.2.1).

use tokio::io::{AsyncRead, AsyncWrite};

use super::{Conversation, StartTlsError};

/// Most untagged lines accepted while waiting for a tagged response.
const MAX_UNTAGGED: usize = 1000;

/// IMAP dialog: greeting `* OK`, `A1 CAPABILITY` (must list `STARTTLS`), `A2 STARTTLS`, go-ahead `A2 OK`.
///
/// # Errors
///
/// [`StartTlsError::NotOffered`] if `STARTTLS` is not listed (with the capability line), refused (`NO`/`BAD`)
/// or impossible because the server greets with `* PREAUTH` (already authenticated);
/// [`StartTlsError::Unexpected`] for any other reply.
pub async fn imap<S>(c: &mut Conversation<S>) -> Result<(), StartTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let greeting = c.read_line().await?;
    match status(&greeting, "*") {
        Some(s) if s.eq_ignore_ascii_case("OK") => {}
        Some(s) if s.eq_ignore_ascii_case("PREAUTH") => return Err(StartTlsError::NotOffered(greeting)),
        _ => return Err(StartTlsError::Unexpected(greeting)),
    }

    c.send(b"A1 CAPABILITY\r\n").await?;
    let (done, untagged) = tagged(c, "A1").await?;
    if !status(&done, "A1").is_some_and(|s| s.eq_ignore_ascii_case("OK")) {
        return Err(StartTlsError::Unexpected(done));
    }
    let capabilities: Vec<String> = untagged
        .into_iter()
        .filter(|line| status(line, "*").is_some_and(|s| s.eq_ignore_ascii_case("CAPABILITY")))
        .collect();
    let listed = capabilities
        .iter()
        .any(|line| line.split_ascii_whitespace().skip(2).any(|cap| cap.eq_ignore_ascii_case("STARTTLS")));
    if !listed {
        return Err(StartTlsError::NotOffered(if capabilities.is_empty() {
            done
        } else {
            capabilities.join("\n")
        }));
    }

    c.send(b"A2 STARTTLS\r\n").await?;
    let (done, _) = tagged(c, "A2").await?;
    match status(&done, "A2") {
        Some(s) if s.eq_ignore_ascii_case("OK") => Ok(()),
        Some(s) if s.eq_ignore_ascii_case("NO") || s.eq_ignore_ascii_case("BAD") => {
            Err(StartTlsError::NotOffered(done))
        }
        _ => Err(StartTlsError::Unexpected(done)),
    }
}

/// The second word of `line` if its first word is `tag`.
fn status<'a>(line: &'a str, tag: &str) -> Option<&'a str> {
    let mut words = line.split_ascii_whitespace();
    (words.next()? == tag).then(|| words.next()).flatten()
}

/// Reads untagged responses up to the tagged response with `tag`; returns it and the untagged lines.
///
/// # Errors
///
/// [`StartTlsError::Unexpected`] for `* BYE`, a line that is neither untagged nor tagged with `tag`, or more
/// than [`MAX_UNTAGGED`] untagged lines.
async fn tagged<S>(c: &mut Conversation<S>, tag: &str) -> Result<(String, Vec<String>), StartTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut untagged = Vec::new();
    loop {
        let line = c.read_line().await?;
        if status(&line, tag).is_some() {
            return Ok((line, untagged));
        }
        match status(&line, "*") {
            Some(s) if !s.eq_ignore_ascii_case("BYE") => {}
            _ => return Err(StartTlsError::Unexpected(line)),
        }
        if untagged.len() >= MAX_UNTAGGED {
            return Err(StartTlsError::Unexpected(format!("more than {MAX_UNTAGGED} untagged responses")));
        }
        untagged.push(line);
    }
}

#[cfg(test)]
mod tests {
    use super::super::script::{
        Step::{self, Expect, Send},
        run,
    };
    use super::*;

    const GREETING: &[u8] = b"* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n";
    const CAPABILITY: &[u8] = b"A1 CAPABILITY\r\n";
    const STARTTLS: &[u8] = b"A2 STARTTLS\r\n";

    async fn dialog(steps: &[Step]) -> Result<(), StartTlsError> {
        let (result, received, expected) = run(steps, async |c| imap(c).await).await;
        assert_eq!(received, expected);
        result
    }

    #[tokio::test]
    async fn upgrade_after_capability_and_starttls() {
        let steps = [
            Send(GREETING),
            Expect(CAPABILITY),
            Send(b"* CAPABILITY IMAP4rev1 LITERAL+ starttls LOGINDISABLED\r\nA1 OK done\r\n"),
            Expect(STARTTLS),
            Send(b"A2 OK Begin TLS negotiation now\r\n"),
        ];
        assert_eq!(dialog(&steps).await, Ok(()));
    }

    #[tokio::test]
    async fn untagged_lines_before_tagged_responses_are_skipped() {
        let steps = [
            Send(GREETING),
            Expect(CAPABILITY),
            Send(b"* OK still here\r\n* CAPABILITY IMAP4rev1\r\n* CAPABILITY STARTTLS\r\nA1 OK\r\n"),
            Expect(STARTTLS),
            Send(b"* OK hint\r\nA2 ok go\r\n"),
        ];
        assert_eq!(dialog(&steps).await, Ok(()));
    }

    #[tokio::test]
    async fn starttls_not_listed() {
        let steps =
            [Send(GREETING), Expect(CAPABILITY), Send(b"* CAPABILITY IMAP4rev1 STARTTLSX\r\nA1 OK\r\n")];
        assert_eq!(
            dialog(&steps).await,
            Err(StartTlsError::NotOffered("* CAPABILITY IMAP4rev1 STARTTLSX".to_owned()))
        );
    }

    #[tokio::test]
    async fn starttls_refused() {
        for reply in ["A2 NO not now", "A2 BAD unknown command"] {
            let bytes: &'static [u8] = Box::leak(format!("{reply}\r\n").into_bytes().into_boxed_slice());
            let steps = [
                Send(GREETING),
                Expect(CAPABILITY),
                Send(b"* CAPABILITY IMAP4rev1 STARTTLS\r\nA1 OK\r\n"),
                Expect(STARTTLS),
                Send(bytes),
            ];
            assert_eq!(dialog(&steps).await, Err(StartTlsError::NotOffered(reply.to_owned())));
        }
    }

    #[tokio::test]
    async fn preauth_cannot_be_upgraded() {
        assert_eq!(
            dialog(&[Send(b"* PREAUTH welcome\r\n")]).await,
            Err(StartTlsError::NotOffered("* PREAUTH welcome".to_owned()))
        );
    }

    #[tokio::test]
    async fn other_replies_are_unexpected() {
        for greeting in ["* BYE overloaded", "+OK POP3", "220 smtp"] {
            let bytes: &'static [u8] = Box::leak(format!("{greeting}\r\n").into_bytes().into_boxed_slice());
            assert_eq!(dialog(&[Send(bytes)]).await, Err(StartTlsError::Unexpected(greeting.to_owned())));
        }
        let steps = [Send(GREETING), Expect(CAPABILITY), Send(b"A1 NO\r\n")];
        assert_eq!(dialog(&steps).await, Err(StartTlsError::Unexpected("A1 NO".to_owned())));
        let steps = [Send(GREETING), Expect(CAPABILITY), Send(b"* BYE shutting down\r\n")];
        assert_eq!(dialog(&steps).await, Err(StartTlsError::Unexpected("* BYE shutting down".to_owned())));
        let steps = [Send(GREETING), Expect(CAPABILITY), Send(b"B7 OK\r\n")];
        assert_eq!(dialog(&steps).await, Err(StartTlsError::Unexpected("B7 OK".to_owned())));
    }

    #[tokio::test]
    async fn endless_untagged_lines_are_rejected() {
        let endless: &'static [u8] = Box::leak(b"* OK\r\n".repeat(MAX_UNTAGGED + 1).into_boxed_slice());
        let steps = [Send(GREETING), Expect(CAPABILITY), Send(endless)];
        assert_eq!(
            dialog(&steps).await,
            Err(StartTlsError::Unexpected(format!("more than {MAX_UNTAGGED} untagged responses")))
        );
    }
}

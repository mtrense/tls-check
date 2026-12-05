//! Numeric multi-line replies shared by SMTP (RFC 5321 §4.2) and FTP (RFC 959 §4.2).

use tokio::io::{AsyncRead, AsyncWrite};

use super::{Conversation, StartTlsError};

/// Most lines one reply may have; protects against servers streaming continuation lines forever.
const MAX_LINES: usize = 1000;

/// A complete reply: its three-digit code and the lines as received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Reply {
    pub(super) code: u16,
    pub(super) lines: Vec<String>,
}

impl Reply {
    /// The text after code and separator of each line (lines without code yield their whole content).
    pub(super) fn texts(&self) -> impl Iterator<Item = &str> {
        self.lines.iter().map(|line| match code_of(line) {
            Some(_) => line.get(4..).unwrap_or(""),
            None => line.as_str(),
        })
    }

    /// The reply as received, lines joined by `\n`.
    pub(super) fn text(&self) -> String {
        self.lines.join("\n")
    }

    /// `2yz`.
    pub(super) fn is_positive_completion(&self) -> bool {
        (200..300).contains(&self.code)
    }

    /// `4yz` or `5yz`: the server refuses.
    pub(super) fn is_negative(&self) -> bool {
        (400..600).contains(&self.code)
    }
}

/// The code of a line starting with three digits followed by `-`, ` ` or nothing.
fn code_of(line: &str) -> Option<u16> {
    let digits = line.get(..3)?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match line.as_bytes().get(3) {
        None | Some(b' ' | b'-') => digits.parse().ok(),
        Some(_) => None,
    }
}

/// Reads one reply: a first line `ddd-…` continues until a line `ddd …` (or `ddd`) with the same code; lines
/// in between may have any content (FTP). A first line `ddd …` is the whole reply.
///
/// # Errors
///
/// [`StartTlsError::Unexpected`] if the first line has no code or the reply exceeds [`MAX_LINES`]; transport
/// errors of [`Conversation::read_line`].
pub(super) async fn read_reply<S>(c: &mut Conversation<S>) -> Result<Reply, StartTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let first = c.read_line().await?;
    let Some(code) = code_of(&first) else {
        return Err(StartTlsError::Unexpected(first));
    };
    let mut multi_line = first.as_bytes().get(3) == Some(&b'-');
    let mut lines = vec![first];
    while multi_line {
        if lines.len() >= MAX_LINES {
            return Err(StartTlsError::Unexpected(format!("reply longer than {MAX_LINES} lines")));
        }
        let line = c.read_line().await?;
        multi_line = code_of(&line) != Some(code) || line.as_bytes().get(3) == Some(&b'-');
        lines.push(line);
    }
    Ok(Reply { code, lines })
}

#[cfg(test)]
mod tests {
    use super::super::script::{Step::Send, run};
    use super::*;

    async fn reply(bytes: &'static [u8]) -> Result<Reply, StartTlsError> {
        let mut got = None;
        let (result, ..) = run(&[Send(bytes)], async |c| {
            got = Some(read_reply(c).await?);
            Ok(())
        })
        .await;
        result.map(|()| got.expect("reply"))
    }

    fn lines(lines: &[&str]) -> Vec<String> {
        lines.iter().map(|&l| l.to_owned()).collect()
    }

    #[tokio::test]
    async fn single_line() {
        assert_eq!(reply(b"220 ready\r\n").await, Ok(Reply { code: 220, lines: lines(&["220 ready"]) }));
        assert_eq!(reply(b"220\r\n").await, Ok(Reply { code: 220, lines: lines(&["220"]) }));
    }

    #[tokio::test]
    async fn multi_line_until_the_last_line_with_the_same_code() {
        let r = reply(b"250-mx.example\r\n250-PIPELINING\r\n250 STARTTLS\r\n").await.unwrap();
        assert_eq!(r.code, 250);
        assert_eq!(r.texts().collect::<Vec<_>>(), ["mx.example", "PIPELINING", "STARTTLS"]);
        assert_eq!(r.text(), "250-mx.example\n250-PIPELINING\n250 STARTTLS");
    }

    #[tokio::test]
    async fn ftp_continuation_lines_may_have_any_content() {
        let r = reply(b"220-Welcome\r\n  to the\r\n123 server\r\n220-still\r\n220 ready\r\n").await.unwrap();
        assert_eq!(r.code, 220);
        assert_eq!(r.lines.len(), 5);
        assert_eq!(r.texts().collect::<Vec<_>>(), ["Welcome", "  to the", "server", "still", "ready"]);
    }

    #[tokio::test]
    async fn first_line_without_a_code_is_unexpected() {
        for bytes in [&b"hello\r\n"[..], b"22 x\r\n", b"2200 x\r\n", b"* OK IMAP\r\n"] {
            let line = String::from_utf8_lossy(&bytes[..bytes.len() - 2]).into_owned();
            let bytes: &'static [u8] = Box::leak(bytes.to_vec().into_boxed_slice());
            assert_eq!(reply(bytes).await, Err(StartTlsError::Unexpected(line)));
        }
    }

    #[tokio::test]
    async fn endless_replies_are_rejected() {
        let endless: &'static [u8] = Box::leak(b"250-x\r\n".repeat(MAX_LINES + 1).into_boxed_slice());
        assert_eq!(
            reply(endless).await,
            Err(StartTlsError::Unexpected(format!("reply longer than {MAX_LINES} lines")))
        );
    }

    #[test]
    fn classes() {
        let r = |code| Reply { code, lines: Vec::new() };
        assert!(r(250).is_positive_completion() && !r(250).is_negative());
        assert!(r(454).is_negative() && r(502).is_negative());
        assert!(!r(334).is_negative() && !r(334).is_positive_completion());
    }
}

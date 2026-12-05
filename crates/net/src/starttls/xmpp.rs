//! XMPP: stream header, `<starttls/>` (RFC 6120 §5).

use tokio::io::{AsyncRead, AsyncWrite};

use super::{Conversation, StartTlsError};

/// Namespace of the STARTTLS elements.
const NS_TLS: &str = "urn:ietf:params:xml:ns:xmpp-tls";

/// Most tags accepted before the stream features end.
const MAX_TAGS: usize = 1000;

/// XMPP client-to-server dialog: opens the stream to `domain` (the XMPP service domain, `to=`), reads the stream
/// features (must contain `<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'>`), sends `<starttls/>`, go-ahead
/// `<proceed/>`.
///
/// No XML parser: the server's output is split into tags at `>` (attribute values containing `>` are not
/// supported); text content is ignored.
///
/// # Errors
///
/// [`StartTlsError::NotOffered`] if the features lack `<starttls>` (with the features as received) or the server
/// answers `<failure/>`; [`StartTlsError::Unexpected`] for a stream error, a closed stream or anything else.
pub async fn xmpp<S>(c: &mut Conversation<S>, domain: &str) -> Result<(), StartTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    c.send(
        format!(
            "<?xml version='1.0'?><stream:stream xmlns='jabber:client' \
             xmlns:stream='http://etherx.jabber.org/streams' to='{}' version='1.0'>",
            escape(domain)
        )
        .as_bytes(),
    )
    .await?;

    let mut opened = false;
    // The stream features as received, once they started.
    let mut features: Option<String> = None;
    let mut offered = false;
    for _ in 0..MAX_TAGS {
        let raw = next(c).await?;
        let Some(start) = raw.find('<') else { return Err(StartTlsError::Unexpected(raw)) };
        let (text, tag) = raw.split_at(start);
        if let Some(features) = &mut features {
            features.push_str(&raw);
            match Tag::parse(tag) {
                Tag::Start("starttls") | Tag::Empty("starttls") if declares_tls_namespace(tag) => {
                    offered = true;
                }
                Tag::End("features") if offered => return starttls(c).await,
                Tag::End("features") => return Err(StartTlsError::NotOffered(features.clone())),
                _ => {}
            }
            continue;
        }
        if !text.trim().is_empty() {
            return Err(StartTlsError::Unexpected(raw));
        }
        match Tag::parse(tag) {
            Tag::Declaration => {}
            Tag::Start("stream") if !opened => opened = true,
            Tag::Start("features") if opened => features = Some(tag.to_owned()),
            Tag::Empty("features") if opened => return Err(StartTlsError::NotOffered(tag.to_owned())),
            Tag::Start("error") if opened => {
                let detail = next(c).await.unwrap_or_default();
                return Err(StartTlsError::Unexpected(format!("{tag}{}", detail.trim_start())));
            }
            _ => return Err(StartTlsError::Unexpected(tag.to_owned())),
        }
    }
    Err(StartTlsError::Unexpected(format!("more than {MAX_TAGS} tags before the stream features end")))
}

/// Sends `<starttls/>` and reads the go-ahead `<proceed/>`.
async fn starttls<S>(c: &mut Conversation<S>) -> Result<(), StartTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    c.send(format!("<starttls xmlns='{NS_TLS}'/>").as_bytes()).await?;
    let raw = next(c).await?;
    let tag = raw.trim_start();
    match Tag::parse(tag) {
        Tag::Empty("proceed") => Ok(()),
        Tag::Start("proceed") => match next(c).await? {
            end if Tag::parse(end.trim_start()) == Tag::End("proceed") => Ok(()),
            other => Err(StartTlsError::Unexpected(other)),
        },
        Tag::Empty("failure") | Tag::Start("failure") => Err(StartTlsError::NotOffered(tag.to_owned())),
        _ => Err(StartTlsError::Unexpected(raw)),
    }
}

/// Everything up to and including the next `>`.
async fn next<S>(c: &mut Conversation<S>) -> Result<String, StartTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    Ok(String::from_utf8_lossy(&c.read_until(b'>').await?).into_owned())
}

/// A tag by kind and local name (namespace prefix removed).
#[derive(Debug, PartialEq, Eq)]
enum Tag<'a> {
    /// `<?…?>`, `<!…>`.
    Declaration,
    Start(&'a str),
    End(&'a str),
    /// `<…/>`.
    Empty(&'a str),
    /// Not a tag.
    Other,
}

impl<'a> Tag<'a> {
    fn parse(tag: &'a str) -> Tag<'a> {
        let Some(inner) = tag.strip_prefix('<') else { return Tag::Other };
        if inner.starts_with(['?', '!']) {
            return Tag::Declaration;
        }
        let (end, inner) = match inner.strip_prefix('/') {
            Some(inner) => (true, inner),
            None => (false, inner),
        };
        let name =
            inner.split(|ch: char| ch.is_ascii_whitespace() || ch == '/' || ch == '>').next().unwrap_or("");
        let local = name.rsplit(':').next().unwrap_or(name);
        match (end, tag.ends_with("/>")) {
            (true, _) => Tag::End(local),
            (false, true) => Tag::Empty(local),
            (false, false) => Tag::Start(local),
        }
    }
}

/// Whether a tag declares the STARTTLS namespace as default namespace.
fn declares_tls_namespace(tag: &str) -> bool {
    tag.contains(&format!("xmlns='{NS_TLS}'")) || tag.contains(&format!("xmlns=\"{NS_TLS}\""))
}

/// `domain` for an XML attribute value in single quotes.
fn escape(domain: &str) -> String {
    domain.replace('&', "&amp;").replace('<', "&lt;").replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::super::script::{
        Step::{self, Expect, Send},
        run,
    };
    use super::*;

    const OPEN: &[u8] = b"<?xml version='1.0'?><stream:stream xmlns='jabber:client' \
        xmlns:stream='http://etherx.jabber.org/streams' to='chat.example' version='1.0'>";
    const SERVER_OPEN: &[u8] = b"<?xml version='1.0'?>\n<stream:stream xmlns='jabber:client' \
        xmlns:stream='http://etherx.jabber.org/streams' id='x1' from='chat.example' version='1.0'>";
    const STARTTLS: &[u8] = b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>";

    async fn dialog(steps: &[Step]) -> Result<(), StartTlsError> {
        let (result, received, expected) = run(steps, async |c| xmpp(c, "chat.example").await).await;
        assert_eq!(received, expected);
        result
    }

    #[tokio::test]
    async fn upgrade_after_features_and_starttls() {
        let steps = [
            Expect(OPEN),
            Send(SERVER_OPEN),
            Send(b"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls>"),
            Send(b"<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms>"),
            Send(b"</stream:features>"),
            Expect(STARTTLS),
            Send(b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"),
        ];
        assert_eq!(dialog(&steps).await, Ok(()));
    }

    #[tokio::test]
    async fn whitespace_self_closing_starttls_and_proceed_with_end_tag() {
        let steps = [
            Expect(OPEN),
            Send(b"<stream:stream xmlns:stream='http://etherx.jabber.org/streams' version=\"1.0\">\n  "),
            Send(b"<stream:features>\n <starttls xmlns=\"urn:ietf:params:xml:ns:xmpp-tls\"/>\n</stream:features>"),
            Expect(STARTTLS),
            Send(b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'></proceed>"),
        ];
        assert_eq!(dialog(&steps).await, Ok(()));
    }

    #[tokio::test]
    async fn starttls_not_offered() {
        let features = "<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>\
            <mechanism>PLAIN</mechanism></mechanisms></stream:features>";
        let bytes: &'static [u8] = Box::leak(features.as_bytes().to_vec().into_boxed_slice());
        let steps = [Expect(OPEN), Send(SERVER_OPEN), Send(bytes)];
        assert_eq!(dialog(&steps).await, Err(StartTlsError::NotOffered(features.to_owned())));
        let steps = [Expect(OPEN), Send(SERVER_OPEN), Send(b"<stream:features/>")];
        assert_eq!(dialog(&steps).await, Err(StartTlsError::NotOffered("<stream:features/>".to_owned())));
        // `<starttls>` of another namespace does not count.
        let steps =
            [Expect(OPEN), Send(SERVER_OPEN), Send(b"<stream:features><starttls/></stream:features>")];
        assert_eq!(
            dialog(&steps).await,
            Err(StartTlsError::NotOffered("<stream:features><starttls/></stream:features>".to_owned()))
        );
    }

    #[tokio::test]
    async fn starttls_refused() {
        let steps = [
            Expect(OPEN),
            Send(SERVER_OPEN),
            Send(b"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>"),
            Expect(STARTTLS),
            Send(b"<failure xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:stream>"),
        ];
        assert_eq!(
            dialog(&steps).await,
            Err(StartTlsError::NotOffered("<failure xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>".to_owned()))
        );
    }

    #[tokio::test]
    async fn stream_errors_and_odd_replies_are_unexpected() {
        let steps = [
            Expect(OPEN),
            Send(SERVER_OPEN),
            Send(b"<stream:error><host-unknown xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error>"),
        ];
        assert_eq!(
            dialog(&steps).await,
            Err(StartTlsError::Unexpected(
                "<stream:error><host-unknown xmlns='urn:ietf:params:xml:ns:xmpp-streams'/>".to_owned()
            ))
        );
        let steps = [Expect(OPEN), Send(SERVER_OPEN), Send(b"</stream:stream>")];
        assert_eq!(dialog(&steps).await, Err(StartTlsError::Unexpected("</stream:stream>".to_owned())));
        let steps = [Expect(OPEN), Send(b"220 smtp ready\r\n<x>")];
        assert_eq!(dialog(&steps).await, Err(StartTlsError::Unexpected("220 smtp ready\r\n<x>".to_owned())));
        let steps = [
            Expect(OPEN),
            Send(SERVER_OPEN),
            Send(b"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>"),
            Expect(STARTTLS),
            Send(b"<success/>"),
        ];
        assert_eq!(dialog(&steps).await, Err(StartTlsError::Unexpected("<success/>".to_owned())));
    }

    #[tokio::test]
    async fn endless_features_are_rejected() {
        let endless: &'static [u8] = Box::leak(b"<x/>".repeat(MAX_TAGS + 1).into_boxed_slice());
        let steps = [Expect(OPEN), Send(SERVER_OPEN), Send(b"<stream:features>"), Send(endless)];
        assert_eq!(
            dialog(&steps).await,
            Err(StartTlsError::Unexpected(format!(
                "more than {MAX_TAGS} tags before the stream features end"
            )))
        );
    }
}

//! Live progress on stderr while a check runs (`--progress`).
//!
//! The engine's [`ProgressSink`] only updates a shared [`State`] behind a mutex; a ticker thread redraws
//! it at a fixed interval and clears it before the report is written. On a terminal the lines are
//! redrawn in place (cursor control); otherwise ("plain", forced with `--progress`) changed lines are
//! printed as new lines at a slower interval.

use std::io::Write;
use std::net::IpAddr;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use owo_colors::OwoColorize;
use tls_check_engine::ProgressSink;
use tls_check_engine::progress::{Connection, Event, Phase, Progress};

/// Lines are cut to this many characters, so they never wrap (a wrapped line would break the in-place
/// redraw, which moves the cursor up by the number of lines drawn).
const MAX_WIDTH: usize = 79;
/// Running phases listed per line; more are summarized as `+N more`.
const MAX_PHASES: usize = 3;
const SPINNER: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

/// How progress is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Style {
    /// Redraw in place with cursor control (a terminal); otherwise print changed lines as new lines.
    pub(crate) interactive: bool,
    pub(crate) color: bool,
    /// Redraw interval; the first draw happens after one interval, so quick runs show nothing.
    pub(crate) interval: Duration,
}

/// What is going on in one scope: the run (`None`) or an endpoint.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Activity {
    /// Started, not yet finished phases in start order (a phase may run several times at once, e.g. OCSP).
    running: Vec<Phase>,
    /// Waiting for a `--max-connections` permit.
    waiting: usize,
    open: usize,
    /// Closed or failed connections.
    done: usize,
}

impl Activity {
    fn is_idle(&self) -> bool {
        self.running.is_empty() && self.waiting == 0 && self.open == 0
    }
}

/// The aggregated progress events of a run.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct State {
    /// Per scope, in the order first seen.
    scopes: Vec<(Option<IpAddr>, Activity)>,
}

impl State {
    fn scope(&mut self, endpoint: Option<IpAddr>) -> &mut Activity {
        let index = if let Some(index) = self.scopes.iter().position(|(e, _)| *e == endpoint) {
            index
        } else {
            self.scopes.push((endpoint, Activity::default()));
            self.scopes.len() - 1
        };
        &mut self.scopes[index].1
    }

    pub(crate) fn apply(&mut self, progress: Progress) {
        let Progress { endpoint, event } = progress;
        match event {
            Event::Started(phase) => self.scope(endpoint).running.push(phase),
            Event::Finished(phase) => {
                let running = &mut self.scope(endpoint).running;
                if let Some(index) = running.iter().position(|&p| p == phase) {
                    running.remove(index);
                }
            }
            Event::Connection(connection) => match connection {
                Connection::Waiting => self.scope(endpoint).waiting += 1,
                Connection::Connecting => {
                    let scope = self.scope(endpoint);
                    scope.waiting = scope.waiting.saturating_sub(1);
                }
                Connection::Failed => self.scope(endpoint).done += 1,
                Connection::Opened(peer) => self.scope(Some(peer.ip())).open += 1,
                Connection::Closed(peer) => {
                    let scope = self.scope(Some(peer.ip()));
                    scope.open = scope.open.saturating_sub(1);
                    scope.done += 1;
                }
            },
        }
    }

    /// The progress lines without styling: `(spinner?, text)` per shown scope. The run scope is shown
    /// while something runs in it or nothing else is known yet; endpoints are always shown (`done` when
    /// nothing runs there).
    fn lines(&self, target: &str) -> Vec<(bool, String)> {
        let any_endpoint = self.scopes.iter().any(|(e, _)| e.is_some());
        self.scopes
            .iter()
            .filter(|(endpoint, activity)| endpoint.is_some() || !activity.is_idle() || !any_endpoint)
            .map(|(endpoint, activity)| {
                let label = endpoint.map_or_else(|| target.to_owned(), |ip| ip.to_string());
                let busy = !activity.is_idle() || endpoint.is_none();
                let mut text = format!("{label}: {}", describe(activity, endpoint.is_none()));
                if text.chars().count() > MAX_WIDTH
                    && let Some((cut, _)) = text.char_indices().nth(MAX_WIDTH - 1)
                {
                    text.truncate(cut);
                    text.push('…');
                }
                (busy, text)
            })
            .collect()
    }
}

fn describe(activity: &Activity, run: bool) -> String {
    let mut phases: Vec<(Phase, usize)> = Vec::new();
    for &phase in &activity.running {
        match phases.iter_mut().find(|(p, _)| *p == phase) {
            Some((_, count)) => *count += 1,
            None => phases.push((phase, 1)),
        }
    }
    let mut parts: Vec<String> = phases
        .iter()
        .take(MAX_PHASES)
        .map(|&(phase, count)| if count > 1 { format!("{} ×{count}", label(phase)) } else { label(phase) })
        .collect();
    if phases.len() > MAX_PHASES {
        parts.push(format!("+{} more", phases.len() - MAX_PHASES));
    }
    let mut text = if !parts.is_empty() {
        parts.join(", ")
    } else if activity.waiting > 0 || activity.open > 0 || run {
        "starting".to_owned()
    } else {
        "done".to_owned()
    };
    let connections: Vec<String> =
        [(activity.done, "done"), (activity.open, "open"), (activity.waiting, "waiting")]
            .into_iter()
            .filter(|&(n, _)| n > 0)
            .map(|(n, what)| format!("{n} {what}"))
            .collect();
    if !connections.is_empty() {
        text.push_str(" · connections: ");
        text.push_str(&connections.join(", "));
    }
    text
}

fn label(phase: Phase) -> String {
    match phase {
        Phase::TrustStore => "loading trust stores".into(),
        Phase::Dns => "DNS".into(),
        Phase::CtLogList => "CT log list".into(),
        Phase::Caa => "CAA".into(),
        Phase::Dane => "DANE".into(),
        Phase::Connect => "connecting".into(),
        Phase::StartTls => "STARTTLS".into(),
        Phase::Handshake => "handshake".into(),
        Phase::Scts => "SCTs".into(),
        Phase::Aia => "AIA".into(),
        Phase::Ocsp => "OCSP".into(),
        Phase::Crl => "CRL".into(),
        Phase::Version(v) => format!("{v}"),
        Phase::CipherSuites(v) => format!("{v} cipher suites"),
        Phase::Groups(v) => format!("{v} groups"),
        Phase::SignatureSchemes(v) => format!("{v} signature schemes"),
        Phase::Renegotiation(v) => format!("{v} renegotiation"),
        Phase::FallbackScsv(v) => format!("{v} fallback SCSV"),
        Phase::Heartbleed(v) => format!("{v} Heartbleed"),
        Phase::Robot(v) => format!("{v} ROBOT"),
        Phase::CcsInjection(v) => format!("{v} CCS injection"),
        Phase::Ticketbleed => "TLSv1.2 Ticketbleed".to_owned(),
        Phase::Hsts => "HSTS".into(),
    }
}

/// Draws [`State`]s to stderr.
#[derive(Debug)]
pub(crate) struct Renderer {
    style: Style,
    target: String,
    /// Lines currently on screen (interactive) or last printed (plain).
    drawn: Vec<String>,
    frame: usize,
}

impl Renderer {
    pub(crate) fn new(style: Style, target: String) -> Self {
        Renderer { style, target, drawn: Vec::new(), frame: 0 }
    }

    /// Moves the cursor to the start of the first drawn line and erases everything below it.
    fn erase(&self, out: &mut impl Write) -> std::io::Result<()> {
        if self.drawn.is_empty() {
            return Ok(());
        }
        out.write_all(b"\r")?;
        if self.drawn.len() > 1 {
            write!(out, "\x1b[{}A", self.drawn.len() - 1)?;
        }
        out.write_all(b"\x1b[J")
    }

    pub(crate) fn draw(&mut self, state: &State, out: &mut impl Write) -> std::io::Result<()> {
        let lines = state.lines(&self.target);
        if self.style.interactive {
            let spinner = SPINNER[self.frame % SPINNER.len()];
            self.frame += 1;
            let rendered: Vec<String> = lines
                .iter()
                .map(|(busy, text)| {
                    let mark = if *busy { spinner } else { '✓' };
                    if self.style.color {
                        format!("{} {}", mark.cyan(), text.dimmed())
                    } else {
                        format!("{mark} {text}")
                    }
                })
                .collect();
            self.erase(out)?;
            out.write_all(rendered.join("\n").as_bytes())?;
            self.drawn = rendered;
        } else {
            let texts: Vec<String> = lines.into_iter().map(|(_, text)| text).collect();
            if texts == self.drawn {
                return Ok(());
            }
            for text in &texts {
                writeln!(out, "{text}")?;
            }
            self.drawn = texts;
        }
        out.flush()
    }

    /// Removes the drawn lines (interactive only; plain lines stay).
    pub(crate) fn clear(&mut self, out: &mut impl Write) -> std::io::Result<()> {
        if self.style.interactive {
            self.erase(out)?;
            self.drawn.clear();
        }
        out.flush()
    }
}

/// Runs `check` with a progress sink drawing to `err` (if `style` is set) and clears the progress before
/// returning, so the caller can write the report.
pub(crate) fn with_progress<W: Write + Send, T>(
    style: Option<Style>,
    target: &str,
    err: &mut W,
    check: impl FnOnce(Option<ProgressSink>) -> T,
) -> T {
    let Some(style) = style else {
        return check(None);
    };
    let state = Arc::new(Mutex::new(State::default()));
    let sink = {
        let state = Arc::clone(&state);
        ProgressSink::new(move |progress| {
            state.lock().unwrap_or_else(PoisonError::into_inner).apply(progress);
        })
    };
    let (stop, stopped) = mpsc::channel::<()>();
    std::thread::scope(|scope| {
        let mut renderer = Renderer::new(style, target.to_owned());
        let state = &state;
        scope.spawn(move || {
            // Output errors (e.g. a closed stderr) are ignored: progress is best effort.
            while let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(style.interval) {
                let snapshot = state.lock().unwrap_or_else(PoisonError::into_inner).clone();
                let _ = renderer.draw(&snapshot, err);
            }
            let _ = renderer.clear(err);
        });
        let result = check(Some(sink));
        drop(stop);
        result
    })
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use tls_check_engine::progress::ProtocolVersion;

    use super::*;

    fn ip(last: u8) -> IpAddr {
        [192, 0, 2, last].into()
    }

    fn peer(last: u8) -> SocketAddr {
        (ip(last), 443).into()
    }

    fn at(endpoint: Option<IpAddr>, event: Event) -> Progress {
        Progress { endpoint, event }
    }

    fn state(events: &[Progress]) -> State {
        let mut state = State::default();
        for &event in events {
            state.apply(event);
        }
        state
    }

    fn texts(state: &State) -> Vec<String> {
        state.lines("example.com:443").into_iter().map(|(_, text)| text).collect()
    }

    #[test]
    fn empty_state_shows_the_target_starting() {
        assert_eq!(texts(&State::default()), [] as [String; 0]);
        assert_eq!(
            texts(&state(&[at(None, Event::Started(Phase::TrustStore))])),
            ["example.com:443: loading trust stores"]
        );
        assert_eq!(
            texts(&state(&[
                at(None, Event::Started(Phase::TrustStore)),
                at(None, Event::Finished(Phase::TrustStore))
            ])),
            ["example.com:443: starting"]
        );
    }

    #[test]
    fn run_scope_is_hidden_once_endpoints_are_known_and_it_is_idle() {
        let events = [
            at(None, Event::Started(Phase::Dns)),
            at(None, Event::Finished(Phase::Dns)),
            at(Some(ip(1)), Event::Started(Phase::Handshake)),
        ];
        assert_eq!(texts(&state(&events)), ["192.0.2.1: handshake"]);
        let mut with_caa = state(&events);
        with_caa.apply(at(None, Event::Started(Phase::Caa)));
        assert_eq!(texts(&with_caa), ["example.com:443: CAA", "192.0.2.1: handshake"]);
    }

    #[test]
    fn overlapping_phases_are_listed_in_start_order_and_counted() {
        let v = ProtocolVersion::Tls12;
        let events = [
            at(Some(ip(1)), Event::Started(Phase::Ocsp)),
            at(Some(ip(1)), Event::Started(Phase::Scts)),
            at(Some(ip(1)), Event::Started(Phase::Ocsp)),
            at(Some(ip(1)), Event::Started(Phase::CipherSuites(v))),
            at(Some(ip(1)), Event::Started(Phase::Hsts)),
            at(Some(ip(1)), Event::Started(Phase::Groups(v))),
        ];
        assert_eq!(texts(&state(&events)), ["192.0.2.1: OCSP ×2, SCTs, TLSv1.2 cipher suites, +2 more"]);
        let mut finished = state(&events);
        for phase in [Phase::Ocsp, Phase::Scts, Phase::CipherSuites(v)] {
            finished.apply(at(Some(ip(1)), Event::Finished(phase)));
        }
        assert_eq!(texts(&finished), ["192.0.2.1: OCSP, HSTS, TLSv1.2 groups"]);
    }

    #[test]
    fn connections_are_counted_per_endpoint() {
        let events = [
            at(Some(ip(1)), Event::Connection(Connection::Waiting)),
            at(Some(ip(1)), Event::Connection(Connection::Waiting)),
            at(Some(ip(1)), Event::Connection(Connection::Connecting)),
            at(Some(ip(1)), Event::Connection(Connection::Opened(peer(1)))),
            at(Some(ip(2)), Event::Connection(Connection::Waiting)),
            at(Some(ip(2)), Event::Connection(Connection::Connecting)),
            at(Some(ip(2)), Event::Connection(Connection::Failed)),
        ];
        assert_eq!(
            texts(&state(&events)),
            ["192.0.2.1: starting · connections: 1 open, 1 waiting", "192.0.2.2: done · connections: 1 done"]
        );
        let mut closed = state(&events);
        closed.apply(at(Some(ip(1)), Event::Connection(Connection::Closed(peer(1)))));
        closed.apply(at(Some(ip(1)), Event::Connection(Connection::Connecting)));
        assert_eq!(texts(&closed)[0], "192.0.2.1: done · connections: 1 done");
    }

    #[test]
    fn opened_connections_count_for_the_peer_when_connecting_to_the_first_reachable_address() {
        let events = [
            at(None, Event::Started(Phase::Connect)),
            at(None, Event::Connection(Connection::Waiting)),
            at(None, Event::Connection(Connection::Connecting)),
            at(Some(ip(1)), Event::Connection(Connection::Opened(peer(1)))),
            at(None, Event::Finished(Phase::Connect)),
            at(Some(ip(1)), Event::Started(Phase::Handshake)),
        ];
        assert_eq!(texts(&state(&events)), ["192.0.2.1: handshake · connections: 1 open"]);
    }

    #[test]
    fn long_lines_are_cut() {
        let ipv6: IpAddr = "2001:db8:1234:5678:9abc:def0:1234:5678".parse().unwrap();
        let v = ProtocolVersion::Tls12;
        let mut events: Vec<Progress> =
            [Phase::SignatureSchemes(v), Phase::Renegotiation(v), Phase::CipherSuites(v)]
                .into_iter()
                .map(|p| at(Some(ipv6), Event::Started(p)))
                .collect();
        events.push(at(Some(ipv6), Event::Connection(Connection::Opened((ipv6, 443).into()))));
        let text = &texts(&state(&events))[0];
        assert_eq!(text.chars().count(), MAX_WIDTH, "{text}");
        assert!(text.ends_with('…'), "{text}");
    }

    fn style(interactive: bool, color: bool) -> Style {
        Style { interactive, color, interval: Duration::from_millis(1) }
    }

    fn handshake(endpoint: u8) -> State {
        state(&[at(Some(ip(endpoint)), Event::Started(Phase::Handshake))])
    }

    #[test]
    fn interactive_redraws_in_place_and_clears() {
        let mut out = Vec::new();
        let mut renderer = Renderer::new(style(true, false), "example.com:443".into());
        renderer.draw(&handshake(1), &mut out).unwrap();
        let mut two = handshake(1);
        two.apply(at(Some(ip(2)), Event::Started(Phase::Dns)));
        renderer.draw(&two, &mut out).unwrap();
        renderer.clear(&mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            concat!(
                "⠋ 192.0.2.1: handshake",
                "\r\x1b[J⠙ 192.0.2.1: handshake\n⠙ 192.0.2.2: DNS",
                "\r\x1b[1A\x1b[J",
            )
        );
        let mut out = Vec::new();
        renderer.clear(&mut out).unwrap();
        assert_eq!(out, b"", "nothing left to clear");
    }

    #[test]
    fn interactive_marks_idle_endpoints_as_done() {
        let mut out = Vec::new();
        let mut renderer = Renderer::new(style(true, false), "x:443".into());
        let mut done = handshake(1);
        done.apply(at(Some(ip(1)), Event::Finished(Phase::Handshake)));
        renderer.draw(&done, &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "✓ 192.0.2.1: done");
    }

    #[test]
    fn interactive_color_styles_the_spinner_and_the_text() {
        let mut out = Vec::new();
        Renderer::new(style(true, true), "x:443".into()).draw(&handshake(1), &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "\x1b[36m⠋\x1b[39m \x1b[2m192.0.2.1: handshake\x1b[0m");
    }

    #[test]
    fn plain_prints_changed_lines_only_and_keeps_them() {
        let mut out = Vec::new();
        let mut renderer = Renderer::new(style(false, true), "x:443".into());
        renderer.draw(&handshake(1), &mut out).unwrap();
        renderer.draw(&handshake(1), &mut out).unwrap();
        renderer.draw(&handshake(2), &mut out).unwrap();
        renderer.clear(&mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "192.0.2.1: handshake\n192.0.2.2: handshake\n");
    }

    #[test]
    fn with_progress_without_style_passes_no_sink() {
        let mut err = Vec::new();
        assert!(with_progress(None, "x:443", &mut err, |sink| sink.is_none()));
        assert_eq!(err, b"");
    }

    #[test]
    fn with_progress_draws_while_the_check_runs_and_clears_afterwards() {
        let mut err = Vec::new();
        let result = with_progress(Some(style(true, false)), "x:443", &mut err, |sink| {
            let sink = sink.unwrap();
            sink.call(at(Some(ip(1)), Event::Started(Phase::Handshake)));
            std::thread::sleep(Duration::from_millis(50));
            42
        });
        assert_eq!(result, 42);
        let err = String::from_utf8(err).unwrap();
        assert!(err.contains("192.0.2.1: handshake"), "{err:?}");
        assert!(err.ends_with("\r\x1b[J"), "{err:?}");
    }

    #[test]
    fn with_progress_plain_keeps_its_lines() {
        let mut err = Vec::new();
        with_progress(Some(style(false, false)), "x:443", &mut err, |sink| {
            sink.unwrap().call(at(None, Event::Started(Phase::Dns)));
            std::thread::sleep(Duration::from_millis(50));
        });
        assert_eq!(String::from_utf8(err).unwrap(), "x:443: DNS\n");
    }
}

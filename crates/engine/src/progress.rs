//! Progress events of a check run, delivered to [`Options::progress`](crate::Options::progress) while the run
//! goes on; the engine itself prints nothing.
//!
//! Phases of one endpoint run concurrently (the raw SCT handshake, AIA, the full scan's probes and HSTS), so a
//! renderer keeps the set of started but not yet finished phases rather than a single current one. Every
//! [`Event::Started`] is followed by the matching [`Event::Finished`], also when the phase fails.

use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

pub use tls_check_model::registry::ProtocolVersion;

/// One progress event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    /// The address the event belongs to; `None` for run-wide phases (trust store, DNS, CT log list, CAA,
    /// DANE) and for connections to the first reachable of several addresses (quick mode without
    /// `--all-ips`) until one is open.
    pub endpoint: Option<IpAddr>,
    pub event: Event,
}

/// What happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Started(Phase),
    Finished(Phase),
    /// A connection to the target (main handshake, raw probe, HSTS request), through the run's
    /// `--max-connections` limit.
    Connection(Connection),
}

/// The life of one connection to the target: [`Connection::Waiting`], [`Connection::Connecting`] once a
/// `--max-connections` permit is held, then [`Connection::Failed`] or [`Connection::Opened`] and later
/// [`Connection::Closed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Connection {
    /// Waiting for a free `--max-connections` permit.
    Waiting,
    /// Connecting (the permit is held).
    Connecting,
    /// Every address failed; the permit is released.
    Failed,
    Opened(SocketAddr),
    /// The stream was dropped; the permit is released.
    Closed(SocketAddr),
}

/// A step of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Loading the trust stores (the system store export takes noticeable time on macOS).
    TrustStore,
    /// Resolving the target's addresses.
    Dns,
    /// Online: downloading the CT log list.
    CtLogList,
    /// Online: looking up CAA records (and CCADB's CAA identifiers).
    Caa,
    /// Online: looking up TLSA records.
    Dane,
    /// Connecting for the main handshake (including the wait for a `--max-connections` permit).
    Connect,
    /// The STARTTLS dialog before the main handshake.
    StartTls,
    /// The main (rustls) handshake.
    Handshake,
    /// The raw handshake requesting SCTs in the TLS extension.
    Scts,
    /// Online: one CA issuers (AIA) download.
    Aia,
    /// Online: one OCSP query.
    Ocsp,
    /// Online: one CRL download.
    Crl,
    /// Full mode: whether the endpoint supports this version.
    Version(ProtocolVersion),
    /// Full mode: the cipher suites of this version.
    CipherSuites(ProtocolVersion),
    /// Full mode: the groups of this version.
    Groups(ProtocolVersion),
    /// Full mode: the signature schemes of this version.
    SignatureSchemes(ProtocolVersion),
    /// Full mode: renegotiation and compression with this version.
    Renegotiation(ProtocolVersion),
    /// Full mode: `TLS_FALLBACK_SCSV`, offering this (lower) version.
    FallbackScsv(ProtocolVersion),
    /// Full mode: Heartbleed, with this version.
    Heartbleed(ProtocolVersion),
    /// Full mode: ROBOT, with this version.
    Robot(ProtocolVersion),
    /// Full mode: CCS injection, with this version.
    CcsInjection(ProtocolVersion),
    /// Full mode: Ticketbleed (always TLS 1.2).
    Ticketbleed,
    /// Full mode, HTTP targets: the HSTS request.
    Hsts,
}

/// Receives the progress events of a run, possibly from several tasks at once.
#[derive(Clone)]
pub struct ProgressSink(Arc<dyn Fn(Progress) + Send + Sync>);

impl ProgressSink {
    pub fn new(sink: impl Fn(Progress) + Send + Sync + 'static) -> Self {
        ProgressSink(Arc::new(sink))
    }

    /// Delivers `progress` to the sink (the engine does this; useful to test a sink).
    pub fn call(&self, progress: Progress) {
        (self.0)(progress);
    }
}

impl fmt::Debug for ProgressSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProgressSink")
    }
}

/// Equal if it is the same sink (clones of one [`ProgressSink`]).
impl PartialEq for ProgressSink {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for ProgressSink {}

/// Emits the events of one scope (an endpoint or the run) to the run's sink, if any.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Reporter<'a> {
    sink: Option<&'a ProgressSink>,
    endpoint: Option<IpAddr>,
}

impl<'a> Reporter<'a> {
    pub(crate) fn new(sink: Option<&'a ProgressSink>, endpoint: Option<IpAddr>) -> Self {
        Reporter { sink, endpoint }
    }

    pub(crate) fn emit(&self, event: Event) {
        if let Some(sink) = self.sink {
            sink.call(Progress { endpoint: self.endpoint, event });
        }
    }

    /// Emits [`Event::Started`] now and [`Event::Finished`] when the guard is dropped.
    pub(crate) fn phase(self, phase: Phase) -> PhaseGuard<'a> {
        self.emit(Event::Started(phase));
        PhaseGuard { reporter: self, phase }
    }

    /// `future` as `phase`: started when first polled, finished when done (or dropped).
    pub(crate) async fn during<T>(self, phase: Phase, future: impl Future<Output = T>) -> T {
        let _guard = self.phase(phase);
        future.await
    }
}

/// See [`Reporter::phase`].
#[must_use = "the phase finishes when the guard is dropped"]
pub(crate) struct PhaseGuard<'a> {
    reporter: Reporter<'a>,
    phase: Phase,
}

impl Drop for PhaseGuard<'_> {
    fn drop(&mut self) {
        self.reporter.emit(Event::Finished(self.phase));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;

    use super::*;

    /// A sink collecting every event.
    pub(crate) fn collecting() -> (ProgressSink, Arc<Mutex<Vec<Progress>>>) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = {
            let events = Arc::clone(&events);
            ProgressSink::new(move |progress| events.lock().unwrap().push(progress))
        };
        (sink, events)
    }

    /// Checks that every started phase finishes exactly once afterwards, per endpoint.
    pub(crate) fn assert_balanced(events: &[Progress]) {
        let mut open: Vec<(Option<IpAddr>, Phase)> = Vec::new();
        for progress in events {
            match progress.event {
                Event::Started(phase) => open.push((progress.endpoint, phase)),
                Event::Finished(phase) => {
                    let index = open
                        .iter()
                        .position(|&o| o == (progress.endpoint, phase))
                        .unwrap_or_else(|| panic!("{progress:?} was not started: {events:#?}"));
                    open.remove(index);
                }
                Event::Connection(_) => {}
            }
        }
        assert_eq!(open, [], "never finished");
    }

    fn ip() -> IpAddr {
        [192, 0, 2, 1].into()
    }

    #[tokio::test]
    async fn during_starts_on_first_poll_and_finishes_after() {
        let (sink, events) = collecting();
        let reporter = Reporter::new(Some(&sink), Some(ip()));

        let future = reporter.during(Phase::Handshake, async { events.lock().unwrap().len() });
        assert_eq!(*events.lock().unwrap(), [], "not polled yet");
        let seen_inside = future.await;

        assert_eq!(seen_inside, 1);
        let at = |event| Progress { endpoint: Some(ip()), event };
        assert_eq!(
            *events.lock().unwrap(),
            [at(Event::Started(Phase::Handshake)), at(Event::Finished(Phase::Handshake))]
        );
    }

    #[test]
    fn a_dropped_guard_finishes_the_phase() {
        let (sink, events) = collecting();
        drop(Reporter::new(Some(&sink), None).phase(Phase::Dns));

        let run = |event| Progress { endpoint: None, event };
        assert_eq!(
            *events.lock().unwrap(),
            [run(Event::Started(Phase::Dns)), run(Event::Finished(Phase::Dns))]
        );
    }

    #[test]
    fn without_a_sink_nothing_happens() {
        let reporter = Reporter::new(None, Some(ip()));
        drop(reporter.phase(Phase::Dns));
        reporter.emit(Event::Connection(Connection::Waiting));
    }

    #[test]
    fn sinks_are_equal_only_to_their_clones() {
        let (sink, _) = collecting();
        let (other, _) = collecting();
        assert_eq!(sink, sink.clone());
        assert_ne!(sink, other);
        assert_eq!(format!("{sink:?}"), "ProgressSink");
    }

    #[test]
    #[should_panic(expected = "never finished")]
    fn unbalanced_events_are_detected() {
        let (sink, events) = collecting();
        std::mem::forget(Reporter::new(Some(&sink), None).phase(Phase::Dns));
        assert_balanced(&events.lock().unwrap());
    }
}

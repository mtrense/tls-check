//! The CT log list: which Certificate Transparency logs exist, who operates them and whether SCTs from them
//! count (Google's v3 list, as used by Chrome).

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use serde::Deserialize;
use time::OffsetDateTime;
use tls_check_model::{CtLog, CtLogState};
use tls_check_net::{HttpError, Https, ThirdParty};

/// Google's CT log list (v3), the list Chrome enforces its CT policy with.
pub const LOG_LIST_URL: &str = "https://www.gstatic.com/ct/log_list/v3/log_list.json";

/// Largest log list downloaded (the list is about 70 KiB).
pub const MAX_LOG_LIST: usize = 4 * 1024 * 1024;

/// A log of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedLog {
    pub log: CtLog,
    /// When the log entered its current state.
    pub since: OffsetDateTime,
}

/// The CT log list, by log id (base64, as in the list).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LogList {
    logs: HashMap<String, ListedLog>,
}

impl LogList {
    /// Parses the v3 JSON log list; RFC 6962 logs (`logs`) and static CT API logs (`tiled_logs`) alike.
    /// Logs without a known state are `pending`.
    ///
    /// # Errors
    ///
    /// [`LogListError::Malformed`] if the document does not have the expected shape.
    pub fn parse(json: &[u8]) -> Result<Self, LogListError> {
        let raw: RawList =
            serde_json::from_slice(json).map_err(|e| LogListError::Malformed(e.to_string()))?;
        let mut logs = HashMap::new();
        for operator in raw.operators {
            for log in operator.logs.into_iter().chain(operator.tiled_logs) {
                let (state, since) = log
                    .state
                    .and_then(|states| states.into_iter().next())
                    .map_or((CtLogState::Pending, OffsetDateTime::UNIX_EPOCH), |(name, state)| {
                        (state_named(&name), state.timestamp)
                    });
                let log_entry =
                    CtLog { description: log.description, operator: operator.name.clone(), state };
                logs.insert(log.log_id, ListedLog { log: log_entry, since });
            }
        }
        Ok(LogList { logs })
    }

    /// The log with id `log_id` (base64).
    pub fn get(&self, log_id: &str) -> Option<&ListedLog> {
        self.logs.get(log_id)
    }
}

fn state_named(name: &str) -> CtLogState {
    match name {
        "qualified" => CtLogState::Qualified,
        "usable" => CtLogState::Usable,
        "readonly" => CtLogState::Readonly,
        "retired" => CtLogState::Retired,
        "rejected" => CtLogState::Rejected,
        _ => CtLogState::Pending,
    }
}

#[derive(Deserialize)]
struct RawList {
    operators: Vec<RawOperator>,
}

#[derive(Deserialize)]
struct RawOperator {
    name: String,
    #[serde(default)]
    logs: Vec<RawLog>,
    #[serde(default)]
    tiled_logs: Vec<RawLog>,
}

#[derive(Deserialize)]
struct RawLog {
    description: String,
    log_id: String,
    state: Option<HashMap<String, RawState>>,
}

#[derive(Deserialize)]
struct RawState {
    #[serde(with = "time::serde::rfc3339")]
    timestamp: OffsetDateTime,
}

/// The log list could not be obtained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogListError {
    Http(HttpError),
    /// Not a v3 log list.
    Malformed(String),
}

impl fmt::Display for LogListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LogListError::Http(e) => e.fmt(f),
            LogListError::Malformed(reason) => write!(f, "malformed log list ({reason})"),
        }
    }
}

impl std::error::Error for LogListError {}

/// Downloads the CT log list.
#[derive(Debug, Clone)]
pub struct LogListClient {
    https: Https,
}

impl LogListClient {
    /// A client whose download is limited by `timeout`.
    ///
    /// # Errors
    ///
    /// [`HttpError`] if the HTTPS client cannot be built.
    pub fn new(third_party: ThirdParty, timeout: Duration) -> Result<Self, HttpError> {
        Ok(LogListClient { https: third_party.https(timeout)? })
    }

    /// Downloads and parses the list at [`LOG_LIST_URL`].
    ///
    /// # Errors
    ///
    /// [`LogListError`] if it cannot be downloaded or parsed.
    pub async fn fetch(&self) -> Result<LogList, LogListError> {
        self.fetch_from(LOG_LIST_URL).await
    }

    async fn fetch_from(&self, url: &str) -> Result<LogList, LogListError> {
        let json = self.https.get(url, MAX_LOG_LIST).await.map_err(LogListError::Http)?;
        LogList::parse(&json)
    }
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;
    use tls_check_net::Policy;
    use tls_check_testkit::ct::{Log, base64, log_list};

    use super::*;

    fn log(description: &'static str, id: u8, state: &'static str, tiled: bool) -> Log<'static> {
        Log { description, log_id: [id; 32], state, state_since: "2026-03-01T12:00:00Z", tiled }
    }

    #[test]
    fn logs_and_tiled_logs_are_found_by_base64_id() {
        let json = log_list(&[
            (
                "Google",
                &[
                    log("Google 'Argon2026h2'", 1, "usable", false),
                    log("Google 'Pebble'", 2, "qualified", true),
                ],
            ),
            ("Sectigo", &[log("Sectigo 'Elephant'", 3, "retired", false)]),
        ]);
        let list = LogList::parse(&json).unwrap();
        assert_eq!(
            list.get(&base64(&[1; 32])),
            Some(&ListedLog {
                log: CtLog {
                    description: "Google 'Argon2026h2'".into(),
                    operator: "Google".into(),
                    state: CtLogState::Usable
                },
                since: datetime!(2026-03-01 12:00 UTC),
            })
        );
        assert_eq!(list.get(&base64(&[2; 32])).unwrap().log.state, CtLogState::Qualified);
        let retired = &list.get(&base64(&[3; 32])).unwrap().log;
        assert_eq!((retired.operator.as_str(), retired.state), ("Sectigo", CtLogState::Retired));
        assert_eq!(list.get(&base64(&[4; 32])), None);
    }

    #[test]
    fn every_state_and_unknown_ones() {
        let states = [
            ("pending", CtLogState::Pending),
            ("qualified", CtLogState::Qualified),
            ("usable", CtLogState::Usable),
            ("readonly", CtLogState::Readonly),
            ("retired", CtLogState::Retired),
            ("rejected", CtLogState::Rejected),
            ("future_state", CtLogState::Pending),
        ];
        for (name, state) in states {
            let list = LogList::parse(&log_list(&[("Op", &[log("L", 1, name, false)])])).unwrap();
            assert_eq!(list.get(&base64(&[1; 32])).unwrap().log.state, state, "{name}");
        }
    }

    #[test]
    fn log_without_state_is_pending() {
        let json = br#"{"operators": [{"name": "Op", "logs": [{"description": "L", "log_id": "AQ=="}]}]}"#;
        let list = LogList::parse(json).unwrap();
        assert_eq!(list.get("AQ==").unwrap().log.state, CtLogState::Pending);
    }

    #[test]
    fn malformed_list() {
        let error = LogList::parse(b"{\"operators\": 1}").unwrap_err();
        assert!(matches!(&error, LogListError::Malformed(_)), "{error:?}");
        assert!(error.to_string().starts_with("malformed log list ("), "{error}");
        let http = LogListError::Http(HttpError::Status(404));
        assert_eq!(http.to_string(), "HTTP status 404");
    }

    #[tokio::test]
    async fn only_https_urls_are_fetched() {
        let client =
            LogListClient::new(Policy::Online.third_party().unwrap(), Duration::from_secs(5)).unwrap();
        let result = client.fetch_from("http://ct.example.test/log_list.json").await;
        assert_eq!(
            result,
            Err(LogListError::Http(HttpError::UnsupportedScheme {
                scheme: "http".into(),
                expected: "https"
            }))
        );
    }

    /// Live: downloads Google's list (`just test-live`).
    #[tokio::test]
    #[ignore = "needs network access to www.gstatic.com"]
    async fn live_log_list() {
        let client =
            LogListClient::new(Policy::Online.third_party().unwrap(), Duration::from_secs(10)).unwrap();
        let list = client.fetch().await.unwrap();
        assert!(list.logs.values().any(|l| l.log.operator == "Google"), "{list:?}");
        assert!(list.logs.values().any(|l| l.log.state == CtLogState::Usable), "{list:?}");
    }
}

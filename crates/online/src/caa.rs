//! CAA (RFC 8659): the relevant CAA records of a name (climbing the DNS tree), and CCADB's list of the CAA
//! issuer domains each CA has disclosed, to tell which domains identify the issuer of a certificate.

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use tls_check_model::CaaRecord;
use tls_check_net::{CaaLookup, HttpError, Https, LookupError, ThirdParty};

/// CCADB's "CAA Identifiers (V2)" report: subject key identifier → recognized CAA domains of every disclosed
/// CA certificate.
pub const CAA_IDENTIFIERS_URL: &str =
    "https://ccadb.my.salesforce-sites.com/ccadb/AllCAAIdentifiersReportCSVV2";

/// Largest CAA identifiers report downloaded (the report is about 1 MiB).
pub const MAX_CAA_IDENTIFIERS: usize = 8 * 1024 * 1024;

/// The relevant CAA record set of a name: the records at the name or its closest ancestor that has any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelevantSet {
    /// The name the records were found at (lowercase, without trailing dot).
    pub owner: String,
    pub records: Vec<CaaRecord>,
}

/// A CAA query failed (not: the name does not exist or has no CAA records).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaaLookupError {
    /// The name whose query failed.
    pub name: String,
    pub reason: String,
}

impl fmt::Display for CaaLookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CAA query for '{}' failed: {}", self.name, self.reason)
    }
}

impl std::error::Error for CaaLookupError {}

/// The relevant CAA record set of `name` (RFC 8659 §3): `name` is queried first, then each parent in turn
/// (the top-level domain included, the root not) until one has CAA records; `None` if none has any. A name
/// that does not exist counts as having none.
///
/// # Errors
///
/// [`CaaLookupError`] for the first query that fails (timeout, SERVFAIL, …); CAs must not issue then either.
pub async fn relevant_records(
    lookup: &impl CaaLookup,
    name: &str,
) -> Result<Option<RelevantSet>, CaaLookupError> {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    let mut current = name.as_str();
    while !current.is_empty() {
        match lookup.caa(current).await {
            Ok(records) if !records.is_empty() => {
                return Ok(Some(RelevantSet { owner: current.to_owned(), records }));
            }
            Ok(_) | Err(LookupError::NxDomain | LookupError::NoRecords) => {}
            Err(LookupError::Failed(reason)) => {
                return Err(CaaLookupError { name: current.to_owned(), reason });
            }
        }
        current = current.split_once('.').map_or("", |(_, parent)| parent);
    }
    Ok(None)
}

/// CCADB's CAA identifiers: the CAA issuer domains of CA certificates, by subject key identifier.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CaaIdentifiers {
    /// Key: subject key identifier as uppercase hex without separators.
    domains: HashMap<String, Vec<String>>,
}

impl CaaIdentifiers {
    /// Parses the CSV report (columns found by their header names `Subject Key Identifier (Hex)` and
    /// `Recognized CAA Domains`; domains comma-separated). Domains are lowercased; rows of the same key are
    /// merged; rows without domains are kept (the CA is known, but has disclosed no domain).
    ///
    /// # Errors
    ///
    /// [`CaaIdentifiersError::Malformed`] if it is not such a CSV document.
    pub fn parse(csv: &[u8]) -> Result<Self, CaaIdentifiersError> {
        let malformed = |reason: &str| CaaIdentifiersError::Malformed(reason.to_owned());
        let text = std::str::from_utf8(csv).map_err(|_| malformed("not UTF-8"))?;
        let mut rows =
            csv_rows(text.strip_prefix('\u{feff}').unwrap_or(text)).map_err(malformed)?.into_iter();
        let header = rows.next().ok_or_else(|| malformed("empty"))?;
        let column = |name: &str| {
            header
                .iter()
                .position(|h| h.trim() == name)
                .ok_or_else(|| malformed(&format!("no column '{name}'")))
        };
        let (key_column, domains_column) =
            (column("Subject Key Identifier (Hex)")?, column("Recognized CAA Domains")?);
        let mut domains: HashMap<String, Vec<String>> = HashMap::new();
        for row in rows {
            let Some(key) = row.get(key_column).map(|k| normalize_key(k)).filter(|k| !k.is_empty()) else {
                continue;
            };
            let entry = domains.entry(key).or_default();
            for domain in row.get(domains_column).into_iter().flat_map(|d| d.split(',')) {
                let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
                if !domain.is_empty() && !entry.contains(&domain) {
                    entry.push(domain);
                }
            }
        }
        if domains.is_empty() {
            return Err(malformed("no rows"));
        }
        Ok(CaaIdentifiers { domains })
    }

    /// The CAA domains of the CA certificate with subject key identifier `key_id` (hex, any case, with or
    /// without `:` separators); `None` if it is not listed.
    pub fn get(&self, key_id: &str) -> Option<&[String]> {
        self.domains.get(&normalize_key(key_id)).map(Vec::as_slice)
    }
}

fn normalize_key(key: &str) -> String {
    key.chars().filter(char::is_ascii_hexdigit).map(|c| c.to_ascii_uppercase()).collect()
}

/// Rows of an RFC 4180 CSV document: fields separated by commas, optionally in double quotes (`""` inside
/// quotes is a quote), rows separated by CRLF or LF; empty lines are skipped.
fn csv_rows(text: &str) -> Result<Vec<Vec<String>>, &'static str> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut chars = text.chars().peekable();
    let mut quoted = false;
    let mut at_field_start = true;
    while let Some(c) = chars.next() {
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    field.push('"');
                }
                '"' => quoted = false,
                _ => field.push(c),
            }
            continue;
        }
        match c {
            '"' if at_field_start => {
                quoted = true;
                at_field_start = false;
            }
            ',' => {
                row.push(std::mem::take(&mut field));
                at_field_start = true;
            }
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' => {
                row.push(std::mem::take(&mut field));
                if row.iter().any(|f| !f.is_empty()) {
                    rows.push(std::mem::take(&mut row));
                }
                row.clear();
                at_field_start = true;
            }
            _ => {
                field.push(c);
                at_field_start = false;
            }
        }
    }
    if quoted {
        return Err("unterminated quoted field");
    }
    row.push(field);
    if row.iter().any(|f| !f.is_empty()) {
        rows.push(row);
    }
    Ok(rows)
}

/// The CAA identifiers could not be obtained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaaIdentifiersError {
    Http(HttpError),
    /// Not the expected CSV report.
    Malformed(String),
}

impl fmt::Display for CaaIdentifiersError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CaaIdentifiersError::Http(e) => e.fmt(f),
            CaaIdentifiersError::Malformed(reason) => {
                write!(f, "malformed CAA identifiers report ({reason})")
            }
        }
    }
}

impl std::error::Error for CaaIdentifiersError {}

/// Downloads CCADB's CAA identifiers report.
#[derive(Debug, Clone)]
pub struct CaaIdentifiersClient {
    https: Https,
}

impl CaaIdentifiersClient {
    /// A client whose download is limited by `timeout`.
    ///
    /// # Errors
    ///
    /// [`HttpError`] if the HTTPS client cannot be built.
    pub fn new(third_party: ThirdParty, timeout: Duration) -> Result<Self, HttpError> {
        Ok(CaaIdentifiersClient { https: third_party.https(timeout)? })
    }

    /// Downloads and parses the report at [`CAA_IDENTIFIERS_URL`].
    ///
    /// # Errors
    ///
    /// [`CaaIdentifiersError`] if it cannot be downloaded or parsed.
    pub async fn fetch(&self) -> Result<CaaIdentifiers, CaaIdentifiersError> {
        self.fetch_from(CAA_IDENTIFIERS_URL).await
    }

    async fn fetch_from(&self, url: &str) -> Result<CaaIdentifiers, CaaIdentifiersError> {
        let csv = self.https.get(url, MAX_CAA_IDENTIFIERS).await.map_err(CaaIdentifiersError::Http)?;
        CaaIdentifiers::parse(&csv)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use tls_check_net::Policy;

    use super::*;

    /// Answers from a table (name → answer); names not in it have no records. Records every query.
    struct Fake {
        answers: HashMap<&'static str, Result<Vec<CaaRecord>, LookupError>>,
        queried: std::sync::Mutex<Vec<String>>,
    }

    impl Fake {
        fn new(answers: &[(&'static str, Result<Vec<CaaRecord>, LookupError>)]) -> Self {
            Fake { answers: answers.iter().cloned().collect(), queried: std::sync::Mutex::default() }
        }

        fn queried(&self) -> Vec<String> {
            self.queried.lock().unwrap().clone()
        }
    }

    #[expect(clippy::unused_async_trait_impl, reason = "fakes answer immediately")]
    impl CaaLookup for Fake {
        async fn caa(&self, name: &str) -> Result<Vec<CaaRecord>, LookupError> {
            self.queried.lock().unwrap().push(name.to_owned());
            self.answers.get(name).cloned().unwrap_or(Ok(Vec::new()))
        }
    }

    fn issue(domain: &str) -> CaaRecord {
        CaaRecord { critical: false, tag: "issue".into(), value: domain.into() }
    }

    #[tokio::test]
    async fn records_at_the_name_itself() {
        let fake = Fake::new(&[("www.example.com", Ok(vec![issue("letsencrypt.org")]))]);
        let set = relevant_records(&fake, "www.example.com").await.unwrap();
        assert_eq!(
            set,
            Some(RelevantSet { owner: "www.example.com".into(), records: vec![issue("letsencrypt.org")] })
        );
        assert_eq!(fake.queried(), ["www.example.com"]);
    }

    #[tokio::test]
    async fn climbs_to_the_closest_ancestor_with_records() {
        let fake = Fake::new(&[
            ("a.b.example.com", Err(LookupError::NxDomain)),
            ("example.com", Ok(vec![issue("pki.goog"), issue("digicert.com")])),
            ("com", Ok(vec![issue("never.example")])),
        ]);
        let set = relevant_records(&fake, "A.b.Example.com.").await.unwrap().unwrap();
        assert_eq!(set.owner, "example.com");
        assert_eq!(set.records, [issue("pki.goog"), issue("digicert.com")]);
        assert_eq!(fake.queried(), ["a.b.example.com", "b.example.com", "example.com"]);
    }

    #[tokio::test]
    async fn no_records_up_to_the_top_level_domain() {
        let fake = Fake::new(&[("example.com", Err(LookupError::NoRecords))]);
        assert_eq!(relevant_records(&fake, "www.example.com").await, Ok(None));
        assert_eq!(fake.queried(), ["www.example.com", "example.com", "com"]);
    }

    #[tokio::test]
    async fn a_failed_query_stops_the_climb() {
        let fake = Fake::new(&[("example.com", Err(LookupError::Failed("timed out after 5s".into())))]);
        let err = relevant_records(&fake, "www.example.com").await.unwrap_err();
        assert_eq!(err, CaaLookupError { name: "example.com".into(), reason: "timed out after 5s".into() });
        assert_eq!(err.to_string(), "CAA query for 'example.com' failed: timed out after 5s");
        assert_eq!(fake.queried(), ["www.example.com", "example.com"]);
    }

    /// Shaped like the real report: trailing comma in the header, quoted fields with commas, a duplicate row.
    const REPORT: &str = "\u{feff}\"Subject\",\"Subject Key Identifier (Hex)\",\"Intermediate Certificate\",\"Recognized CAA Domains\",\r\n\
        \"CN=R13; O=Let's Encrypt; C=US\",\"E51095D8B60C51D7A77235630A54686E0653F8FB\",\"R13\",\"letsencrypt.org\"\r\n\
        \"CN=R13; O=Let's Encrypt; C=US\",\"E51095D8B60C51D7A77235630A54686E0653F8FB\",\"R13\",\"letsencrypt.org\"\r\n\
        \"CN=Some \"\"Quoted\"\" CA, Inc.\",\"9f2b05\",\"Quoted\",\"Sectigo.com, comodoca.com ,usertrust.com.\"\r\n\
        \"CN=Undisclosed\",\"0102\",\"Undisclosed\",\"\"\r\n\
        \r\n";

    #[test]
    fn identifiers_by_key_id() {
        let ids = CaaIdentifiers::parse(REPORT.as_bytes()).unwrap();
        let letsencrypt = ["letsencrypt.org".to_owned()];
        assert_eq!(ids.get("E51095D8B60C51D7A77235630A54686E0653F8FB"), Some(&letsencrypt[..]));
        assert_eq!(
            ids.get("e5:10:95:d8:b6:0c:51:d7:a7:72:35:63:0a:54:68:6e:06:53:f8:fb"),
            Some(&letsencrypt[..])
        );
        let sectigo = ["sectigo.com".to_owned(), "comodoca.com".to_owned(), "usertrust.com".to_owned()];
        assert_eq!(ids.get("9F:2B:05"), Some(&sectigo[..]));
        assert_eq!(ids.get("01:02"), Some(&[][..]));
        assert_eq!(ids.get("FF"), None);
    }

    #[test]
    fn columns_are_found_by_name() {
        let csv = "Recognized CAA Domains,Subject Key Identifier (Hex)\npki.goog,AB01\n";
        assert_eq!(
            CaaIdentifiers::parse(csv.as_bytes()).unwrap().get("ab:01"),
            Some(&["pki.goog".to_owned()][..])
        );
    }

    #[test]
    fn malformed_reports() {
        let malformed = |csv: &[u8]| match CaaIdentifiers::parse(csv) {
            Err(CaaIdentifiersError::Malformed(reason)) => reason,
            other => panic!("{other:?}"),
        };
        assert_eq!(malformed(b""), "empty");
        assert_eq!(malformed(b"\xff"), "not UTF-8");
        assert_eq!(malformed(b"<html>error</html>\n"), "no column 'Subject Key Identifier (Hex)'");
        assert_eq!(malformed(b"Subject Key Identifier (Hex)\nAB\n"), "no column 'Recognized CAA Domains'");
        assert_eq!(malformed(b"Subject Key Identifier (Hex),Recognized CAA Domains\n"), "no rows");
        assert_eq!(
            malformed(b"Subject Key Identifier (Hex),Recognized CAA Domains\n\"AB,x\n"),
            "unterminated quoted field"
        );
        assert_eq!(
            CaaIdentifiersError::Malformed("empty".into()).to_string(),
            "malformed CAA identifiers report (empty)"
        );
    }

    #[tokio::test]
    async fn only_https_urls_are_fetched() {
        let client =
            CaaIdentifiersClient::new(Policy::Online.third_party().unwrap(), Duration::from_secs(5)).unwrap();
        let result = client.fetch_from("http://ccadb.example.test/caa.csv").await;
        assert_eq!(
            result,
            Err(CaaIdentifiersError::Http(HttpError::UnsupportedScheme {
                scheme: "http".into(),
                expected: "https"
            }))
        );
        let http = CaaIdentifiersError::Http(HttpError::UnsupportedScheme {
            scheme: "http".into(),
            expected: "https",
        });
        assert_eq!(
            http.to_string(),
            HttpError::UnsupportedScheme { scheme: "http".into(), expected: "https" }.to_string()
        );
    }

    #[tokio::test]
    #[ignore = "needs network access to ccadb.my.salesforce-sites.com"]
    async fn live_caa_identifiers() {
        let third_party = Policy::Online.third_party().unwrap();
        let ids =
            CaaIdentifiersClient::new(third_party, Duration::from_secs(30)).unwrap().fetch().await.unwrap();
        // Let's Encrypt R13.
        assert_eq!(
            ids.get("E51095D8B60C51D7A77235630A54686E0653F8FB"),
            Some(&["letsencrypt.org".to_owned()][..])
        );
    }
}

//! `CHANGELOG.md` must match the package version: the release workflow uses the section of the
//! tagged version as release notes (`just release-notes`), so bumping the version without turning
//! `## [Unreleased]` into a dated section would only fail on the tag push.

use std::path::PathBuf;

fn changelog() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../CHANGELOG.md");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Section headings (`## [...]...`) in file order, without the `## ` prefix.
fn headings(text: &str) -> Vec<&str> {
    text.lines().filter_map(|l| l.strip_prefix("## ")).collect()
}

/// `[x.y.z] - YYYY-MM-DD` → `(x.y.z, YYYY-MM-DD)`.
fn release(heading: &str) -> Option<(&str, &str)> {
    let (version, date) = heading.strip_prefix('[')?.split_once("] - ")?;
    Some((version, date))
}

fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| if i == 4 || i == 7 { *c == b'-' } else { c.is_ascii_digit() })
}

#[test]
fn headings_are_unreleased_or_dated_releases() {
    let text = changelog();
    let headings = headings(&text);
    assert!(!headings.is_empty(), "no sections in CHANGELOG.md");
    for (i, h) in headings.iter().enumerate() {
        if *h == "[Unreleased]" {
            assert_eq!(i, 0, "`## [Unreleased]` must be the first section");
            continue;
        }
        let (version, date) = release(h).unwrap_or_else(|| panic!("malformed heading `## {h}`"));
        assert!(!version.is_empty(), "empty version in `## {h}`");
        assert!(is_date(date), "date of `## {h}` is not YYYY-MM-DD");
    }
}

#[test]
fn latest_release_is_the_package_version() {
    let text = changelog();
    let latest = headings(&text).into_iter().find_map(release).map(|(v, _)| v);
    assert_eq!(
        latest,
        Some(env!("CARGO_PKG_VERSION")),
        "the newest dated CHANGELOG.md section must be the package version: turn `## [Unreleased]` into `## [<version>] - <date>` when bumping"
    );
}

#[test]
fn release_versions_are_unique() {
    let text = changelog();
    let mut versions: Vec<&str> = headings(&text).into_iter().filter_map(release).map(|(v, _)| v).collect();
    let n = versions.len();
    versions.sort_unstable();
    versions.dedup();
    assert_eq!(versions.len(), n, "duplicate version sections in CHANGELOG.md");
}

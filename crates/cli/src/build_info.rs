//! Version string shown by `--version`; shared with `build.rs` (included there via `#[path]`), which
//! determines the commit and passes the result to the compiler as `TLS_CHECK_VERSION`.

/// Number of hex digits of the commit hash shown in `--version`.
pub(crate) const COMMIT_LEN: usize = 12;

/// `<package version> (<commit>)`, or just the package version when the commit is unknown (e.g. a
/// build from a source tarball without `.git`) or not a plausible abbreviated git hash.
pub(crate) fn version_string(package_version: &str, commit: Option<&str>) -> String {
    match commit.map(str::trim).filter(|c| is_commit(c)) {
        Some(commit) => format!("{package_version} ({})", &commit[..commit.len().min(COMMIT_LEN)]),
        None => package_version.to_owned(),
    }
}

fn is_commit(s: &str) -> bool {
    (7..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_abbreviated_commit() {
        assert_eq!(version_string("0.1.0", Some("c2d9213abcde")), "0.1.0 (c2d9213abcde)");
        assert_eq!(
            version_string("0.1.0", Some("c2d9213abcdef0123456789abcdef0123456789a\n")),
            "0.1.0 (c2d9213abcde)"
        );
        assert_eq!(version_string("0.1.0", Some("c2d9213")), "0.1.0 (c2d9213)");
    }

    #[test]
    fn falls_back_to_package_version() {
        for commit in [None, Some(""), Some("  \n"), Some("abc"), Some("not-a-hash"), Some("C2D9213ABCDE")] {
            assert_eq!(version_string("0.1.0", commit), "0.1.0", "{commit:?}");
        }
    }
}

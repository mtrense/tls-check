//! Passes the `--version` string (package version plus commit hash) to the compiler as
//! `TLS_CHECK_VERSION`.
//!
//! The commit comes from `TLS_CHECK_COMMIT` if set (builds without `.git`, e.g. packagers), else from
//! `git rev-parse HEAD`; without either, `--version` shows the package version only.

use std::path::Path;
use std::process::Command;

#[path = "src/build_info.rs"]
#[allow(dead_code, unreachable_pub, reason = "shared with the crate, see src/build_info.rs")]
mod build_info;

fn main() {
    println!("cargo:rerun-if-env-changed=TLS_CHECK_COMMIT");
    let commit = match std::env::var("TLS_CHECK_COMMIT") {
        Ok(commit) if !commit.trim().is_empty() => Some(commit),
        _ => git_head(),
    };
    let version = build_info::version_string(env!("CARGO_PKG_VERSION"), commit.as_deref());
    println!("cargo:rustc-env=TLS_CHECK_VERSION={version}");
}

/// The full hash of `HEAD`, registering the files whose change moves it (`HEAD`, the checked-out branch
/// ref, `packed-refs`) for a rebuild.
fn git_head() -> Option<String> {
    let head = git(&["rev-parse", "HEAD"])?;
    let mut watched = vec![git(&["rev-parse", "--git-path", "HEAD"])?];
    if let Some(branch) = git(&["symbolic-ref", "-q", "HEAD"]) {
        watched.extend(git(&["rev-parse", "--git-path", &branch]));
    }
    watched.extend(git(&["rev-parse", "--git-path", "packed-refs"]));
    for path in watched {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
        if path.exists() {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
    Some(head)
}

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).current_dir(env!("CARGO_MANIFEST_DIR")).output().ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    (out.status.success() && !text.trim().is_empty()).then(|| text.trim().to_owned())
}

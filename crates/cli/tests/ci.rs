//! The CI workflow (`.github/workflows/ci.yml`) must run every kind of test the `Justfile` offers
//! for CI: `just check` on both OSes and `just test-containers` (needs docker, so Linux only).

use std::path::PathBuf;

fn workspace_file(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// The jobs of `ci.yml` as (id, body) pairs: the two-space-indented keys under `jobs:`.
fn jobs(workflow: &str) -> Vec<(String, String)> {
    let start = workflow.find("\njobs:\n").expect("ci.yml has no `jobs:`") + "\njobs:\n".len();
    let mut jobs: Vec<(String, String)> = Vec::new();
    for line in workflow[start..].lines() {
        if let Some(id) =
            line.strip_prefix("  ").filter(|l| !l.starts_with(' ')).and_then(|l| l.strip_suffix(':'))
        {
            jobs.push((id.to_string(), String::new()));
        } else if !line.is_empty() && !line.starts_with(' ') {
            break;
        } else if let Some((_, body)) = jobs.last_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    jobs
}

fn job_running<'a>(jobs: &'a [(String, String)], recipe: &str) -> &'a str {
    let run = format!("run: just {recipe}\n");
    let found: Vec<_> = jobs.iter().filter(|(_, body)| body.contains(&run)).collect();
    assert_eq!(found.len(), 1, "expected exactly one ci.yml job running `just {recipe}`");
    &found[0].1
}

#[test]
fn ci_runs_check_on_linux_and_macos() {
    let jobs = jobs(&workspace_file(".github/workflows/ci.yml"));
    let body = job_running(&jobs, "check");
    assert!(body.contains("os: [ubuntu-latest, macos-latest]"), "{body}");
}

#[test]
fn ci_runs_the_container_tests_on_linux() {
    let jobs = jobs(&workspace_file(".github/workflows/ci.yml"));
    let body = job_running(&jobs, "test-containers");
    assert!(body.contains("runs-on: ubuntu-latest\n"), "docker compose is only on the Linux runners: {body}");
    assert!(body.contains("persist-credentials: false"), "{body}");
    assert!(body.contains("tool: just@"), "the job needs `just`: {body}");
}

/// `just test-containers` runs `--test containers` of exactly the crates that have container tests.
#[test]
fn test_containers_covers_every_container_test_file() {
    let justfile = workspace_file("Justfile");
    let start = justfile.find("\ntest-containers:\n").expect("Justfile has no test-containers recipe");
    let recipe = justfile[start..].split("\n\n").next().unwrap();
    for (package, file) in [
        ("tls-check", "crates/cli/tests/containers.rs"),
        ("tls-check-probe", "crates/probe/tests/containers.rs"),
    ] {
        assert!(workspace_file(file).contains("just test-containers"), "{file}");
        assert!(
            recipe.contains(&format!("-p {package} ")),
            "test-containers does not run {package}: {recipe}"
        );
    }
    let crates = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut found: Vec<String> = std::fs::read_dir(&crates)
        .expect("read crates/")
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().into_string().ok()?;
            crates.join(&name).join("tests/containers.rs").is_file().then_some(name)
        })
        .collect();
    found.sort();
    assert_eq!(found, ["cli", "probe"], "container test files changed: update this test and the recipe");
}

/// Tag pushes publish the release directly (no draft to publish by hand); `gh release create`
/// uploads the assets to a hidden draft itself and publishes it once all are attached.
#[test]
fn release_workflow_publishes_directly() {
    let release = workspace_file(".github/workflows/release.yml");
    let create: Vec<&str> = release.lines().filter(|l| l.contains("gh release create")).collect();
    assert_eq!(create.len(), 1, "release.yml must create the release exactly once: {create:?}");
    assert!(!create[0].contains("--draft"), "release.yml creates a draft: {}", create[0]);
    assert!(create[0].contains("--verify-tag"), "release.yml must only release pushed tags: {}", create[0]);
    let readme = workspace_file("README.md");
    let releases =
        readme.lines().find(|l| l.starts_with("Releases:")).expect("README has no `Releases:` paragraph");
    assert!(!releases.contains("draft"), "README still describes a draft release: {releases}");
}

# List available recipes
default:
    @just --list

# Debug build of the whole workspace
build:
    cargo build --workspace

# Optimized build of the tls-check binary
build-release:
    cargo build --release -p tls-check

# Format all code
fmt:
    cargo fmt --all

# Verify formatting without changing files
fmt-check:
    cargo fmt --all --check

# Clippy on all targets, warnings are errors
lint:
    cargo clippy --workspace --all-targets --all-features -- -D warnings

# License, advisory, ban and source checks
deny:
    cargo deny check

# Run all tests (live-network tests are #[ignore]d, see test-live)
test:
    cargo test --workspace

# Regenerate the JSON Schemas of the --json output in schema/ from the model
schema:
    UPDATE_SCHEMA=1 cargo test -p tls-check-model --test schema schema_files_are_up_to_date

# Rewrite the insta snapshots (crates/*/src/snapshots/) from the current output; review with `git diff`
snapshots:
    INSTA_UPDATE=always cargo test --workspace

# Run only the tests that need live hosts on the internet (not the container tests, see test-containers)
test-live:
    cargo test --workspace -- --ignored --skip containers::

# Run the tests against real STARTTLS and legacy TLS servers in containers (tests/containers/, needs docker compose)
test-containers:
    docker compose -f tests/containers/compose.yml up --detach --build --wait
    cargo test -p tls-check -p tls-check-probe --test containers -- --ignored; status=$?; \
        docker compose -f tests/containers/compose.yml down; exit $status

# All tests: unit/integration, live-network and container tests, stops at the first failure
test-all: test test-live test-containers

# Coverage via tarpaulin (config in tarpaulin.toml), fails below 90 %
coverage:
    cargo tarpaulin --workspace --fail-under 90

# Regenerate THIRD-PARTY-LICENSES.txt (licenses of every crate in the release binary, packed by `dist`) with cargo-about (about.toml, about.hbs) from the crates in Cargo.lock
third-party-licenses:
    cargo fetch --locked
    cargo about generate --offline --locked --fail -m crates/cli/Cargo.toml about.hbs -o THIRD-PARTY-LICENSES.txt

# Fail if THIRD-PARTY-LICENSES.txt is out of date with Cargo.lock (needs cargo-about)
third-party-licenses-check:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo fetch --locked
    mkdir -p target
    out=target/THIRD-PARTY-LICENSES.txt.new
    trap 'rm -f "$out"' EXIT
    cargo about generate --offline --locked --fail -m crates/cli/Cargo.toml about.hbs -o "$out"
    diff -u THIRD-PARTY-LICENSES.txt "$out" || { echo "THIRD-PARTY-LICENSES.txt is out of date, run: just third-party-licenses" >&2; exit 1; }

# Everything CI runs, stops at the first failure
check: fmt-check lint deny third-party-licenses-check test coverage

# Release targets built by `dist`: Linux musl (static, cross-compiled with cargo-zigbuild) and macOS
dist-targets := "x86_64-unknown-linux-musl aarch64-unknown-linux-musl aarch64-apple-darwin x86_64-apple-darwin"

# Upper bound for a stripped release binary in `dist-check` (bytes)
dist-max-bytes := "6000000"

# Release build for one target, packaged as target/dist/tls-check-<version>-<target>.tar.gz (binary, README, license files and third-party notices in a directory of the same name) (Linux musl targets need zig and cargo-zigbuild)
dist target:
    #!/usr/bin/env bash
    set -euo pipefail
    case "{{target}}" in
        *-linux-musl) build=(cargo zigbuild) ;;
        *-apple-darwin) build=(cargo build) ;;
        *) echo "unsupported target {{target}}, expected one of: {{dist-targets}}" >&2; exit 1 ;;
    esac
    rustup target add "{{target}}"
    "${build[@]}" --release --locked -p tls-check --target "{{target}}"
    version=$(cargo pkgid -p tls-check | sed 's/.*@//')
    name="tls-check-$version-{{target}}"
    stage="target/dist/$name"
    rm -rf "$stage"
    mkdir -p "$stage"
    cp "target/{{target}}/release/tls-check" README.md LICENSE-MIT LICENSE-APACHE THIRD-PARTY-LICENSES.txt "$stage/"
    tar -czf "target/dist/$name.tar.gz" -C target/dist "$name"
    rm -rf "$stage"
    echo "target/dist/$name.tar.gz"

# `dist` and `dist-check` for every release target (needs zig, cargo-zigbuild and docker; macOS host for the macOS targets)
dist-all:
    for t in {{dist-targets}}; do just dist $t && just dist-check $t || exit 1; done

# Smoke-test a `dist` archive: README, license files and third-party notices, static linking (Linux) / system libraries only (macOS), `--version` (with the commit hash) and a live check of example.com (Linux binaries run in a busybox container, needs docker)
dist-check target:
    #!/usr/bin/env bash
    set -euo pipefail
    version=$(cargo pkgid -p tls-check | sed 's/.*@//')
    name="tls-check-$version-{{target}}"
    archive="target/dist/$name.tar.gz"
    test -f "$archive" || { echo "missing $archive, run: just dist {{target}}" >&2; exit 1; }
    dir=$(mktemp -d)
    trap 'rm -rf "$dir"' EXIT
    tar -xzf "$archive" -C "$dir"
    bin="$dir/$name/tls-check"
    for f in README.md LICENSE-MIT LICENSE-APACHE THIRD-PARTY-LICENSES.txt; do
        cmp -s "$dir/$name/$f" "$f" || { echo "archive lacks $f or it differs from the repository's" >&2; exit 1; }
    done
    case "{{target}}" in
        *-linux-musl)
            file "$bin" | grep -q 'statically linked' || { file "$bin" >&2; echo "not statically linked" >&2; exit 1; }
            case "{{target}}" in x86_64-*) platform=linux/amd64 ;; aarch64-*) platform=linux/arm64 ;; esac
            run() { docker run --rm --platform "$platform" -v "$dir/$name:/b:ro" busybox /b/tls-check "$@"; }
            ;;
        *-apple-darwin)
            if otool -L "$bin" | tail -n +2 | grep -v -E '^\s+/(usr/lib|System/Library)/'; then
                echo "links libraries outside the system" >&2; exit 1
            fi
            run() { "$bin" "$@"; }
            ;;
        *) echo "unsupported target {{target}}" >&2; exit 1 ;;
    esac
    # size budget: release profile uses opt-level = "s" (4.4–5.x MB); the default opt-level 3 gives 6.3–7.8 MB
    size=$(wc -c < "$bin" | tr -d ' ')
    [ "$size" -le "{{dist-max-bytes}}" ] || { echo "binary too large: $size bytes > {{dist-max-bytes}}" >&2; exit 1; }
    # the commit hash is expected whenever the build could see it (TLS_CHECK_COMMIT or a git checkout)
    commit=${TLS_CHECK_COMMIT:-$(git rev-parse HEAD 2>/dev/null || true)}
    expected="tls-check $version${commit:+ (${commit:0:12})}"
    actual=$(run --version)
    [ "$actual" = "$expected" ] || { echo "--version mismatch: got '$actual', expected '$expected'" >&2; exit 1; }
    # exit 0-2 = check performed (worst finding OK/INFO … CRIT), 3/4 = failed
    status=0; run example.com > "$dir/out" || status=$?
    if [ "$status" -gt 2 ]; then cat "$dir/out" >&2; echo "live check failed (exit $status)" >&2; exit 1; fi
    grep -q '^Handshake' "$dir/out" || { cat "$dir/out" >&2; echo "no handshake in output" >&2; exit 1; }
    echo "ok: $archive"

# Write target/dist/SHA256SUMS over all `dist` archives there and verify it
checksums:
    #!/usr/bin/env bash
    set -euo pipefail
    cd target/dist 2>/dev/null || { echo "missing target/dist, run: just dist <target>" >&2; exit 1; }
    shopt -s nullglob
    archives=(*.tar.gz)
    [ ${#archives[@]} -gt 0 ] || { echo "no archives in target/dist, run: just dist <target>" >&2; exit 1; }
    shasum -a 256 "${archives[@]}" > SHA256SUMS
    shasum -a 256 -c SHA256SUMS

# Fail unless the git tag (e.g. v0.1.0) matches the tls-check package version (release workflow)
release-check-tag tag:
    #!/usr/bin/env bash
    set -euo pipefail
    version=$(cargo pkgid -p tls-check | sed 's/.*@//')
    [ "{{tag}}" = "v$version" ] || { echo "tag {{tag}} does not match package version $version (expected v$version)" >&2; exit 1; }
    echo "ok: {{tag}}"

# Print the CHANGELOG.md section body for a tag (e.g. v0.1.0), without its heading; fail if missing or empty
release-notes tag:
    #!/usr/bin/env bash
    set -euo pipefail
    tag="{{tag}}"
    notes=$(awk -v h="## [${tag#v}]" 'index($0, "## [") == 1 { f = index($0, h) == 1; next } f' CHANGELOG.md | sed '/./,$!d')
    [ -n "$notes" ] || { echo "no CHANGELOG.md section for ${tag#v}" >&2; exit 1; }
    printf '%s\n' "$notes"

# Lint the GitHub Actions workflows (needs actionlint and zizmor, not run by `check`/CI)
lint-workflows:
    actionlint .github/workflows/*.yml
    zizmor --offline .github/workflows/

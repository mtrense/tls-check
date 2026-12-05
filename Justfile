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

# Everything CI runs, stops at the first failure
check: fmt-check lint deny test coverage

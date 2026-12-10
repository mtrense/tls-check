//! JSON Schemas (draft 2020-12) of the `--json` output, generated from the model types.
//!
//! The checked-in copies live in `schema/` at the repository root (regenerate with `just schema`).

use serde_json::Value;

use crate::{Catalog, ErrorReport, Report};

/// Schema of a successful check's output ([`Report`]).
pub fn report() -> Value {
    schemars::schema_for!(Report).to_value()
}

/// Schema of a failed check's output ([`ErrorReport`], exit code 3).
pub fn error() -> Value {
    schemars::schema_for!(ErrorReport).to_value()
}

/// Schema of `--list-checks --json` ([`Catalog`]).
pub fn catalog() -> Value {
    schemars::schema_for!(Catalog).to_value()
}

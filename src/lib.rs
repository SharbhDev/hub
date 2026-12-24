#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Pure-Rust `Apache-2.0` static `TUF` + `DSSE` catalog and SigV4 presigner for Sharbh Hub (`ADR-0014`).

pub mod dsse;
pub mod manifest;
pub mod marketplace;
pub mod nx;
pub mod ops;
pub mod publish;
pub mod sigv4;
pub mod tuf;
pub mod ui;
pub mod webfont;
pub mod webseed;

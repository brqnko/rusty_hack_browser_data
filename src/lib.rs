//! Core library for the Rust rewrite of HackBrowserData.
//!
//! The crate is structured around three main pillars:
//!
//! - [`browser`]: platform/browser specific discovery, key derivation and data loading.
//! - [`data`]: browser-agnostic aggregation of extracted records and export pipelines.
//! - [`output`]: formatting backends (CSV/JSON/ZIP) mirroring the original CLI behaviour.
//!
//! Higher level consumers can rely on [`BrowserHandle`] plus [`PickOptions`] to locate
//! installed browsers and recover their data into a [`data::BrowserData`] collection.

pub mod browser;
pub mod crypto;
pub mod data;
pub mod error;
pub mod extractor;
pub mod output;
pub mod types;
pub mod util;

pub use browser::{Browser, BrowserHandle, PickOptions};
pub use data::{BrowserData, DataSet};
pub use error::{HackBrowserDataError, Result};
pub use output::{ExportJob, OutputFormat};
pub use types::{DataKind, DataScope};

use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use camino::Utf8PathBuf;
use clap::{ArgAction, Parser, ValueEnum};
use log::{debug, error, info, warn};
use rusty_hack_browser_data::browser::{self, BrowserTarget, PickOptions};
use rusty_hack_browser_data::error::HackBrowserDataError;
use rusty_hack_browser_data::output::{ExportJob, OutputFormat};
use rusty_hack_browser_data::types::{DataKind, DataScope};
use rusty_hack_browser_data::util::fs as fs_util;
use strum::IntoEnumIterator;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<()> {
    let args = Cli::parse();
    init_logging(args.verbose);

    debug!("cli args: {args:?}");

    let scope = build_scope(&args);
    let target = parse_browser_target(&args.browser);

    let options = PickOptions {
        target,
        profile_hint: args.profile_path.clone(),
        scope: scope.clone(),
    };

    let mut handles = match browser::autodetect(options) {
        Ok(handles) => handles,
        Err(HackBrowserDataError::NoBrowsersDetected) => {
            bail!("no matching browsers detected; try adjusting --browser or --profile-path")
        }
        Err(other) => return Err(other.into()),
    };

    if handles.is_empty() {
        bail!("no matching browsers detected; try adjusting --browser or --profile-path");
    }

    let job = ExportJob {
        format: args.format.into(),
        destination: args.results_dir.clone(),
        compress: false,
    };

    let mut exported_any = false;
    for handle in handles.iter_mut() {
        let metadata = handle.metadata().clone();
        info!(
            "Collecting {} data from profile {}",
            metadata.name,
            metadata.profile_dir.display()
        );

        match handle.export(&scope) {
            Ok(data) => {
                let data_sets: Vec<_> = data.data_sets().collect();
                if data_sets.is_empty() {
                    warn!("No datasets found for {}", metadata.name);
                    continue;
                }

                let exported_kinds: Vec<_> = data_sets.iter().map(|set| set.kind).collect();

                job.run(&metadata.name, data_sets.into_iter())
                    .with_context(|| format!("failed to export datasets for {}", metadata.name))?;

                exported_any = true;
                info!(
                    "Exported {} dataset(s) for {}: {}",
                    exported_kinds.len(),
                    metadata.name,
                    exported_kinds
                        .into_iter()
                        .map(|kind| kind.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            Err(err) => {
                error!("Failed to collect from {}: {err}", metadata.name);
            }
        }
    }

    if args.compress {
        match fs_util::compress_dir(args.results_dir.as_std_path()) {
            Ok(()) => info!(
                "Compressed exports to {}",
                args.results_dir
                    .file_name()
                    .map(|name| format!("{name}.zip"))
                    .unwrap_or_else(|| "archive.zip".to_string())
            ),
            Err(err) => error!(
                "Failed to compress export directory {}: {err}",
                args.results_dir
            ),
        }
    } else if !exported_any {
        warn!(
            "No data exported; nothing was written to {}",
            args.results_dir
        );
    }

    Ok(())
}

fn build_scope(args: &Cli) -> DataScope {
    if !args.include.is_empty() {
        DataScope::selective(args.include.clone())
    } else if args.full_export {
        DataScope::full()
    } else {
        DataScope::sensitive()
    }
}

fn parse_browser_target(name: &str) -> BrowserTarget {
    if name.eq_ignore_ascii_case("all") {
        BrowserTarget::All
    } else {
        BrowserTarget::Named(name.to_string())
    }
}

fn init_logging(verbose: bool) {
    let mut builder =
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(if verbose {
            "debug"
        } else {
            "info"
        }));
    builder.format_timestamp_secs();
    let _ = builder.try_init();
}

fn parse_data_kind(raw: &str) -> std::result::Result<DataKind, String> {
    DataKind::from_str(raw).map_err(|_| {
        format!(
            "unknown data kind '{raw}'. supported kinds: {}",
            data_kind_listing()
        )
    })
}

fn data_kind_listing() -> String {
    DataKind::iter()
        .map(|kind| kind.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

#[derive(Debug, Parser)]
#[command(
    name = "hack-browser-data",
    version,
    about = "Export passwords, cookies, bookmarks and more from installed browsers",
    long_about = None
)]
struct Cli {
    /// Target browser to export (use "all" to include every supported browser)
    #[arg(short = 'b', long = "browser", default_value = "all")]
    browser: String,

    /// Destination directory for exported data
    #[arg(long = "results-dir", visible_alias = "dir", default_value = "results")]
    results_dir: Utf8PathBuf,

    /// Output format for exported files
    #[arg(short = 'f', long = "format", value_enum, default_value_t = FormatArg::Csv)]
    format: FormatArg,

    /// Compress the results directory into a zip archive after export
    #[arg(long, alias = "zip", action = ArgAction::SetTrue)]
    compress: bool,

    /// Custom browser profile directory path
    #[arg(short = 'p', long = "profile-path")]
    profile_path: Option<PathBuf>,

    /// Include all available datasets (set to false for sensitive-only exports)
    #[arg(long = "full-export", default_value_t = true)]
    full_export: bool,

    /// Explicit list of datasets to export (comma separated, kebab-case)
    #[arg(
        long,
        value_parser = parse_data_kind,
        value_delimiter = ',',
        num_args = 1..
    )]
    include: Vec<DataKind>,

    /// Enable verbose (debug) logging output
    #[arg(short = 'v', long, visible_alias = "vv", action = ArgAction::SetTrue)]
    verbose: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FormatArg {
    Csv,
    Json,
}

impl From<FormatArg> for OutputFormat {
    fn from(value: FormatArg) -> Self {
        match value {
            FormatArg::Csv => OutputFormat::Csv,
            FormatArg::Json => OutputFormat::Json,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_args() -> Cli {
        Cli {
            browser: "all".into(),
            results_dir: Utf8PathBuf::from("results"),
            format: FormatArg::Csv,
            compress: false,
            profile_path: None,
            full_export: true,
            include: Vec::new(),
            verbose: false,
        }
    }

    #[test]
    fn full_scope_includes_everything() {
        let args = base_args();
        let scope = build_scope(&args);
        assert!(scope.allows(DataKind::ChromiumBookmark));
        assert!(scope.allows(DataKind::ChromiumPassword));
    }

    #[test]
    fn selective_scope_respects_include() {
        let mut args = base_args();
        args.include = vec![DataKind::ChromiumPassword];
        let scope = build_scope(&args);
        assert!(scope.allows(DataKind::ChromiumPassword));
        assert!(!scope.allows(DataKind::ChromiumBookmark));
    }

    #[test]
    fn sensitive_scope_restricts_non_sensitive() {
        let mut args = base_args();
        args.full_export = false;
        let scope = build_scope(&args);
        assert!(scope.allows(DataKind::ChromiumPassword));
        assert!(!scope.allows(DataKind::ChromiumBookmark));
    }

    #[test]
    fn browser_target_all_is_detected() {
        assert!(matches!(parse_browser_target("all"), BrowserTarget::All));
        assert!(matches!(parse_browser_target("ALL"), BrowserTarget::All));
    }

    #[test]
    fn browser_target_named_is_lowercase_preserved() {
        match parse_browser_target("chrome") {
            BrowserTarget::Named(name) => assert_eq!(name, "chrome"),
            other => panic!("unexpected target: {other:?}"),
        }
    }

    #[test]
    fn data_kind_parser_handles_errors() {
        assert!(parse_data_kind("chromium-password").is_ok());
        assert!(parse_data_kind("unknown-kind").is_err());
    }
}

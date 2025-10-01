use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;

use crate::data::DataSet;
use crate::error::Result;
use crate::types::DataKind;
use crate::util::fs as fs_util;
use camino::Utf8PathBuf;
use csv::Writer;
use serde_json::Value;

/// Supported export formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Csv,
    Json,
}

impl OutputFormat {
    pub fn extension(self) -> &'static str {
        match self {
            OutputFormat::Csv => "csv",
            OutputFormat::Json => "json",
        }
    }
}

/// Output configuration for a single export run.
#[derive(Debug, Clone)]
pub struct ExportJob {
    pub format: OutputFormat,
    pub destination: Utf8PathBuf,
    pub compress: bool,
}

impl ExportJob {
    /// Executes the export pipeline for the supplied datasets.
    pub fn run<'a>(
        &self,
        browser: &str,
        datasets: impl Iterator<Item = DataSet<'a>>,
    ) -> Result<()> {
        fs::create_dir_all(&self.destination)?;
        let mut wrote_any = false;
        for data_set in datasets {
            let filename = build_filename(browser, data_set.kind, self.format);
            let mut file = File::create(self.destination.join(filename))?;
            match self.format {
                OutputFormat::Csv => write_csv(&mut file, data_set)?,
                OutputFormat::Json => write_json(&mut file, data_set)?,
            }
            wrote_any = true;
        }
        if self.compress && wrote_any {
            fs_util::compress_dir(self.destination.as_std_path())?;
        }
        Ok(())
    }
}

fn build_filename(browser: &str, kind: DataKind, format: OutputFormat) -> String {
    format!(
        "{}_{}.{}",
        browser.replace(' ', "_"),
        kind,
        format.extension()
    )
}

fn write_csv(writer: &mut File, data: DataSet<'_>) -> Result<()> {
    let value = serde_json::to_value(data.extractor)?;
    let mut csv_writer = Writer::from_writer(writer);

    match value {
        Value::Array(rows) => write_value_rows(&mut csv_writer, &rows)?,
        Value::Object(map) => {
            let rows = vec![Value::Object(map)];
            write_value_rows(&mut csv_writer, &rows)?;
        }
        Value::Null => {}
        other => {
            csv_writer.write_record(["value"])?;
            csv_writer.write_record([stringify_cell(&other)])?;
        }
    }

    csv_writer.flush()?;
    Ok(())
}

fn write_json(writer: &mut File, data: DataSet<'_>) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(data.extractor)?;
    writer.write_all(&bytes)?;
    writer.write_all(b"\n")?;
    Ok(())
}

fn write_value_rows<W: Write>(csv_writer: &mut Writer<W>, rows: &[Value]) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }

    let headers = determine_headers(rows);

    if headers.is_empty() {
        csv_writer.write_record(["value"])?;
        for row in rows {
            csv_writer.write_record([stringify_cell(row)])?;
        }
        return Ok(());
    }

    csv_writer.write_record(headers.iter())?;
    for row in rows {
        let record: Vec<String> = headers
            .iter()
            .map(|header| match row {
                Value::Object(map) => map.get(header).map(stringify_cell).unwrap_or_default(),
                _ => stringify_cell(row),
            })
            .collect();
        csv_writer.write_record(record)?;
    }

    Ok(())
}

fn determine_headers(rows: &[Value]) -> Vec<String> {
    let mut headers = Vec::new();
    let mut seen = HashSet::new();

    for row in rows {
        if let Value::Object(map) = row {
            for key in map.keys() {
                if seen.insert(key.clone()) {
                    headers.push(key.clone());
                }
            }
        }
    }

    headers
}

fn stringify_cell(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::String(text) => text.clone(),
        _ => serde_json::to_string(value).unwrap_or_else(|_| value.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Result;
    use crate::extractor::{ExtractionContext, Extractor};
    use serde::Serialize;
    use tempfile::NamedTempFile;

    #[derive(Serialize)]
    #[serde(transparent)]
    struct DummyExtractor {
        records: Vec<DummyRecord>,
    }

    #[derive(Serialize)]
    struct DummyRecord {
        name: String,
        value: i32,
    }

    impl DummyExtractor {
        fn new(records: Vec<DummyRecord>) -> Self {
            Self { records }
        }
    }

    impl Extractor for DummyExtractor {
        fn kind(&self) -> DataKind {
            DataKind::FirefoxPassword
        }

        fn hydrate(&mut self, _ctx: &ExtractionContext<'_>) -> Result<()> {
            Ok(())
        }

        fn len(&self) -> usize {
            self.records.len()
        }
    }

    #[test]
    fn write_json_emits_pretty_serialisation() -> Result<()> {
        let extractor = DummyExtractor::new(vec![DummyRecord {
            name: "alpha".into(),
            value: 42,
        }]);
        let mut file = NamedTempFile::new()?;
        write_json(
            file.as_file_mut(),
            DataSet {
                kind: DataKind::FirefoxPassword,
                extractor: &extractor,
            },
        )?;

        let contents = std::fs::read_to_string(file.path())?;
        assert!(contents.contains("\"name\": \"alpha\""));
        assert!(contents.ends_with("\n"));
        Ok(())
    }

    #[test]
    fn write_csv_emits_headers_and_rows() -> Result<()> {
        let extractor = DummyExtractor::new(vec![
            DummyRecord {
                name: "alpha".into(),
                value: 1,
            },
            DummyRecord {
                name: "bravo".into(),
                value: 2,
            },
        ]);
        let mut file = NamedTempFile::new()?;
        write_csv(
            file.as_file_mut(),
            DataSet {
                kind: DataKind::FirefoxPassword,
                extractor: &extractor,
            },
        )?;

        let contents = std::fs::read_to_string(file.path())?;
        assert!(contents.contains("name,value"));
        assert!(contents.contains("alpha,1"));
        assert!(contents.contains("bravo,2"));
        Ok(())
    }
}

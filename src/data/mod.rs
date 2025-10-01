use std::collections::BTreeMap;

use crate::crypto::MasterKey;
use crate::error::Result;
use crate::extractor::{ExtractionContext, Extractor, Registry};
use crate::types::{DataKind, DataScope};

/// Aggregated dataset exported from a single browser profile.
pub struct BrowserData {
    extractors: BTreeMap<DataKind, Box<dyn Extractor>>,
}

impl BrowserData {
    /// Constructs a new [`BrowserData`] populated with extractors from the provided registry.
    pub fn with_registry(registry: &Registry, scope: &DataScope) -> Result<Self> {
        let mut extractors = BTreeMap::new();
        for kind in registry.kinds() {
            if !scope.allows(kind) {
                continue;
            }
            if let Some(extractor) = registry.create(kind) {
                extractors.insert(kind, extractor);
            }
        }

        Ok(Self { extractors })
    }

    /// Hydrates every registered extractor with the provided master key.
    pub fn hydrate(&mut self, master_key: Option<&MasterKey>, scope: &DataScope) -> Result<()> {
        let ctx = ExtractionContext { master_key, scope };
        for extractor in self.extractors.values_mut() {
            extractor.hydrate(&ctx)?;
        }
        Ok(())
    }

    /// Returns an iterator over non-empty datasets ready for export.
    pub fn data_sets(&self) -> impl Iterator<Item = DataSet<'_>> {
        self.extractors
            .iter()
            .filter(|(_, extractor)| extractor.len() > 0)
            .map(|(kind, extractor)| DataSet {
                kind: *kind,
                extractor: extractor.as_ref(),
            })
    }
}

/// Helper struct that pairs a data kind with its extractor for export purposes.
pub struct DataSet<'a> {
    /// Type of dataset being exported.
    pub kind: DataKind,
    /// Underlying extractor ready for serialisation.
    pub extractor: &'a dyn Extractor,
}

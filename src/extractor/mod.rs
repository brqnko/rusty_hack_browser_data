use std::collections::HashMap;
use std::sync::Arc;

use erased_serde::Serialize;

use crate::crypto::MasterKey;
use crate::error::Result;
use crate::types::{DataKind, DataScope};

/// Contextual information provided to extractors while hydrating records.
#[derive(Debug, Clone)]
pub struct ExtractionContext<'a> {
    /// Optional master key decrypted from the browser profile.
    pub master_key: Option<&'a MasterKey>,
    /// Scope of data requested by the caller.
    pub scope: &'a DataScope,
}

/// Trait implemented by each data extractor (passwords, history, cookies, ...).
pub trait Extractor: Serialize + Send {
    /// Returns the dataset kind handled by the extractor.
    fn kind(&self) -> DataKind;

    /// Loads records into memory using the supplied context.
    fn hydrate(&mut self, ctx: &ExtractionContext<'_>) -> Result<()>;

    /// Number of records currently buffered by the extractor.
    fn len(&self) -> usize;
}

erased_serde::serialize_trait_object!(Extractor);

/// Factory used to construct extractors on demand.
pub trait ExtractorFactory: Send + Sync {
    /// Dataset handled by instances spawned by this factory.
    fn kind(&self) -> DataKind;

    /// Builds a fresh extractor instance.
    fn build(&self) -> Box<dyn Extractor>;
}

/// Registry mapping [`DataKind`] to extractor builders.
#[derive(Default, Clone)]
pub struct Registry {
    factories: HashMap<DataKind, Arc<dyn ExtractorFactory>>,
}

impl Registry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self {
            factories: HashMap::new(),
        }
    }

    /// Registers an extractor factory for a given [`DataKind`].
    pub fn register(&mut self, factory: Arc<dyn ExtractorFactory>) {
        self.factories.insert(factory.kind(), factory);
    }

    /// Returns an extractor matching the requested [`DataKind`].
    pub fn create(&self, kind: DataKind) -> Option<Box<dyn Extractor>> {
        self.factories.get(&kind).map(|factory| factory.build())
    }

    /// Returns an iterator over registered data kinds.
    pub fn kinds(&self) -> impl Iterator<Item = DataKind> + '_ {
        self.factories.keys().copied()
    }
}

impl FromIterator<Arc<dyn ExtractorFactory>> for Registry {
    fn from_iter<T: IntoIterator<Item = Arc<dyn ExtractorFactory>>>(iter: T) -> Self {
        let mut registry = Registry::new();
        for factory in iter {
            registry.register(factory);
        }
        registry
    }
}

pub mod chromium;
pub use chromium::{
    ChromiumBookmarkExtractorFactory, ChromiumCookieExtractorFactory,
    ChromiumDownloadExtractorFactory, ChromiumExtensionExtractorFactory,
    ChromiumHistoryExtractorFactory, ChromiumLocalStorageExtractorFactory,
    ChromiumPasswordExtractorFactory, ChromiumSessionStorageExtractorFactory,
};

pub mod firefox;
pub use firefox::{
    FirefoxBookmarkExtractorFactory, FirefoxCookieExtractorFactory,
    FirefoxDownloadExtractorFactory, FirefoxExtensionExtractorFactory,
    FirefoxHistoryExtractorFactory, FirefoxLocalStorageExtractorFactory,
    FirefoxPasswordExtractorFactory,
};

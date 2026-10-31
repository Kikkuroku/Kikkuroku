//! The key encryption keys storage backends wrap their data keys with: the data keys seal
//! secrets at rest, and only their wrapped form is stored.

use std::fmt::Debug;
use std::sync::Arc;

use async_trait::async_trait;
use zeroize::Zeroizing;

use crate::error::StorageResult;

/// A key wrapping data keys, kept outside the database: a key file, a cloud KMS key.
#[async_trait]
pub trait KeyEncryptionKey: Send + Sync + Debug {
    /// Names this key among the keys data keys were wrapped with; stored next to each wrapped
    /// data key.
    fn id(&self) -> &str;

    /// `data_key` wrapped for `context`, which unwrapping it has to repeat.
    async fn wrap(&self, data_key: &[u8], context: &[u8]) -> StorageResult<Vec<u8>>;

    /// The data key `wrapped` holds, when this key wrapped it for `context`.
    async fn unwrap(&self, wrapped: &[u8], context: &[u8]) -> StorageResult<Zeroizing<Vec<u8>>>;
}

/// The key new data keys are wrapped with, and the keys older ones were wrapped with until
/// they are wrapped anew.
#[derive(Debug, Clone)]
pub struct KeyEncryptionKeys {
    current: Arc<dyn KeyEncryptionKey>,
    previous: Vec<Arc<dyn KeyEncryptionKey>>,
}

impl KeyEncryptionKeys {
    pub fn new(current: Arc<dyn KeyEncryptionKey>) -> Self {
        Self {
            current,
            previous: Vec::new(),
        }
    }

    /// Also `key`, which still unwraps the data keys wrapped with it.
    #[must_use]
    pub fn with_previous(self, key: Arc<dyn KeyEncryptionKey>) -> Self {
        Self {
            previous: self.previous.into_iter().chain([key]).collect(),
            ..self
        }
    }

    pub fn current(&self) -> &dyn KeyEncryptionKey {
        self.current.as_ref()
    }

    /// The key called `id`, current or previous.
    pub fn named(&self, id: &str) -> Option<&dyn KeyEncryptionKey> {
        [&self.current]
            .into_iter()
            .chain(&self.previous)
            .find(|key| key.id() == id)
            .map(AsRef::as_ref)
    }
}

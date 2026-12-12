//! What a secret is sealed for: the column holding it. A sealed value opens only where it was
//! sealed, so one copied into another column of its tenant does not open there.

use crate::schema::Table;
use crate::vocabulary::sealing::{PURPOSE_SEPARATOR, UNPLACED};

tokio::task_local! {
    /// The purpose of the secrets being serialized.
    static PURPOSE: Purpose;
}

/// The table and column a secret is stored in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Purpose(String);

impl Purpose {
    pub(crate) fn of<C: Table>(column: C) -> Self {
        Self(
            [
                &C::TABLE.to_string(),
                PURPOSE_SEPARATOR,
                &column.to_string(),
            ]
            .concat(),
        )
    }

    /// The purpose of the secrets being serialized; [`UNPLACED`] outside [`Purpose::scope`].
    pub(super) fn current() -> String {
        PURPOSE
            .try_with(|purpose| purpose.0.clone())
            .unwrap_or_else(|_| UNPLACED.to_owned())
    }

    /// Runs `serde`, whose secrets are stored in this purpose's column.
    pub(super) fn scope<T>(self, serde: impl FnOnce() -> T) -> T {
        PURPOSE.sync_scope(self, serde)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{Components, Realms};

    #[test]
    fn purposes_name_table_and_column_and_hold_within_their_scope() {
        let config = Purpose::of(Components::Config);
        assert_eq!(config.0, "components.config");
        assert_ne!(config, Purpose::of(Realms::Settings));
        assert_eq!(Purpose::current(), UNPLACED);
        assert_eq!(
            config.scope(Purpose::current),
            "components.config".to_owned()
        );
        assert_eq!(Purpose::current(), UNPLACED);
    }
}

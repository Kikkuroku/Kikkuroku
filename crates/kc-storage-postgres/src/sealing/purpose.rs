//! What a secret is sealed for: the column and the row holding it. A sealed value opens only
//! where it was sealed, so one copied into another column or another row of its tenant does not
//! open there.

use std::fmt::Display;

use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::error::OpResult;
use crate::schema::SecretTable;
use crate::vocabulary::sealing::{PURPOSE_SEPARATOR, ROW_KEY_SEPARATOR, SEPARATOR, UNPLACED};

tokio::task_local! {
    /// The purpose of the secrets being serialized.
    static PURPOSE: Purpose;
}

/// What names a row within its tenant and table: the values of [`SecretTable::ROW_KEY`], ids in
/// their usual text form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RowKey(String);

impl RowKey {
    /// The key of the row whose [`SecretTable::ROW_KEY`] columns hold `parts`, in that order.
    pub(crate) fn of(parts: &[&(dyn Display + Sync)]) -> Self {
        Self(
            parts
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(ROW_KEY_SEPARATOR),
        )
    }

    /// The key of `row`, which must hold the [`SecretTable::ROW_KEY`] columns of `C`.
    pub(crate) fn read<C: SecretTable>(row: &PgRow) -> OpResult<Self> {
        let parts = C::ROW_KEY
            .iter()
            .map(|column| part(row, &column.to_string()))
            .collect::<OpResult<Vec<_>>>()?;
        Ok(Self(parts.join(ROW_KEY_SEPARATOR)))
    }
}

/// A key column of `row` as text: an id, or else the text it holds.
fn part(row: &PgRow, column: &str) -> OpResult<String> {
    row.try_get::<Uuid, _>(column)
        .map(|id| id.to_string())
        .or_else(|_| row.try_get::<String, _>(column))
        .map_err(Into::into)
}

/// The table, column and row a secret is stored in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Purpose(String);

impl Purpose {
    pub(crate) fn of<C: SecretTable>(column: C, row: &RowKey) -> Self {
        Self(
            [
                &C::TABLE.to_string(),
                PURPOSE_SEPARATOR,
                &column.to_string(),
                SEPARATOR,
                &row.0,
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

    /// Runs `serde`, whose secrets are stored in this purpose's column and row.
    pub(super) fn scope<T>(self, serde: impl FnOnce() -> T) -> T {
        PURPOSE.sync_scope(self, serde)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{Components, FederatedIdentities, Realms};

    #[test]
    fn purposes_name_table_column_and_row_and_hold_within_their_scope() {
        let row = RowKey::of(&[&Uuid::nil()]);
        let config = Purpose::of(Components::Config, &row);
        assert_eq!(
            config.0,
            "components.config$00000000-0000-0000-0000-000000000000"
        );
        assert_ne!(config, Purpose::of(Realms::Settings, &row));
        assert_ne!(
            config,
            Purpose::of(Components::Config, &RowKey::of(&[&Uuid::max()]))
        );
        assert_eq!(Purpose::current(), UNPLACED);
        assert_eq!(config.clone().scope(Purpose::current), config.0);
        assert_eq!(Purpose::current(), UNPLACED);
    }

    #[test]
    fn row_keys_join_the_key_columns_in_order() {
        let link = RowKey::of(&[&Uuid::nil(), &"github"]);
        assert_eq!(link.0, "00000000-0000-0000-0000-000000000000/github");
        assert_eq!(FederatedIdentities::ROW_KEY.len(), 2);
    }
}

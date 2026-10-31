//! Expand and contract: a migration leaves the schema usable by the previous release, whose
//! instances keep serving during a rolling update. Removing or reshaping what that release uses
//! waits for a later release, in a migration whose name ends in `_contract`.

use std::fs;
use std::path::Path;

/// The first migration written under the rule; earlier ones shipped before rolling updates.
const FIRST_UNDER_THE_RULE: u32 = 29;
const MIGRATIONS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/migrations");
const CONTRACT_SUFFIX: &str = "_contract.sql";
const VERSION_SEPARATOR: char = '_';
const COMMENT: &str = "--";
/// What the previous release may still use or rely on.
const BREAKING: [&str; 8] = [
    "DROP TABLE",
    "DROP COLUMN",
    "DROP FUNCTION",
    "DROP TYPE",
    "RENAME",
    "SET NOT NULL",
    " TYPE ",
    "DROP VIEW",
];
/// Declares a type, which `" TYPE "` would otherwise match.
const CREATE_TYPE: &str = "CREATE TYPE";
const ADD_COLUMN: &str = "ADD COLUMN";
const NOT_NULL: &str = "NOT NULL";
const DEFAULT: &str = "DEFAULT";

/// The statements of `sql` that would break the previous release, comments left out.
fn breaking(sql: &str) -> Vec<String> {
    let code: Vec<String> = sql
        .lines()
        .map(|line| {
            line.split(COMMENT)
                .next()
                .unwrap_or_default()
                .to_uppercase()
        })
        .collect();
    code.iter()
        .filter(|line| {
            let reshaping = BREAKING
                .iter()
                .any(|pattern| line.contains(pattern) && !line.contains(CREATE_TYPE));
            let required_column =
                line.contains(ADD_COLUMN) && line.contains(NOT_NULL) && !line.contains(DEFAULT);
            reshaping || required_column
        })
        .map(|line| line.trim().to_owned())
        .collect()
}

#[test]
fn breaking_statements_are_recognised() {
    let none: Vec<String> = Vec::new();
    assert_eq!(breaking("ALTER TABLE users DROP COLUMN legacy;").len(), 1);
    assert_eq!(
        breaking("ALTER TABLE users ALTER COLUMN name TYPE text;").len(),
        1
    );
    assert_eq!(
        breaking("ALTER TABLE users ADD COLUMN nickname text NOT NULL;").len(),
        1
    );
    assert_eq!(
        breaking("ALTER TABLE users ADD COLUMN nickname text NOT NULL DEFAULT '';"),
        none
    );
    assert_eq!(
        breaking("ALTER TABLE users ADD COLUMN nickname text;"),
        none
    );
    assert_eq!(breaking("CREATE TABLE leases (job text NOT NULL);"), none);
    assert_eq!(breaking("CREATE TYPE mode AS ENUM ('a');"), none);
    assert_eq!(
        breaking("-- once we DROP TABLE old\nCREATE INDEX x ON t (c);"),
        none
    );
}

#[test]
fn migrations_expand_and_only_contract_migrations_contract() {
    let violations: Vec<String> = fs::read_dir(Path::new(MIGRATIONS))
        .expect("the migrations directory")
        .map(|entry| entry.expect("a migration").path())
        .filter_map(|path| {
            let name = path.file_name()?.to_str()?.to_owned();
            let version: u32 = name.split(VERSION_SEPARATOR).next()?.parse().ok()?;
            (version >= FIRST_UNDER_THE_RULE && !name.ends_with(CONTRACT_SUFFIX))
                .then_some((name, path))
        })
        .flat_map(|(name, path)| {
            breaking(&fs::read_to_string(path).expect("a readable migration"))
                .into_iter()
                .map(move |statement| format!("{name}: {statement}"))
        })
        .collect();
    assert!(violations.is_empty(), "{violations:#?}");
}

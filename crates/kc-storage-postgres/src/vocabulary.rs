//! PostgreSQL names this crate relies on outside of its SQL statements.

/// Optimistic-locking versions grow by this much per update.
pub(crate) const VERSION_INCREMENT: u64 = 1;

/// Transaction-local settings that the row-level security policies read.
pub mod setting {
    /// The tenant a tenant transaction is bound to.
    pub const TENANT_ID: &str = "kc.tenant_id";
    /// [`ON`] in tenant management transactions.
    pub const SYSTEM: &str = "kc.system";
    pub const ON: &str = "on";
    /// `set_config` scope: the setting ends with the transaction.
    pub const TRANSACTION_LOCAL: bool = true;
}

/// Server settings of every session (`PoolSettings`).
pub(crate) mod session {
    pub(crate) const APPLICATION_NAME: &str = "kikkuroku";
    /// After the pool's application name, the name of the connection listening for cache
    /// invalidations, told apart from the pool's in `pg_stat_activity`.
    pub(crate) const LISTENER_SUFFIX: &str = "-invalidations";
    pub(crate) const STATEMENT_TIMEOUT: &str = "statement_timeout";
    pub(crate) const LOCK_TIMEOUT: &str = "lock_timeout";
    pub(crate) const IDLE_IN_TRANSACTION_TIMEOUT: &str = "idle_in_transaction_session_timeout";
    pub(crate) const TCP_KEEPALIVES_IDLE: &str = "tcp_keepalives_idle";
    pub(crate) const TCP_KEEPALIVES_INTERVAL: &str = "tcp_keepalives_interval";
    pub(crate) const TCP_KEEPALIVES_COUNT: &str = "tcp_keepalives_count";
    /// The unit suffix of durations in milliseconds.
    pub(crate) const MILLISECONDS: &str = "ms";
    /// A client silent for this long is probed, every interval, until this many probes failed.
    pub(crate) const KEEPALIVE_IDLE_SECS: u32 = 60;
    pub(crate) const KEEPALIVE_INTERVAL_SECS: u32 = 10;
    pub(crate) const KEEPALIVE_COUNT: u32 = 6;
}

/// `LISTEN/NOTIFY` channels.
pub mod channel {
    /// Cache invalidations, one notification per invalidated scope.
    pub const CACHE_INVALIDATION: &str = "kc_cache_invalidation";
}

/// Statements `sea-query` cannot build.
pub(crate) mod transaction {
    /// Tenant transactions see one snapshot and fail on conflicting concurrent writes.
    pub(crate) const BEGIN_REPEATABLE_READ: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ";
}

/// Text encoding for byte-wise ordering.
/// Columns PostgreSQL gives every table.
pub(crate) mod system_column {
    /// Where a row version is stored: names a row of a table within one statement.
    pub(crate) const ROW: &str = "ctid";
}

pub(crate) mod encoding {
    pub(crate) const UTF8: &str = "UTF8";
}

/// Distances in tree queries.
pub(crate) mod depth {
    /// The node a tree query starts from.
    pub(crate) const START: i32 = 0;
    /// Each step to a parent.
    pub(crate) const STEP: i32 = 1;
}

/// Members of the login failures' state JSON.
pub(crate) mod failure_state {
    pub(crate) const LAST_FAILURE: &str = "last_failure";
    pub(crate) const LOCKED_UNTIL: &str = "locked_until";
}

/// Members of the clients' settings JSON.
pub(crate) mod client_settings {
    pub(crate) const PROTOCOL: &str = "protocol";
    pub(crate) const SAML: &str = "saml";
    pub(crate) const IDP_INITIATED: &str = "idp_initiated";
    pub(crate) const NAME: &str = "name";
}

pub(crate) mod search {
    /// `strpos` result when the needle does not occur.
    pub(crate) const NOT_FOUND: i32 = 0;
}

/// `LIKE` patterns.
pub(crate) mod pattern {
    /// Any text, to the end.
    pub(crate) const REST: &str = "%";
    /// Makes the character after it stand for itself.
    pub(crate) const ESCAPE: char = '\\';
    /// What stands for something else unless escaped.
    pub(crate) const SPECIAL: [char; 3] = ['%', '_', ESCAPE];
}

/// Members of the admin events' data JSON.
pub(crate) mod admin_event_data {
    pub(crate) const RESOURCE_PATH: &str = "resource_path";
}

/// SQLSTATE error codes.
pub(crate) mod sqlstate {
    pub(crate) const UNIQUE_VIOLATION: &str = "23505";
    pub(crate) const FOREIGN_KEY_VIOLATION: &str = "23503";
    pub(crate) const CHECK_VIOLATION: &str = "23514";
    pub(crate) const SERIALIZATION_FAILURE: &str = "40001";
    pub(crate) const DEADLOCK_DETECTED: &str = "40P01";
    pub(crate) const LOCK_NOT_AVAILABLE: &str = "55P03";
    /// Class 08, connection exceptions: the connection was lost or could not be made.
    pub(crate) const CONNECTION_EXCEPTION_CLASS: &str = "08";
    /// The server is shutting down, crashed, or is starting and refuses connections.
    pub(crate) const ADMIN_SHUTDOWN: &str = "57P01";
    pub(crate) const CRASH_SHUTDOWN: &str = "57P02";
    pub(crate) const CANNOT_CONNECT_NOW: &str = "57P03";
    /// A write on a server that became a standby, e.g. a former primary after a failover.
    pub(crate) const READ_ONLY_SQL_TRANSACTION: &str = "25006";
    pub(crate) const TOO_MANY_CONNECTIONS: &str = "53300";
    /// `statement_timeout` passed, or the statement was cancelled.
    pub(crate) const QUERY_CANCELED: &str = "57014";
    /// The server has no room left: disk full, out of memory.
    pub(crate) const INSUFFICIENT_RESOURCES_CLASS: &str = "53";
    pub(crate) const UNDEFINED_TABLE: &str = "42P01";
}

/// Constraints are named `<table>__<label>`; the label names the unique field, the referenced
/// entity or the violated rule (words separated by `_`).
pub(crate) mod constraint {
    pub(crate) const LABEL_SEPARATOR: &str = "__";
    pub(crate) const LABEL_WORD_SEPARATOR: char = '_';
    pub(crate) const MESSAGE_WORD_SEPARATOR: &str = " ";
}

/// The shape of unique violation details: `Key (a, b)=(x, y) already exists.`
pub(crate) mod detail {
    pub(crate) const VALUES_START: &str = ")=(";
    pub(crate) const VALUES_END: char = ')';
    pub(crate) const VALUE_SEPARATOR: &str = ", ";
}

/// Labels of foreign key constraints and the entity they reference.
pub(crate) mod referenced {
    use kc_model::EntityKind;

    pub(crate) const LABELS: [(&str, EntityKind); 19] = [
        ("tenant", EntityKind::Tenant),
        ("realm", EntityKind::Realm),
        ("client", EntityKind::Client),
        ("client_scope", EntityKind::ClientScope),
        ("role", EntityKind::Role),
        ("group", EntityKind::Group),
        ("user", EntityKind::User),
        ("user_consent", EntityKind::UserConsent),
        ("identity_provider", EntityKind::IdentityProvider),
        ("organization", EntityKind::Organization),
        ("authentication_flow", EntityKind::AuthenticationFlow),
        ("component", EntityKind::Component),
        ("extension_module", EntityKind::ExtensionModule),
        ("user_session", EntityKind::UserSession),
        ("policy", EntityKind::Policy),
        ("admin_permission", EntityKind::AdminPermission),
        ("resource", EntityKind::Resource),
        ("resource_scope", EntityKind::ResourceScope),
        ("resource_permission", EntityKind::ResourcePermission),
    ];
}

/// Texts of constraint violations detected before writing.
pub(crate) mod message {
    pub(crate) const STILL_REFERENCED_FROM: &str = "still referenced from ";
    pub(crate) const ANOTHER_TABLE: &str = "another table";
    pub(crate) const CLIENT_IMMUTABLE: &str = "the client of a session cannot change";
    pub(crate) const USER_IMMUTABLE: &str = "the user of a session cannot change";
    pub(crate) const CREDENTIAL_USER_IMMUTABLE: &str = "a credential cannot move to another user";
    pub(crate) const ROLE_CONTAINER_IMMUTABLE: &str = "the container of a role cannot change";
    pub(crate) const INVITATION_ORGANIZATION_IMMUTABLE: &str =
        "the organization of an invitation cannot change";
    pub(crate) const KEY_IMMUTABLE: &str =
        "the kid, algorithm, material and certificate of a key cannot change";
    pub(crate) const ALIAS_IN_USE: &str =
        "the alias cannot change while mappers or federated identities use it";
    pub(crate) const SUBGROUP_ORGANIZATION: &str =
        "a subgroup must belong to the organization of its parent";
    pub(crate) const GROUP_CYCLE: &str = "a group cannot be moved under itself or its subgroups";
    pub(crate) const GROUP_ORGANIZATION_CHANGE: &str =
        "a group with subgroups cannot change its organization";
    pub(crate) const COMPONENT_CYCLE: &str = "a component cannot be its own ancestor";
}

/// The spans of storage work, named and described as OpenTelemetry's database conventions ask.
pub(crate) mod span {
    pub(crate) const STORAGE: &str = "storage";
    /// Between the operation and the entity in a span's name, as in `read user`.
    pub(crate) const NAME_SEPARATOR: &str = " ";

    pub(crate) mod field {
        pub(crate) const SYSTEM: &str = "db.system.name";
        pub(crate) const OPERATION: &str = "db.operation.name";
        pub(crate) const COLLECTION: &str = "db.collection.name";
        pub(crate) const TENANT: &str = "tenant_id";
        /// Read by `tracing-opentelemetry`.
        pub(crate) const OTEL_NAME: &str = "otel.name";
        pub(crate) const OTEL_KIND: &str = "otel.kind";
        pub(crate) const OTEL_STATUS: &str = "otel.status_code";
    }

    pub(crate) mod value {
        pub(crate) const POSTGRESQL: &str = "postgresql";
        pub(crate) const BEGIN: &str = "begin";
        pub(crate) const COMMIT: &str = "commit";
        pub(crate) const CLIENT: &str = "client";
        pub(crate) const ERROR: &str = "error";
    }
}

/// How secrets are sealed at rest: `$kc-sealed$v1${data key version}${base64url of nonce,
/// ciphertext and tag}`, sealed for the format, the tenant and the data key version.
pub(crate) mod sealing {
    pub(crate) const PREFIX: &str = "$kc-sealed$";
    /// The format of wrapped data keys, and of secrets sealed for their tenant and data key
    /// only, which are still opened.
    pub(crate) const FORMAT: &str = "v1";
    /// The format of secrets sealed for their tenant, data key, column and row.
    pub(crate) const PLACED_FORMAT: &str = "v2";
    /// Between the table and the column of a purpose.
    pub(crate) const PURPOSE_SEPARATOR: &str = ".";
    /// Between the values of a row's key.
    pub(crate) const ROW_KEY_SEPARATOR: &str = "/";
    /// The purpose of secrets serialized for no column.
    pub(crate) const UNPLACED: &str = "";
    pub(crate) const SEPARATOR: &str = "$";
    /// Starts the data sealed values are bound to.
    pub(crate) const SEALED_CONTEXT: &str = "kc-sealed";
    /// Starts the data wrapped data keys are bound to.
    pub(crate) const DATA_KEY_CONTEXT: &str = "kc-data-key";
    /// The version of a tenant's first data key.
    pub(crate) const FIRST_DATA_KEY: i32 = 1;
    /// Tenants whose data keys are kept unwrapped.
    pub(crate) const UNWRAPPED_TENANTS: u64 = 10_000;
    /// How long unwrapped data keys are kept before they are unwrapped anew.
    pub(crate) const UNWRAPPED_SECS: u64 = 300;
    /// Rows sealed anew per transaction.
    pub(crate) const RESEAL_PAGE: u64 = 500;
    /// Tries of a page of rows while concurrent transactions conflict.
    pub(crate) const RESEAL_ATTEMPTS: u32 = 3;
}

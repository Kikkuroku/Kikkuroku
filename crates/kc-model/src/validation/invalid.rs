use super::OutOfRange;
use crate::context::EntityKind;
use crate::vocabulary::violation::{key, template};

crate::violations! {
    keys: key, templates: template;
    /// Violations any input may have.
    pub enum Invalid {
        Required = REQUIRED,
        Empty = EMPTY,
        TooShort { min: usize } = TOO_SHORT,
        TooLong { max: usize } = TOO_LONG,
        TooMany { max: usize } = TOO_MANY,
        OutOfRange { min: u64, max: u64 } = OUT_OF_RANGE,
        NotPositive = NOT_POSITIVE,
        Characters { allowed: &'static str } = CHARACTERS,
        Malformed { reason: String } = MALFORMED,
        Unsupported = UNSUPPORTED,
        /// Repeated within the input.
        Duplicate = DUPLICATE,
        /// Already stored.
        Exists = EXISTS,
        /// Cannot change once set.
        Immutable = IMMUTABLE,
        /// The server's own.
        Reserved = RESERVED,
        /// Reaches too much to be answered.
        TooBroad = TOO_BROAD,
        Unknown { kind: EntityKind } = UNKNOWN,
    }
}

impl Invalid {
    /// A text too short or too long, by the bound its length crosses.
    pub const fn length(broken: OutOfRange<usize>) -> Self {
        match broken {
            OutOfRange::Below(min) => Self::TooShort { min },
            OutOfRange::Above(max) => Self::TooLong { max },
        }
    }
}

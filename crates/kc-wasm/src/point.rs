use std::fmt;

use crate::bindings::plugin::exports::kikkuroku::extension::plugin::ExtensionPoint as Declared;

/// The extension points of the server a component may implement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExtensionPoint {
    ProtocolMapper,
    IdpMapper,
    ProfileValidator,
    EventSink,
    Route,
    Authenticator,
    RequiredAction,
}

impl ExtensionPoint {
    pub const ALL: [Self; 7] = [
        Self::ProtocolMapper,
        Self::IdpMapper,
        Self::ProfileValidator,
        Self::EventSink,
        Self::Route,
        Self::Authenticator,
        Self::RequiredAction,
    ];

    /// The name the WIT package gives it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProtocolMapper => "protocol-mapper",
            Self::IdpMapper => "idp-mapper",
            Self::ProfileValidator => "profile-validator",
            Self::EventSink => "event-sink",
            Self::Route => "route",
            Self::Authenticator => "authenticator",
            Self::RequiredAction => "required-action",
        }
    }
}

impl fmt::Display for ExtensionPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<Declared> for ExtensionPoint {
    fn from(declared: Declared) -> Self {
        match declared {
            Declared::ProtocolMapper => Self::ProtocolMapper,
            Declared::IdpMapper => Self::IdpMapper,
            Declared::ProfileValidator => Self::ProfileValidator,
            Declared::EventSink => Self::EventSink,
            Declared::Route => Self::Route,
            Declared::Authenticator => Self::Authenticator,
            Declared::RequiredAction => Self::RequiredAction,
        }
    }
}

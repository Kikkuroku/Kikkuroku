use std::error::Error;
use std::fmt;

/// What went wrong with a component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WasmErrorKind {
    /// The bytes are no component, or it implements no world the server knows.
    Invalid,
    /// Its settings do not match the schema it declares.
    Settings,
    /// A call trapped: it ran past its CPU budget or memory limit, or panicked.
    Trapped,
    /// A call ran past its wall time.
    TimedOut,
    /// The component answered something that is no valid answer.
    Answer,
    /// The component declined the call, saying why.
    Declined,
    /// The component said something it depends on is unavailable, or no slot came free for the
    /// call in time; a later call may pass.
    Unavailable,
    /// The host could not run it.
    Host,
}

impl WasmErrorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::Settings => "settings",
            Self::Trapped => "trapped",
            Self::TimedOut => "timed_out",
            Self::Answer => "answer",
            Self::Declined => "declined",
            Self::Unavailable => "unavailable",
            Self::Host => "host",
        }
    }
}

/// Why a component could not be loaded or called.
#[derive(Debug)]
pub struct WasmError {
    kind: WasmErrorKind,
    message: String,
}

impl WasmError {
    pub(crate) fn new(kind: WasmErrorKind, message: impl fmt::Display) -> Self {
        Self {
            kind,
            message: message.to_string(),
        }
    }

    pub fn kind(&self) -> WasmErrorKind {
        self.kind
    }
}

impl fmt::Display for WasmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for WasmError {}

pub type WasmResult<T> = Result<T, WasmError>;

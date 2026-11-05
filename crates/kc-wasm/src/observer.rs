use std::time::Duration;

use crate::error::WasmErrorKind;
use crate::point::ExtensionPoint;

/// One call of a component; `failure` is the kind of error a failed one ended with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Call<'a> {
    pub component: &'a str,
    pub tenant: &'a str,
    pub realm: &'a str,
    pub point: ExtensionPoint,
    pub failure: Option<WasmErrorKind>,
    pub elapsed: Duration,
}

/// Sees every call of the components a runtime runs.
pub trait CallObserver: Send + Sync {
    fn called(&self, call: &Call<'_>);

    /// A call found every slot taken and waits for one.
    fn waited(&self) {}
}

pub(crate) struct Unobserved;

impl CallObserver for Unobserved {
    fn called(&self, _: &Call<'_>) {}
}

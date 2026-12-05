use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Whether the caller of a request was authenticated: put into the request's extensions by a
/// layer that needs to know once the request is answered, and set by the API that
/// authenticates the caller. Clones share the mark.
#[derive(Debug, Clone, Default)]
pub struct AuthenticationMark(Arc<AtomicBool>);

impl AuthenticationMark {
    pub fn set(&self) {
        self.0.store(true, Ordering::Release);
    }

    #[must_use]
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clones_share_the_mark() {
        let mark = AuthenticationMark::default();
        let seen = mark.clone();
        assert!(!seen.is_set());
        mark.set();
        assert!(seen.is_set());
        assert!(!AuthenticationMark::default().is_set());
    }
}

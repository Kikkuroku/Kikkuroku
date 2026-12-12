use async_trait::async_trait;
use kc_model::{Realm, Timestamp, User};

/// Asks whoever a user's account comes from whether it still stands, before a grant gives
/// the user tokens for a login or a session they already hold.
#[async_trait]
pub trait AccountStatus: Send + Sync {
    /// Whether `user` may go on at `now`. An implementation that says no has ended the user's
    /// sessions and revoked their tokens, in a transaction of its own: the grant's is rolled
    /// back with the refusal.
    async fn current(&self, realm: &Realm, user: &User, now: Timestamp) -> bool;
}

/// Takes the realm's word for every user: for realms whose users come from nowhere else.
#[derive(Debug, Clone, Copy, Default)]
pub struct Unchecked;

/// [`Unchecked`], for contexts that outlive no one.
pub static UNCHECKED: Unchecked = Unchecked;

#[async_trait]
impl AccountStatus for Unchecked {
    async fn current(&self, _: &Realm, _: &User, _: Timestamp) -> bool {
        true
    }
}

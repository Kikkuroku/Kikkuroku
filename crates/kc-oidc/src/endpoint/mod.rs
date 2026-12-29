mod bearer;
mod discovery;
mod introspection;
mod revocation;
mod subject;
mod userinfo;

use std::fmt;

use kc_model::{Client, Realm};
use kc_storage::TenantTransaction;

pub(crate) use self::bearer::active;
pub use self::bearer::{
    ActiveToken, Presented, active_access_token, presented_access_token, proven_presentation,
};
pub use self::discovery::{Endpoints, ProviderMetadata};
pub use self::introspection::{Introspection, introspect};
pub(crate) use self::introspection::{to_claims, token_claims};
pub use self::revocation::revoke;
pub(crate) use self::subject::token_scopes;
pub(crate) use self::userinfo::user_claims;
pub use self::userinfo::{UserInfo, userinfo};
use crate::claims::MapperRegistry;
use crate::grant::{GrantContext, UNCHECKED};
use crate::issue::Issuer;

/// What the endpoints besides the token endpoint work with.
#[derive(Clone, Copy)]
pub struct EndpointContext<'a> {
    pub tx: &'a dyn TenantTransaction,
    pub realm: &'a Realm,
    pub issuer: Issuer<'a>,
    pub registry: &'a MapperRegistry,
}

impl<'a> EndpointContext<'a> {
    /// The context of a request made by (or on behalf of) `client`.
    pub fn for_client(&self, client: &'a Client) -> GrantContext<'a> {
        GrantContext {
            tx: self.tx,
            realm: self.realm,
            client,
            issuer: self.issuer,
            registry: self.registry,
            dpop: None,
            certificate: None,
            accounts: &UNCHECKED,
        }
    }
}

impl fmt::Debug for EndpointContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointContext")
            .field("realm", &self.realm.name)
            .finish_non_exhaustive()
    }
}

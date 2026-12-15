//! Tokens name roles only through the mappings of roles. A mapper that would write something
//! else into a claim roles are read from, or show a role under the name of another one, forges
//! roles whoever stores it, so it is refused as invalid rather than guarded by rights.

use kc_model::{FieldPath, Invalid, Mapping, ProtocolMapper, Refused, RoleClaims, RoleRename};

use crate::error::AdminError;
use crate::request::AdminRequest;
use crate::vocabulary::field;

impl<P> AdminRequest<P> {
    /// Fails with 400 when `mapper`, stored beside `others`, writes something other than roles
    /// into a claim tokens name roles in, or renames a role to the name of another role of its
    /// container.
    pub(crate) async fn forges_no_roles<'a>(
        &self,
        others: impl IntoIterator<Item = &'a ProtocolMapper>,
        mapper: &'a ProtocolMapper,
    ) -> Result<(), AdminError> {
        let reserved = |member: &'static str| {
            AdminError::validation(vec![Refused::new(
                FieldPath::member(member),
                Invalid::Reserved,
            )])
        };
        if RoleClaims::of(others.into_iter().chain([mapper])).forged_by(&mapper.mapping) {
            return Err(reserved(field::MAPPING_CLAIM));
        }
        let Mapping::RoleRename(RoleRename { role, name }) = &mapper.mapping else {
            return Ok(());
        };
        let realm = self.context();
        let Some(renamed) = self.tx.roles().get(realm, *role).await? else {
            return Ok(());
        };
        let taken = self
            .tx
            .roles()
            .get_by_name(realm, renamed.container, name)
            .await?
            .is_some_and(|other| other.id != *role);
        if taken {
            Err(reserved(field::MAPPING_NAME))
        } else {
            Ok(())
        }
    }
}

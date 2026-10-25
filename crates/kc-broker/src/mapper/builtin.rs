use kc_model::{IdpClaimToAttribute, IdpClaimToRole, IdpHardcodedAttribute, IdpHardcodedRole};
use serde_json::Value;

use super::{IdpMapper, MappedUser};
use crate::identity::BrokeredIdentity;

impl IdpMapper for IdpHardcodedRole {
    fn map(&self, user: MappedUser, _: &BrokeredIdentity) -> MappedUser {
        user.with_role(self.role)
    }
}

impl IdpMapper for IdpHardcodedAttribute {
    fn map(&self, user: MappedUser, _: &BrokeredIdentity) -> MappedUser {
        user.with_attribute(&self.attribute, vec![self.value.clone()])
    }
}

/// A missing or empty claim leaves the attribute alone.
impl IdpMapper for IdpClaimToAttribute {
    fn map(&self, user: MappedUser, identity: &BrokeredIdentity) -> MappedUser {
        let values = identity.claim(&self.claim).map(texts).unwrap_or_default();
        if values.is_empty() {
            user
        } else {
            user.with_attribute(&self.attribute, values)
        }
    }
}

impl IdpMapper for IdpClaimToRole {
    fn map(&self, user: MappedUser, identity: &BrokeredIdentity) -> MappedUser {
        let matches = identity
            .claim(&self.claim)
            .is_some_and(|claim| texts(claim).contains(&self.value));
        if matches {
            user.with_role(self.role)
        } else {
            user.without_role(self.role)
        }
    }
}

/// A claim as attribute values: strings as they are, arrays element by element, other values
/// as JSON.
fn texts(value: &Value) -> Vec<String> {
    match value {
        Value::Null => Vec::new(),
        Value::String(text) => vec![text.clone()],
        Value::Array(values) => values.iter().flat_map(texts).collect(),
        other => vec![other.to_string()],
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{
        IdentityProvider, IdentityProviderId, IdentityProviderMapper, IdentityProviderMapperId,
        IdpMapping, OidcProviderConfig, ProviderClientAuthentication, RealmId, RoleId, Secret,
        SyncMode, TenantContext, TenantId,
    };
    use serde_json::json;

    use super::*;
    use crate::mapper::{IdpMappers, MapperPhase};

    fn identity() -> BrokeredIdentity {
        let Value::Object(claims) = json!({
            "sub": "u-1",
            "email": "jane@corp.example",
            "email_verified": true,
            "groups": ["staff", "admins"],
            "org": { "unit": "it" },
            "nick": "jd",
        }) else {
            panic!("an object")
        };
        BrokeredIdentity::from_claims("corp".parse().unwrap(), claims).unwrap()
    }

    fn provider() -> IdentityProvider {
        IdentityProvider::new(
            IdentityProviderId::generate(),
            TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            "corp".parse().unwrap(),
            OidcProviderConfig::new(
                "https://idp.example",
                "realm".parse().unwrap(),
                ProviderClientAuthentication::ClientSecretPost {
                    secret: Secret::new("s"),
                },
            )
            .into(),
        )
    }

    fn mapper(provider: &IdentityProvider, mapping: IdpMapping) -> IdentityProviderMapper {
        let id = IdentityProviderMapperId::generate();
        IdentityProviderMapper::new(
            id,
            TenantContext::new(provider.tenant_id).realm(provider.realm_id),
            provider.alias.clone(),
            id.to_string().parse().unwrap(),
            mapping,
        )
    }

    #[tokio::test]
    async fn mappers_set_profile_attributes_and_roles() {
        let provider = provider();
        let (admin, auditor, staff) = (RoleId::generate(), RoleId::generate(), RoleId::generate());
        let mappers = [
            mapper(
                &provider,
                IdpMapping::ClaimToAttribute(IdpClaimToAttribute {
                    claim: "org.unit".parse().unwrap(),
                    attribute: "department".parse().unwrap(),
                }),
            ),
            mapper(
                &provider,
                IdpMapping::ClaimToAttribute(IdpClaimToAttribute {
                    claim: "nick".parse().unwrap(),
                    attribute: "username".parse().unwrap(),
                }),
            ),
            mapper(
                &provider,
                IdpMapping::HardcodedAttribute(IdpHardcodedAttribute {
                    attribute: "source".parse().unwrap(),
                    value: "corp".to_owned(),
                }),
            ),
            mapper(
                &provider,
                IdpMapping::ClaimToRole(IdpClaimToRole {
                    claim: "groups".parse().unwrap(),
                    value: "admins".to_owned(),
                    role: admin,
                }),
            ),
            mapper(
                &provider,
                IdpMapping::ClaimToRole(IdpClaimToRole {
                    claim: "groups".parse().unwrap(),
                    value: "auditors".to_owned(),
                    role: auditor,
                }),
            ),
            mapper(
                &provider,
                IdpMapping::HardcodedRole(IdpHardcodedRole { role: staff }),
            ),
        ];
        let identity = identity();
        let mapped = IdpMappers::default()
            .map(
                &provider,
                &mappers,
                MapperPhase::Import,
                MappedUser::from_identity(&identity, true),
                &identity,
            )
            .await
            .unwrap();
        assert_eq!(mapped.username.as_deref(), Some("jd"));
        assert!(mapped.email_verified);
        assert_eq!(mapped.attributes["department"], ["it"]);
        assert_eq!(mapped.attributes["source"], ["corp"]);
        assert_eq!(mapped.granted, [admin, staff].into());
        assert_eq!(mapped.revoked, [auditor].into());
    }

    #[tokio::test]
    async fn updates_run_only_synchronizing_mappers() {
        let provider = provider();
        let role = RoleId::generate();
        let synced = RoleId::generate();
        let mappers = [
            mapper(
                &provider,
                IdpMapping::HardcodedRole(IdpHardcodedRole { role }),
            ),
            mapper(
                &provider,
                IdpMapping::HardcodedRole(IdpHardcodedRole { role: synced }),
            )
            .with_sync_mode(SyncMode::Force),
        ];
        let identity = identity();
        let update = async |provider: &IdentityProvider| {
            IdpMappers::default()
                .map(
                    provider,
                    &mappers,
                    MapperPhase::Update,
                    MappedUser::default(),
                    &identity,
                )
                .await
                .unwrap()
                .granted
        };
        assert_eq!(update(&provider).await, [synced].into());
        let forced = IdentityProvider {
            sync_mode: SyncMode::Force,
            ..provider.clone()
        };
        assert_eq!(update(&forced).await, [role, synced].into());
    }

    #[test]
    fn changed_emails_are_unverified() {
        let identity = identity();
        let mapped = MappedUser::from_identity(&identity, true).with_attribute(
            &"email".parse().unwrap(),
            vec!["other@corp.example".to_owned()],
        );
        assert!(!mapped.email_verified);
        assert!(!MappedUser::from_identity(&identity, false).email_verified);
    }
}

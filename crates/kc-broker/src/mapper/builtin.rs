use kc_model::{
    ClaimCondition, IdpClaimToAttribute, IdpClaimToRole, IdpClaimsToGroup, IdpHardcodedAttribute,
    IdpHardcodedGroup, IdpHardcodedRole, IdpUsernameTemplate, ValueMatching,
};
use regex::RegexBuilder;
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

impl IdpMapper for IdpHardcodedGroup {
    fn map(&self, user: MappedUser, _: &BrokeredIdentity) -> MappedUser {
        user.with_group(self.group)
    }
}

impl IdpMapper for IdpClaimsToGroup {
    fn map(&self, user: MappedUser, identity: &BrokeredIdentity) -> MappedUser {
        let holds = self
            .conditions
            .iter()
            .all(|condition| holds(condition, identity));
        if holds {
            user.with_group(self.group)
        } else {
            user.without_group(self.group)
        }
    }
}

/// A template rendering to nothing leaves the username alone.
impl IdpMapper for IdpUsernameTemplate {
    fn map(&self, user: MappedUser, identity: &BrokeredIdentity) -> MappedUser {
        let username = self.template.render(&identity.provider, |path| {
            identity
                .claim(path)
                .and_then(|claim| texts(claim).into_iter().next())
        });
        if username.is_empty() {
            user
        } else {
            MappedUser {
                username: Some(username),
                ..user
            }
        }
    }
}

/// Patterns match whole values.
const PATTERN_START: &str = "^(?:";
const PATTERN_END: &str = ")$";
/// Bounds what a configured pattern may compile to.
const PATTERN_SIZE_LIMIT: usize = 1 << 20;

/// An invalid pattern matches nothing.
fn holds(condition: &ClaimCondition, identity: &BrokeredIdentity) -> bool {
    let Some(claim) = identity.claim(&condition.claim) else {
        return false;
    };
    let values = texts(claim);
    match condition.matching {
        ValueMatching::Equals => values.contains(&condition.value),
        ValueMatching::Pattern => {
            RegexBuilder::new(&[PATTERN_START, &condition.value, PATTERN_END].concat())
                .size_limit(PATTERN_SIZE_LIMIT)
                .build()
                .is_ok_and(|pattern| values.iter().any(|value| pattern.is_match(value)))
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
        GroupId, IdentityProvider, IdentityProviderId, IdentityProviderMapper,
        IdentityProviderMapperId, IdpMapping, OidcProviderConfig, ProviderClientAuthentication,
        RealmId, RoleId, Secret, SyncMode, TenantContext, TenantId, UsernameTemplate,
    };
    use serde_json::json;

    use super::*;
    use kc_model::{ProviderId, RealmContext, RealmScoped, StringMap};

    use crate::error::BrokerResult;
    use crate::mapper::{CustomIdpMapper, IdpMappers, MapperPhase, RealmIdpMappers};

    /// A transaction, which built-in mappers never use.
    async fn tx() -> Box<dyn kc_storage::TenantTransaction> {
        use kc_storage::Store;

        let store = kc_storage_memory::MemoryStore::new();
        let system = store.begin_system().await.unwrap();
        let tenant = system
            .tenants()
            .create(kc_model::Tenant::new(
                TenantId::generate(),
                "acme".parse().unwrap(),
                kc_model::Timestamp::now(),
            ))
            .await
            .unwrap();
        system.commit().await.unwrap();
        store.begin(tenant.context()).await.unwrap()
    }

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
                tx().await.as_ref(),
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

    const GROUPS_CLAIM: &str = "groups";
    const UNIT_CLAIM: &str = "org.unit";
    const STAFF: &str = "staff";
    const IT: &str = "it";
    const SALES: &str = "sales";
    const ADMIN_PATTERN: &str = "adm.*";
    const PARTIAL_PATTERN: &str = "adm";
    const BROKEN_PATTERN: &str = "(";
    const TEMPLATE: &str = "${ALIAS}.${CLAIM.email | localpart | uppercase}";
    const TEMPLATED: &str = "corp.JANE";
    const NOTHING: &str = "${CLAIM.missing}";

    fn condition(claim: &str, value: &str, matching: ValueMatching) -> ClaimCondition {
        ClaimCondition {
            claim: claim.parse().unwrap(),
            value: value.to_owned(),
            matching,
        }
    }

    #[tokio::test]
    async fn group_mappers_join_while_their_conditions_hold() {
        let provider = provider();
        let [fixed, staff, sales, admins, partial, broken] =
            std::array::from_fn(|_| GroupId::generate());
        let claims_to = |conditions: Vec<ClaimCondition>, group| {
            mapper(
                &provider,
                IdpMapping::ClaimsToGroup(IdpClaimsToGroup { conditions, group }),
            )
        };
        let mappers = [
            mapper(
                &provider,
                IdpMapping::HardcodedGroup(IdpHardcodedGroup { group: fixed }),
            ),
            claims_to(
                vec![
                    condition(GROUPS_CLAIM, STAFF, ValueMatching::Equals),
                    condition(UNIT_CLAIM, IT, ValueMatching::Equals),
                ],
                staff,
            ),
            claims_to(
                vec![
                    condition(GROUPS_CLAIM, STAFF, ValueMatching::Equals),
                    condition(UNIT_CLAIM, SALES, ValueMatching::Equals),
                ],
                sales,
            ),
            claims_to(
                vec![condition(
                    GROUPS_CLAIM,
                    ADMIN_PATTERN,
                    ValueMatching::Pattern,
                )],
                admins,
            ),
            claims_to(
                vec![condition(
                    GROUPS_CLAIM,
                    PARTIAL_PATTERN,
                    ValueMatching::Pattern,
                )],
                partial,
            ),
            claims_to(
                vec![condition(
                    GROUPS_CLAIM,
                    BROKEN_PATTERN,
                    ValueMatching::Pattern,
                )],
                broken,
            ),
        ];
        let identity = identity();

        let mapped = IdpMappers::default()
            .map(
                tx().await.as_ref(),
                &provider,
                &mappers,
                MapperPhase::Import,
                MappedUser::from_identity(&identity, true),
                &identity,
            )
            .await
            .unwrap();

        assert_eq!(mapped.joined, [fixed, staff, admins].into());
        assert_eq!(mapped.left, [sales, partial, broken].into());
    }

    #[tokio::test]
    async fn username_templates_name_the_account() {
        let provider = provider();
        let template = |raw: &str| {
            mapper(
                &provider,
                IdpMapping::UsernameTemplate(IdpUsernameTemplate {
                    template: UsernameTemplate::parse(raw).unwrap(),
                }),
            )
        };
        let identity = identity();
        let map = async |mapper: IdentityProviderMapper| {
            IdpMappers::default()
                .map(
                    tx().await.as_ref(),
                    &provider,
                    [&mapper],
                    MapperPhase::Import,
                    MappedUser::from_identity(&identity, true),
                    &identity,
                )
                .await
                .unwrap()
                .username
        };

        assert_eq!(map(template(TEMPLATE)).await.as_deref(), Some(TEMPLATED));
        assert_eq!(map(template(NOTHING)).await, identity.username);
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
                    tx().await.as_ref(),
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

    /// Sets `team` to its configured value.
    struct Team;

    #[async_trait::async_trait]
    impl CustomIdpMapper for Team {
        async fn map(
            &self,
            _: RealmContext,
            config: &StringMap,
            user: MappedUser,
            _: &BrokeredIdentity,
        ) -> BrokerResult<MappedUser> {
            let team = config.get(TEAM).cloned().unwrap_or_default();
            Ok(MappedUser {
                attributes: user
                    .attributes
                    .into_iter()
                    .chain([(TEAM.to_owned(), vec![team])])
                    .collect(),
                ..user
            })
        }
    }

    const TEAM: &str = "team";

    /// What one realm installed: `team`; `broken` cannot be had.
    struct Installed(RealmContext);

    #[async_trait::async_trait]
    impl RealmIdpMappers for Installed {
        async fn mapper(
            &self,
            _: &dyn kc_storage::TenantTransaction,
            realm: RealmContext,
            name: &ProviderId,
        ) -> BrokerResult<Option<std::sync::Arc<dyn CustomIdpMapper>>> {
            match name.as_str() {
                _ if realm != self.0 => Ok(None),
                TEAM => Ok(Some(std::sync::Arc::new(Team))),
                "broken" => Err(crate::BrokerError::unavailable("broken")),
                _ => Ok(None),
            }
        }
    }

    #[tokio::test]
    async fn realms_run_the_mappers_they_install() {
        let provider = provider();
        let identity = identity();
        let custom = |name: &str| {
            mapper(
                &provider,
                IdpMapping::Custom(kc_model::CustomMapping {
                    provider: name.parse().unwrap(),
                    config: StringMap::from([(TEAM.to_owned(), "red".to_owned())]),
                }),
            )
        };
        let mapped = |realm: RealmContext, name: &str| {
            let (provider, identity, mapper) = (&provider, &identity, custom(name));
            async move {
                IdpMappers::default()
                    .with_realms(std::sync::Arc::new(Installed(realm)))
                    .map(
                        tx().await.as_ref(),
                        provider,
                        [&mapper],
                        MapperPhase::Import,
                        MappedUser::default(),
                        identity,
                    )
                    .await
            }
        };
        let realm = provider.realm_context();

        let installed = mapped(realm, TEAM).await.unwrap();
        assert_eq!(installed.attributes[TEAM], ["red"]);
        let elsewhere = mapped(realm.tenant().realm(RealmId::generate()), TEAM)
            .await
            .unwrap();
        assert!(elsewhere.attributes.is_empty(), "another realm's mapper");
        assert!(
            mapped(realm, "unknown")
                .await
                .unwrap()
                .attributes
                .is_empty()
        );
        assert!(mapped(realm, "broken").await.is_err());
    }
}

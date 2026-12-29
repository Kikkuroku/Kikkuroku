use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use kc_model::{
    Mapping, ProtocolMapper, ProviderId, RealmContext, RealmScoped, RoleClaims, RoleId, RoleName,
    SamlAttributeMapping, SamlValue, StringMap, TokenTarget,
};
use kc_storage::TenantTransaction;

use super::builtin::{
    AcrMapper, AddressMapper, AllowedWebOriginsMapper, AmrMapper, AudienceResolveMapper,
    AuthTimeMapper, FullNameMapper, SubjectMapper,
};
use super::mapped::MappedToken;
use super::subject::{SubjectData, TokenSubject};
use super::{MapperError, RealmMappers};

/// Contributes claims to a token being built.
pub trait ClaimMapper {
    fn map(&self, token: MappedToken, subject: &TokenSubject) -> MappedToken;

    /// What `map` reads of the subject that is loaded only on demand.
    fn needs(&self) -> BTreeSet<SubjectData> {
        BTreeSet::new()
    }
}

/// Adjusts the roles granted to a token before claims are built.
pub trait RoleMapper {
    fn map_roles(&self, grant: RoleGrant) -> RoleGrant;
}

/// A claim mapper provided outside this crate, configured per mapper instance. It may run
/// elsewhere and fail; its failure fails the token.
#[async_trait]
pub trait CustomMapper: Send + Sync {
    async fn map(
        &self,
        config: &StringMap,
        token: MappedToken,
        subject: &TokenSubject,
    ) -> Result<MappedToken, MapperError>;

    /// What `map` reads of the subject that is loaded only on demand; without it, those parts
    /// of the subject are empty.
    fn needs(&self, _config: &StringMap) -> BTreeSet<SubjectData> {
        BTreeSet::new()
    }
}

/// Roles granted to a token and the names they appear under.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoleGrant {
    pub roles: BTreeSet<RoleId>,
    pub renamed: BTreeMap<RoleId, RoleName>,
}

impl RoleGrant {
    pub fn new(roles: BTreeSet<RoleId>) -> Self {
        Self {
            roles,
            renamed: BTreeMap::new(),
        }
    }
}

/// Resolves mappings to their implementations: built-in ones, registered custom mappers, and
/// the mappers realms install, which never stand in for a registered one.
#[derive(Clone, Default)]
pub struct MapperRegistry {
    custom: BTreeMap<ProviderId, Arc<dyn CustomMapper>>,
    realms: Option<Arc<dyn RealmMappers>>,
}

impl MapperRegistry {
    #[must_use]
    pub fn with_custom(self, provider: ProviderId, mapper: Arc<dyn CustomMapper>) -> Self {
        Self {
            custom: self
                .custom
                .into_iter()
                .chain([(provider, mapper)])
                .collect(),
            ..self
        }
    }

    #[must_use]
    pub fn with_realms(self, realms: Arc<dyn RealmMappers>) -> Self {
        Self {
            realms: Some(realms),
            ..self
        }
    }

    async fn custom(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        provider: &ProviderId,
    ) -> Result<Option<Arc<dyn CustomMapper>>, MapperError> {
        match (self.custom.get(provider), &self.realms) {
            (Some(mapper), _) => Ok(Some(Arc::clone(mapper))),
            (None, Some(realms)) => realms.mapper(tx, realm, provider).await,
            (None, None) => Ok(None),
        }
    }

    pub fn map_roles<'a>(
        &self,
        mappers: impl IntoIterator<Item = &'a ProtocolMapper>,
        grant: RoleGrant,
    ) -> RoleGrant {
        mappers
            .into_iter()
            .filter_map(|mapper| role_mapper(&mapper.mapping))
            .fold(grant, |grant, mapper| mapper.map_roles(grant))
    }

    /// What `mappers` read of the subject that is loaded only on demand; the mappers realms
    /// install read nothing more.
    pub fn needs<'a>(
        &self,
        mappers: impl IntoIterator<Item = &'a ProtocolMapper>,
    ) -> BTreeSet<SubjectData> {
        mappers
            .into_iter()
            .flat_map(|mapper| match &mapper.mapping {
                Mapping::Custom(custom) => self
                    .custom
                    .get(&custom.provider)
                    .map(|implementation| implementation.needs(&custom.config))
                    .unwrap_or_default(),
                Mapping::SamlAttribute(saml) => saml_needs(saml),
                mapping => claim_mapper(mapping)
                    .map(ClaimMapper::needs)
                    .unwrap_or_default(),
            })
            .collect()
    }

    /// The claims `mappers` contribute to `target`, in order; fails with the first custom
    /// mapper that fails. A mapping that would write something other than roles into a claim
    /// roles are named in ([`RoleClaims`]) contributes nothing. The subject's realm's own mappers are found with `tx`.
    pub async fn map_claims<'a>(
        &self,
        tx: &dyn TenantTransaction,
        mappers: impl IntoIterator<Item = &'a ProtocolMapper>,
        target: TokenTarget,
        subject: &TokenSubject,
    ) -> Result<MappedToken, MapperError> {
        let mappers: Vec<&ProtocolMapper> = mappers.into_iter().collect();
        let mut token = MappedToken::default();
        for mapper in applying(&mappers, target).into_iter().flatten() {
            token = self.contribute(tx, mapper, token, subject).await?;
        }
        Ok(token)
    }

    /// [`Self::map_claims`], also telling for each of `mappers` which top-level claims it wrote,
    /// `aud` among them; `None` for one that does not run for `target`.
    pub(crate) async fn trace_claims(
        &self,
        tx: &dyn TenantTransaction,
        mappers: &[&ProtocolMapper],
        target: TokenTarget,
        subject: &TokenSubject,
    ) -> Result<(MappedToken, Vec<Option<BTreeSet<String>>>), MapperError> {
        let mut token = MappedToken::default();
        let mut written = Vec::with_capacity(mappers.len());
        for mapper in applying(mappers, target) {
            let Some(mapper) = mapper else {
                written.push(None);
                continue;
            };
            let after = self.contribute(tx, mapper, token.clone(), subject).await?;
            written.push(Some(match claim_mapper(&mapper.mapping) {
                Some(built_in) => built_in
                    .map(MappedToken::default(), subject)
                    .written_since(&MappedToken::default()),
                None => after.written_since(&token),
            }));
            token = after;
        }
        Ok((token, written))
    }

    /// `token` with what `mapper` adds to it.
    async fn contribute(
        &self,
        tx: &dyn TenantTransaction,
        mapper: &ProtocolMapper,
        token: MappedToken,
        subject: &TokenSubject,
    ) -> Result<MappedToken, MapperError> {
        match &mapper.mapping {
            Mapping::Custom(custom) => match self
                .custom(tx, subject.user.realm_context(), &custom.provider)
                .await
                .map_err(|error| error.of(&custom.provider))?
            {
                Some(implementation) => implementation
                    .map(&custom.config, token, subject)
                    .await
                    .map_err(|error| error.of(&custom.provider)),
                None => Ok(token),
            },
            mapping => Ok(match claim_mapper(mapping) {
                Some(implementation) => implementation.map(token, subject),
                None => token,
            }),
        }
    }
}

/// Each of `mappers`, in its place, when it runs for `target`.
fn applying<'a>(
    mappers: &[&'a ProtocolMapper],
    target: TokenTarget,
) -> Vec<Option<&'a ProtocolMapper>> {
    let role_claims = RoleClaims::of(mappers.iter().copied());
    mappers
        .iter()
        .map(|mapper| {
            Some(*mapper).filter(|mapper| {
                mapper.applies_to(target) && !role_claims.forged_by(&mapper.mapping)
            })
        })
        .collect()
}

fn claim_mapper(mapping: &Mapping) -> Option<&dyn ClaimMapper> {
    match mapping {
        Mapping::Subject => Some(&SubjectMapper),
        Mapping::AuthTime => Some(&AuthTimeMapper),
        Mapping::FullName => Some(&FullNameMapper),
        Mapping::Address => Some(&AddressMapper),
        Mapping::AudienceResolve => Some(&AudienceResolveMapper),
        Mapping::AllowedWebOrigins => Some(&AllowedWebOriginsMapper),
        Mapping::Acr => Some(&AcrMapper),
        Mapping::Amr => Some(&AmrMapper),
        Mapping::User(mapper) => Some(mapper),
        Mapping::SessionNote(mapper) => Some(mapper),
        Mapping::Hardcoded(mapper) => Some(mapper),
        Mapping::RealmRoles(mapper) => Some(mapper),
        Mapping::ClientRoles(mapper) => Some(mapper),
        Mapping::Groups(mapper) => Some(mapper),
        Mapping::Audience(mapper) => Some(mapper),
        Mapping::Organizations(mapper) => Some(mapper),
        Mapping::HardcodedRole(_)
        | Mapping::RoleRename(_)
        | Mapping::Custom(_)
        | Mapping::SamlAttribute(_) => None,
    }
}

/// What a SAML attribute reads of the subject that is loaded only on demand.
fn saml_needs(mapping: &SamlAttributeMapping) -> BTreeSet<SubjectData> {
    match mapping.value {
        SamlValue::Groups { .. } => BTreeSet::from([SubjectData::Groups]),
        SamlValue::Organizations => BTreeSet::from([SubjectData::Organizations]),
        SamlValue::User { .. }
        | SamlValue::Roles
        | SamlValue::Hardcoded { .. }
        | SamlValue::SessionNote { .. } => BTreeSet::new(),
    }
}

fn role_mapper(mapping: &Mapping) -> Option<&dyn RoleMapper> {
    match mapping {
        Mapping::HardcodedRole(mapper) => Some(mapper),
        Mapping::RoleRename(mapper) => Some(mapper),
        _ => None,
    }
}

impl fmt::Debug for MapperRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MapperRegistry")
            .field("custom", &self.custom.keys().collect::<Vec<_>>())
            .field("realms", &self.realms.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{
        Claim, ClaimPath, ClaimType, Client, ClientId, ClientIdentifier, CustomMapping,
        GroupsClaim, HardcodedClaim, OrganizationDetail, OrganizationFormat, OrganizationsClaim,
        RealmId, RealmRolesClaim, Tenant, TenantId, Timestamp, User, UserId, Username,
    };
    use kc_storage::Store;
    use kc_storage_memory::MemoryStore;
    use serde_json::Value;

    use super::*;

    const GROUPS: &str = "groups";
    const ORGANIZATION: &str = "organization";
    const TEAMS: &str = "teams";
    const UNKNOWN: &str = "unknown";
    const TEAM: &str = "team";
    const RED: &str = "red";
    const BROKEN: &str = "broken";

    /// Reads the user's realm groups.
    struct Teams;

    #[async_trait]
    impl CustomMapper for Teams {
        async fn map(
            &self,
            _: &StringMap,
            token: MappedToken,
            _: &TokenSubject,
        ) -> Result<MappedToken, MapperError> {
            Ok(token)
        }

        fn needs(&self, _: &StringMap) -> BTreeSet<SubjectData> {
            BTreeSet::from([SubjectData::Groups])
        }
    }

    /// Adds `team` to whatever the mappers before it wrote.
    struct Team;

    #[async_trait]
    impl CustomMapper for Team {
        async fn map(
            &self,
            config: &StringMap,
            token: MappedToken,
            _: &TokenSubject,
        ) -> Result<MappedToken, MapperError> {
            let team = config.get(TEAM).cloned().unwrap_or_default();
            Ok(token.with_claim(&claim(TEAM), Value::String(team), false))
        }
    }

    /// Fails every token.
    struct Broken;

    #[async_trait]
    impl CustomMapper for Broken {
        async fn map(
            &self,
            _: &StringMap,
            _: MappedToken,
            _: &TokenSubject,
        ) -> Result<MappedToken, MapperError> {
            Err(MapperError::new(BROKEN))
        }
    }

    fn mapper(mapping: Mapping) -> ProtocolMapper {
        ProtocolMapper::new(mapping, [TokenTarget::AccessToken])
    }

    fn custom(provider: &str) -> ProtocolMapper {
        mapper(Mapping::Custom(CustomMapping {
            provider: provider.parse().unwrap(),
            config: StringMap::new(),
        }))
    }

    fn claim(path: &str) -> ClaimPath {
        path.parse().unwrap()
    }

    /// A transaction of a new tenant, and a realm of it.
    async fn tenant() -> (Box<dyn TenantTransaction>, RealmContext) {
        let store = MemoryStore::new();
        let system = store.begin_system().await.unwrap();
        let tenant = system
            .tenants()
            .create(Tenant::new(
                TenantId::generate(),
                "acme".parse().unwrap(),
                Timestamp::now(),
            ))
            .await
            .unwrap();
        system.commit().await.unwrap();
        let tx = store.begin(tenant.context()).await.unwrap();
        (tx, tenant.context().realm(RealmId::generate()))
    }

    fn subject(realm: RealmContext) -> TokenSubject {
        TokenSubject {
            user: User::new(
                UserId::generate(),
                realm,
                Username::parse("alice").unwrap(),
                Timestamp::now(),
            ),
            session: None,
            client: Client::new(
                ClientId::generate(),
                realm,
                ClientIdentifier::parse("web").unwrap(),
            ),
            roles: Vec::new(),
            groups: Vec::new(),
            organizations: Vec::new(),
            audiences: BTreeMap::new(),
            acr: None,
        }
    }

    const TIER: &str = "tier";
    const GOLD: &str = "gold";
    const FORGED_ROLES: [&str; 3] = [
        "realm_access.roles",
        "resource_access.account.roles",
        "roles",
    ];

    #[tokio::test]
    async fn only_mappings_of_roles_write_into_role_claims() {
        let hardcoded = |path: &str| {
            mapper(Mapping::Hardcoded(HardcodedClaim {
                value: GOLD.to_owned(),
                claim: Claim::new(claim(path), ClaimType::String),
            }))
        };
        let roles = mapper(Mapping::RealmRoles(RealmRolesClaim {
            claim: claim("roles"),
            prefix: None,
        }));
        let forged = FORGED_ROLES.map(hardcoded);
        let harmless = hardcoded(TIER);
        let (tx, realm) = tenant().await;
        let token = MapperRegistry::default()
            .map_claims(
                tx.as_ref(),
                forged.iter().chain([&roles, &harmless]),
                TokenTarget::AccessToken,
                &subject(realm),
            )
            .await
            .unwrap();
        assert_eq!(
            token.claims().keys().collect::<Vec<_>>(),
            [TIER],
            "{:?}",
            token.claims()
        );
    }

    #[tokio::test]
    async fn custom_mappers_add_to_the_token_and_their_failures_name_them() {
        let registry = MapperRegistry::default()
            .with_custom(TEAM.parse().unwrap(), Arc::new(Team))
            .with_custom(BROKEN.parse().unwrap(), Arc::new(Broken));
        let team = mapper(Mapping::Custom(CustomMapping {
            provider: TEAM.parse().unwrap(),
            config: StringMap::from([(TEAM.to_owned(), RED.to_owned())]),
        }));
        let (tx, realm) = tenant().await;
        let subject = subject(realm);

        let token = registry
            .map_claims(
                tx.as_ref(),
                [&mapper(Mapping::Subject), &team],
                TokenTarget::AccessToken,
                &subject,
            )
            .await
            .unwrap();
        assert_eq!(token.claims().get(TEAM), Some(&Value::from(RED)));
        assert!(
            token.claims().contains_key("sub"),
            "built-in mappers still run"
        );

        let unknown = registry
            .map_claims(
                tx.as_ref(),
                [&custom(UNKNOWN)],
                TokenTarget::AccessToken,
                &subject,
            )
            .await
            .unwrap();
        assert!(unknown.claims().is_empty(), "unknown providers add nothing");

        let failed = registry
            .map_claims(
                tx.as_ref(),
                [&team, &custom(BROKEN)],
                TokenTarget::AccessToken,
                &subject,
            )
            .await
            .unwrap_err();
        assert_eq!(failed.provider().map(ProviderId::as_str), Some(BROKEN));
        assert!(failed.to_string().contains(BROKEN), "{failed}");
    }

    /// What `realm` installed: `team` and `teams`, and `broken`, which cannot be resolved.
    struct Installed {
        realm: RealmContext,
    }

    #[async_trait]
    impl RealmMappers for Installed {
        async fn mapper(
            &self,
            _: &dyn TenantTransaction,
            realm: RealmContext,
            name: &ProviderId,
        ) -> Result<Option<Arc<dyn CustomMapper>>, MapperError> {
            match name.as_str() {
                _ if realm != self.realm => Ok(None),
                TEAM | TEAMS => Ok(Some(Arc::new(Team))),
                BROKEN => Err(MapperError::new(BROKEN)),
                _ => Ok(None),
            }
        }
    }

    #[tokio::test]
    async fn realms_run_the_mappers_they_install_but_never_instead_of_the_server_s() {
        let (tx, realm) = tenant().await;
        let registry = MapperRegistry::default()
            .with_custom(TEAMS.parse().unwrap(), Arc::new(Teams))
            .with_realms(Arc::new(Installed { realm }));
        let configured = |provider: &str| {
            mapper(Mapping::Custom(CustomMapping {
                provider: provider.parse().unwrap(),
                config: StringMap::from([(TEAM.to_owned(), RED.to_owned())]),
            }))
        };
        let map = |mapper: ProtocolMapper, subject: TokenSubject| {
            let (registry, tx) = (&registry, tx.as_ref());
            async move {
                registry
                    .map_claims(tx, [&mapper], TokenTarget::AccessToken, &subject)
                    .await
            }
        };

        let installed = map(configured(TEAM), subject(realm)).await.unwrap();
        assert_eq!(installed.claims().get(TEAM), Some(&Value::from(RED)));
        let elsewhere = realm.tenant().realm(RealmId::generate());
        let other_realm = map(configured(TEAM), subject(elsewhere)).await.unwrap();
        assert!(other_realm.claims().is_empty(), "another realm's mapper");
        let server = map(configured(TEAMS), subject(realm)).await.unwrap();
        assert!(server.claims().is_empty(), "the server's mapper runs");
        let unknown = map(configured(UNKNOWN), subject(realm)).await.unwrap();
        assert!(unknown.claims().is_empty());
        let failed = map(configured(BROKEN), subject(realm)).await.unwrap_err();
        assert_eq!(failed.provider().map(ProviderId::as_str), Some(BROKEN));
    }

    #[test]
    fn the_subject_holds_what_built_in_and_custom_mappers_read() {
        let registry =
            MapperRegistry::default().with_custom(TEAMS.parse().unwrap(), Arc::new(Teams));
        let groups = mapper(Mapping::Groups(GroupsClaim {
            claim: claim(GROUPS),
            full_path: true,
        }));
        let organizations = |format| {
            mapper(Mapping::Organizations(OrganizationsClaim {
                claim: claim(ORGANIZATION),
                format,
            }))
        };
        let aliases = organizations(OrganizationFormat::Aliases);
        let with_groups = organizations(OrganizationFormat::Detailed {
            details: BTreeSet::from([OrganizationDetail::Groups]),
        });

        assert_eq!(
            registry.needs([&groups]),
            BTreeSet::from([SubjectData::Groups])
        );
        assert_eq!(
            registry.needs([&aliases]),
            BTreeSet::from([SubjectData::Organizations])
        );
        assert_eq!(
            registry.needs([&with_groups]),
            BTreeSet::from([SubjectData::Organizations, SubjectData::OrganizationGroups])
        );
        assert_eq!(
            registry.needs([&custom(TEAMS)]),
            BTreeSet::from([SubjectData::Groups])
        );
        assert_eq!(registry.needs([&custom(UNKNOWN)]), BTreeSet::new());
        assert_eq!(registry.needs([&mapper(Mapping::Subject)]), BTreeSet::new());
    }

    #[test]
    fn saml_attributes_read_the_subject_but_add_no_claims() {
        use kc_model::{SamlAttribute, SamlAttributeMapping, SamlValue};

        let registry = MapperRegistry::default();
        let saml = |value| {
            ProtocolMapper::new(
                Mapping::SamlAttribute(SamlAttributeMapping {
                    value,
                    attribute: SamlAttribute {
                        name: GROUPS.to_owned(),
                        friendly_name: None,
                        name_format: kc_model::AttributeNameFormat::Basic,
                        values: kc_model::AttributeValues::OneAttribute,
                    },
                }),
                [TokenTarget::SamlAssertion],
            )
        };
        let groups = saml(SamlValue::Groups { full_path: false });
        let organizations = saml(SamlValue::Organizations);
        let roles = saml(SamlValue::Roles);
        assert_eq!(
            registry.needs([&groups, &organizations, &roles]),
            BTreeSet::from([SubjectData::Groups, SubjectData::Organizations])
        );
        assert!(
            Mapping::Groups(GroupsClaim {
                claim: claim(GROUPS),
                full_path: false,
            })
            .fits(TokenTarget::AccessToken)
        );
        assert!(!groups.mapping.fits(TokenTarget::AccessToken));
        assert!(groups.mapping.fits(TokenTarget::SamlAssertion));
        assert!(
            !Mapping::Groups(GroupsClaim {
                claim: claim(GROUPS),
                full_path: false,
            })
            .fits(TokenTarget::SamlAssertion)
        );
    }
}

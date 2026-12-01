use std::collections::BTreeSet;
use std::num::NonZeroU32;

use kc_model::realm::{
    AllowedScopes, HostCheck, RegistrationPolicies, RegistrationPolicy, TrustedHost, TrustedHosts,
};
use kc_model::validation::{Refused, Validated, validated};
use kc_model::{
    EntityKind, FieldPath, Invalid, Realm, RealmContext, RegistrationAuth, ScopeName, Timestamp,
};
use kc_storage::TenantTransaction;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::SettingsGroup;
use crate::admin_scope::admin_api_scope;
use crate::auth::AdminActor;
use crate::error::AdminError;
use crate::escalation::only_realm_admins;
use crate::vocabulary::{field, settings};

/// What dynamic client registration (RFC 7591, RFC 7592) allows: the policies of requests
/// without a token, and of requests with an initial access token. A registered client is
/// managed under the policies it was registered with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ClientRegistrationRepresentation {
    pub anonymous: Vec<RegistrationPolicyRepresentation>,
    pub authenticated: Vec<RegistrationPolicyRepresentation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RegistrationPolicyRepresentation {
    /// Requests come from trusted hosts (`sender`), and clients register URLs of trusted hosts
    /// (`client_uris`). Hosts are addresses, names, or `*.example.com` for a domain and its
    /// subdomains; senders are trusted by address or by a name resolving to it.
    #[serde(rename_all = "camelCase")]
    TrustedHosts {
        #[serde(default)]
        hosts: BTreeSet<String>,
        checks: BTreeSet<HostCheck>,
    },
    /// New clients ask users for consent.
    ConsentRequired,
    /// New clients carry only the roles of their scope mappings.
    FullScopeDisabled,
    /// New clients start disabled.
    ClientDisabled,
    /// Registrations are refused once the realm holds `limit` clients.
    MaxClients { limit: u32 },
    /// New clients may only use these client scopes, and with `realmDefaults` the realm's
    /// default and optional ones.
    #[serde(rename_all = "camelCase")]
    AllowedScopes {
        #[serde(default)]
        scopes: BTreeSet<ScopeName>,
        realm_defaults: bool,
    },
}

impl Default for ClientRegistrationRepresentation {
    fn default() -> Self {
        Self::from(&RegistrationPolicies::default())
    }
}

impl From<&RegistrationPolicies> for ClientRegistrationRepresentation {
    fn from(policies: &RegistrationPolicies) -> Self {
        let represented =
            |policies: &[RegistrationPolicy]| policies.iter().map(Into::into).collect();
        Self {
            anonymous: represented(&policies.anonymous),
            authenticated: represented(&policies.authenticated),
        }
    }
}

impl From<&RegistrationPolicy> for RegistrationPolicyRepresentation {
    fn from(policy: &RegistrationPolicy) -> Self {
        match policy {
            RegistrationPolicy::TrustedHosts(trusted) => Self::TrustedHosts {
                hosts: trusted.hosts.iter().map(ToString::to_string).collect(),
                checks: trusted.checks.clone(),
            },
            RegistrationPolicy::ConsentRequired => Self::ConsentRequired,
            RegistrationPolicy::FullScopeDisabled => Self::FullScopeDisabled,
            RegistrationPolicy::ClientDisabled => Self::ClientDisabled,
            RegistrationPolicy::MaxClients { limit } => Self::MaxClients { limit: limit.get() },
            RegistrationPolicy::AllowedScopes(allowed) => Self::AllowedScopes {
                scopes: allowed.scopes.clone(),
                realm_defaults: allowed.realm_defaults,
            },
        }
    }
}

impl RegistrationPolicyRepresentation {
    /// The policy, or what is refused at `at`.
    fn policy(self, at: &FieldPath) -> Result<RegistrationPolicy, Vec<Refused>> {
        match self {
            Self::TrustedHosts { hosts, checks } => {
                let (parsed, refused): (Vec<_>, Vec<_>) = hosts
                    .iter()
                    .map(|host| {
                        TrustedHost::parse(host)
                            .map_err(|err| Refused::new(at.at(field::HOSTS).at(host.as_str()), err))
                    })
                    .partition(Result::is_ok);
                if refused.is_empty() {
                    Ok(RegistrationPolicy::TrustedHosts(TrustedHosts {
                        hosts: parsed.into_iter().flatten().collect(),
                        checks,
                    }))
                } else {
                    Err(refused.into_iter().filter_map(Result::err).collect())
                }
            }
            Self::ConsentRequired => Ok(RegistrationPolicy::ConsentRequired),
            Self::FullScopeDisabled => Ok(RegistrationPolicy::FullScopeDisabled),
            Self::ClientDisabled => Ok(RegistrationPolicy::ClientDisabled),
            Self::MaxClients { limit } => NonZeroU32::new(limit)
                .map(|limit| RegistrationPolicy::MaxClients { limit })
                .ok_or_else(|| vec![Refused::new(at.at(field::LIMIT), Invalid::NotPositive)]),
            Self::AllowedScopes {
                scopes,
                realm_defaults,
            } => Ok(RegistrationPolicy::AllowedScopes(AllowedScopes {
                scopes,
                realm_defaults,
            })),
        }
    }

    fn scopes(&self) -> impl Iterator<Item = &ScopeName> {
        match self {
            Self::AllowedScopes { scopes, .. } => Some(scopes.iter()),
            _ => None,
        }
        .into_iter()
        .flatten()
    }
}

impl ClientRegistrationRepresentation {
    fn sets(&self) -> [(RegistrationAuth, &Vec<RegistrationPolicyRepresentation>); 2] {
        [
            (RegistrationAuth::Anonymous, &self.anonymous),
            (RegistrationAuth::Authenticated, &self.authenticated),
        ]
    }
}

fn set_field(auth: RegistrationAuth) -> &'static str {
    match auth {
        RegistrationAuth::Anonymous => field::ANONYMOUS,
        RegistrationAuth::Authenticated => field::AUTHENTICATED,
    }
}

/// The policies of one set, or every refusal among them.
fn policies(
    auth: RegistrationAuth,
    represented: Vec<RegistrationPolicyRepresentation>,
) -> (Vec<RegistrationPolicy>, Vec<Refused>) {
    let set = FieldPath::member(set_field(auth));
    represented
        .into_iter()
        .enumerate()
        .map(|(index, policy)| policy.policy(&set.index(index)))
        .fold(
            (Vec::new(), Vec::new()),
            |(policies, refused), result| match result {
                Ok(policy) => ([policies, vec![policy]].concat(), refused),
                Err(more) => (policies, [refused, more].concat()),
            },
        )
}

impl SettingsGroup for ClientRegistrationRepresentation {
    const SEGMENT: &'static str = settings::CLIENT_REGISTRATION;

    fn read(realm: &Realm) -> Self {
        (&realm.client_registration).into()
    }

    /// Hosts must parse and limits be positive.
    fn apply(self, realm: Realm) -> Validated<Realm> {
        let (anonymous, anonymous_refused) = policies(RegistrationAuth::Anonymous, self.anonymous);
        let (authenticated, authenticated_refused) =
            policies(RegistrationAuth::Authenticated, self.authenticated);
        validated(
            Realm {
                client_registration: RegistrationPolicies {
                    anonymous,
                    authenticated,
                },
                ..realm
            },
            [anonymous_refused, authenticated_refused].concat(),
        )
    }

    /// Allowed client scopes must be client scopes of the realm; only realm admins allow the
    /// admin API scope.
    async fn verify(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        actor: &AdminActor,
        _: Timestamp,
    ) -> Result<(), AdminError> {
        let scopes = tx.client_scopes().list(realm).await?;
        let admin_api = admin_api_scope(realm.realm_id());
        let allowed = || {
            self.sets().into_iter().flat_map(|(auth, set)| {
                set.iter().enumerate().flat_map(move |(index, policy)| {
                    policy.scopes().map(move |scope| (auth, index, scope))
                })
            })
        };
        if scopes
            .iter()
            .filter(|scope| scope.id == admin_api)
            .any(|scope| allowed().any(|(_, _, name)| *name == scope.name))
        {
            only_realm_admins(actor, realm)?;
        }
        let held: BTreeSet<&ScopeName> = scopes.iter().map(|scope| &scope.name).collect();
        let refused: Vec<Refused> = allowed()
            .filter(|(_, _, scope)| !held.contains(scope))
            .map(|(auth, index, scope)| {
                Refused::new(
                    FieldPath::member(set_field(auth))
                        .index(index)
                        .at(field::SCOPES)
                        .at(scope.as_str()),
                    Invalid::Unknown {
                        kind: EntityKind::ClientScope,
                    },
                )
            })
            .collect();
        Ok(validated((), refused)?)
    }
}

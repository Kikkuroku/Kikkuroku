//! Delegation (RFC 8693 section 4.4): a user lets another user, or a client's service account,
//! act for them through token exchange. The login asks for it with a delegation scope, and the
//! user's tokens then name the delegate in `may_act`.

use std::str::FromStr;

use kc_core::{StoredFacts, may_delegate};
use kc_model::{
    Client, ClientIdentifier, RealmScoped, ScopeParameter, StringMap, Timestamp, User, UserId,
    Username,
};
use kc_storage::TenantTransaction;

use crate::error::{OAuthResult, Reason};
use crate::scope::{GrantedScopes, ScopeRequest};
use crate::token::MayAct;
use crate::vocabulary::note;

/// Who a login asks to let act for its user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DelegateRequest {
    /// `delegation:user:<username>`.
    User(String),
    /// `delegation:client:<client id>`.
    Client(String),
}

impl DelegateRequest {
    /// What `request` asks of the granted delegation scopes; `None` when none was granted.
    /// Exactly one delegate may be named, and only by a client that asks for consent.
    pub fn of(
        client: &Client,
        scopes: &GrantedScopes,
        request: &ScopeRequest,
    ) -> OAuthResult<Option<Self>> {
        let named: Vec<Self> = scopes
            .scopes()
            .iter()
            .filter(|scope| scope.parameter.delegates())
            .flat_map(|scope| {
                request
                    .arguments(scope)
                    .map(move |argument| match scope.parameter {
                        ScopeParameter::ClientDelegation => Self::Client(argument.to_owned()),
                        _ => Self::User(argument.to_owned()),
                    })
            })
            .collect();
        let granted = scopes
            .scopes()
            .iter()
            .any(|scope| scope.parameter.delegates());
        match (granted, client.consent_required, named.as_slice()) {
            (false, _, _) => Ok(None),
            (true, false, _) => Err(Reason::DelegationWithoutConsent.into()),
            (true, true, [one]) => Ok(Some(one.clone())),
            (true, true, _) => Err(Reason::InvalidDelegation.into()),
        }
    }

    /// The delegate this request names for `user`: an enabled user other than them that is no
    /// service account, or the enabled service account of an enabled client. The realm's
    /// admin permissions have to let the delegate act for `user`.
    pub async fn resolve(
        &self,
        tx: &dyn TenantTransaction,
        client: &Client,
        user: &User,
        now: Timestamp,
    ) -> OAuthResult<Delegate> {
        let realm = client.realm_context();
        let (delegate, through) = match self {
            Self::User(username) => {
                let found = match Username::parse(username) {
                    Ok(username) => tx.users().get_by_username(realm, &username).await?,
                    Err(_) => None,
                };
                let delegate = found
                    .filter(|found| found.enabled && !found.is_service_account())
                    .filter(|found| found.id != user.id)
                    .ok_or(Reason::DelegateRefused)?;
                (delegate, None)
            }
            Self::Client(client_id) => {
                let found = match ClientIdentifier::parse(client_id) {
                    Ok(client_id) => tx.clients().get_by_client_id(realm, &client_id).await?,
                    Err(_) => None,
                };
                let acting = found
                    .filter(|found| found.enabled)
                    .ok_or(Reason::DelegateRefused)?;
                let account = tx
                    .users()
                    .get_service_account(realm, acting.id)
                    .await?
                    .filter(|account| account.enabled)
                    .ok_or(Reason::DelegateRefused)?;
                (account, Some(acting))
            }
        };
        let permitted = may_delegate(
            &StoredFacts(tx),
            realm,
            delegate.id,
            through.as_ref().map(|acting| acting.id),
            user.id,
            now,
        )
        .await?;
        if permitted {
            Ok(Delegate {
                user: delegate.id,
                client: through.map(|acting| acting.client_id),
            })
        } else {
            Err(Reason::DelegateRefused.into())
        }
    }
}

/// Who may act for a user, as a login settled it: a user, or a client's service account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegate {
    pub user: UserId,
    /// The client whose service account `user` is.
    pub client: Option<ClientIdentifier>,
}

impl Delegate {
    /// The delegate a client session's `notes` keep.
    pub fn of(notes: &StringMap) -> Option<Self> {
        let user = notes
            .get(note::DELEGATE)
            .and_then(|id| UserId::from_str(id).ok())?;
        Some(Self {
            user,
            client: notes
                .get(note::DELEGATE_CLIENT)
                .and_then(|client_id| ClientIdentifier::parse(client_id).ok()),
        })
    }

    /// The notes keeping this delegate.
    pub fn notes(&self) -> impl Iterator<Item = (String, String)> {
        [(note::DELEGATE, Some(self.user.to_string()))]
            .into_iter()
            .chain([(
                note::DELEGATE_CLIENT,
                self.client.as_ref().map(ToString::to_string),
            )])
            .filter_map(|(name, value)| value.map(|value| (name.to_owned(), value)))
    }

    pub fn may_act(&self) -> MayAct {
        MayAct {
            sub: self.user,
            client_id: self.client.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{
        ClientId, ClientScope, ClientScopeId, RealmId, ScopeBinding, TenantContext, TenantId,
    };

    use super::*;

    fn scopes() -> Vec<ClientScope> {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let scope = |name: &str, parameter| {
            ClientScope::new(ClientScopeId::generate(), realm, name.parse().unwrap())
                .with_parameter(parameter)
        };
        vec![
            scope("delegation:user", ScopeParameter::UserDelegation),
            scope("delegation:client", ScopeParameter::ClientDelegation),
        ]
    }

    fn client(scopes: &[ClientScope], consent_required: bool) -> Client {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let client = Client {
            consent_required,
            ..Client::new(ClientId::generate(), realm, "portal".parse().unwrap())
        };
        scopes.iter().fold(client, |client, scope| {
            client.with_scope(scope.id, ScopeBinding::Optional)
        })
    }

    fn asked(
        client: &Client,
        scopes: &[ClientScope],
        scope: &str,
    ) -> OAuthResult<Option<DelegateRequest>> {
        let request = ScopeRequest::parse(Some(scope));
        let granted = GrantedScopes::grant(client, scopes.to_vec(), &request)?;
        DelegateRequest::of(client, &granted, &request)
    }

    fn reason(result: OAuthResult<Option<DelegateRequest>>) -> Reason {
        result.unwrap_err().reason().clone()
    }

    #[test]
    fn delegation_scopes_name_one_delegate_for_clients_asking_for_consent() {
        let scopes = scopes();
        let consenting = client(&scopes, true);
        let ask = |scope| asked(&consenting, &scopes, scope);
        assert_eq!(ask("openid").unwrap(), None);
        assert_eq!(
            ask("delegation:user:bob").unwrap(),
            Some(DelegateRequest::User("bob".to_owned()))
        );
        assert_eq!(
            ask("delegation:client:agent").unwrap(),
            Some(DelegateRequest::Client("agent".to_owned()))
        );
        for named in [
            "delegation:user",
            "delegation:user:bob delegation:user:carol",
            "delegation:user:bob delegation:client:agent",
        ] {
            assert_eq!(reason(ask(named)), Reason::InvalidDelegation, "{named}");
        }
        let unconsenting = client(&scopes, false);
        assert_eq!(
            reason(asked(&unconsenting, &scopes, "delegation:user:bob")),
            Reason::DelegationWithoutConsent
        );
    }

    #[test]
    fn delegates_round_trip_through_notes() {
        let delegate = Delegate {
            user: UserId::generate(),
            client: Some("agent".parse().unwrap()),
        };
        let notes: StringMap = delegate.notes().collect();
        assert_eq!(Delegate::of(&notes), Some(delegate.clone()));
        let person = Delegate {
            client: None,
            ..delegate
        };
        let notes: StringMap = person.notes().collect();
        assert_eq!(notes.len(), 1);
        assert_eq!(Delegate::of(&notes), Some(person));
        assert_eq!(Delegate::of(&StringMap::new()), None);
    }
}

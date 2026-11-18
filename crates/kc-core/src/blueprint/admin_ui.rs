use std::collections::BTreeSet;

use kc_model::vocabulary::{admin_ui, scope};
use kc_model::{
    Client, ClientIdentifier, HeadlessLogin, OidcSettings, RealmContext, ScopeBinding, WebOrigin,
};
use url::Url;

use super::management::built_in_client;
use super::scopes::built_in_scope;

const NAME: &str = "Admin UI";
const DESCRIPTION: &str = "Public client browser admin UIs sign in with; the server's \
                           configuration sets where it may send browsers";

/// Where browser admin UIs receive authorization codes and send browsers after signing out:
/// the server's configuration, the same in every admin realm.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdminUi {
    pub redirect_uris: BTreeSet<Url>,
    pub post_logout_redirect_uris: BTreeSet<Url>,
}

impl AdminUi {
    /// The origins of the redirect URIs: where admin UIs run, so where browsers may call the
    /// admin API from.
    #[must_use]
    pub fn origins(&self) -> BTreeSet<WebOrigin> {
        self.redirect_uris
            .iter()
            .filter_map(WebOrigin::of)
            .collect()
    }

    /// The `admin-ui` client of the admin realm `realm`: public, the authorization code grant
    /// with PKCE, also through headless login for the admin UI's own sign-in form; its tokens
    /// are for the admin API and carry all their roles. Without redirect URIs it signs nobody
    /// in.
    #[must_use]
    pub fn client(&self, realm: RealmContext) -> Client {
        let client = Client {
            name: Some(NAME.to_owned()),
            description: Some(DESCRIPTION.to_owned()),
            ..Client::new(
                built_in_client(realm.realm_id(), admin_ui::CLIENT_ID),
                realm,
                ClientIdentifier::from_builtin(admin_ui::CLIENT_ID),
            )
            .with_oidc(OidcSettings {
                headless_login: HeadlessLogin::Enabled,
                ..OidcSettings::default()
            })
            .with_scope(
                built_in_scope(realm.realm_id(), scope::ADMIN_API),
                ScopeBinding::Default,
            )
            .with_full_scope()
        };
        self.configure(client)
    }

    /// `client` with these URIs when it is the `admin-ui` client, else as it is.
    #[must_use]
    pub fn configure(&self, client: Client) -> Client {
        match client.oidc() {
            Some(oidc) if is_admin_ui(&client) => {
                let oidc = OidcSettings {
                    redirect_uris: self.redirect_uris.clone(),
                    post_logout_redirect_uris: self.post_logout_redirect_uris.clone(),
                    ..oidc.clone()
                };
                client.with_oidc(oidc)
            }
            _ => client,
        }
    }
}

/// Whether `client` is the built-in `admin-ui` client, whose URIs the server's configuration
/// sets.
#[must_use]
pub fn is_admin_ui(client: &Client) -> bool {
    client.client_id.as_str() == admin_ui::CLIENT_ID
        && client.id == built_in_client(client.realm_id, admin_ui::CLIENT_ID)
}

#[cfg(test)]
mod tests {
    use kc_model::{ClientAuthentication, GrantType, RealmId, TenantContext, TenantId};

    use super::*;

    fn realm() -> RealmContext {
        TenantContext::new(TenantId::generate()).realm(RealmId::generate())
    }

    fn ui() -> AdminUi {
        AdminUi {
            redirect_uris: BTreeSet::from([
                Url::parse("https://admin.example.com/ds/prod/callback").unwrap(),
                Url::parse("https://admin.example.com/ds/test/callback").unwrap(),
            ]),
            post_logout_redirect_uris: BTreeSet::from([Url::parse(
                "https://admin.example.com/ds/prod/",
            )
            .unwrap()]),
        }
    }

    #[test]
    fn the_admin_ui_client_signs_in_through_its_configured_uris() {
        let client = ui().client(realm());
        let oidc = client.oidc().unwrap();
        assert_eq!(client.client_id.as_str(), admin_ui::CLIENT_ID);
        assert_eq!(client.authentication, ClientAuthentication::None);
        assert!(oidc.grant_types.contains(&GrantType::AuthorizationCode));
        assert!(oidc.require_pkce);
        assert_eq!(oidc.headless_login, HeadlessLogin::Enabled);
        assert_eq!(oidc.redirect_uris, ui().redirect_uris);
        assert_eq!(
            oidc.post_logout_redirect_uris,
            ui().post_logout_redirect_uris
        );
        assert_eq!(
            client
                .client_scopes
                .get(&built_in_scope(client.realm_id, scope::ADMIN_API)),
            Some(&ScopeBinding::Default)
        );
        assert_eq!(
            ui().origins(),
            BTreeSet::from([WebOrigin::parse("https://admin.example.com").unwrap()])
        );
    }

    #[test]
    fn configuring_changes_only_the_admin_ui_clients_uris() {
        let realm = realm();
        let unconfigured = AdminUi::default().client(realm);
        assert!(unconfigured.oidc().unwrap().redirect_uris.is_empty());
        assert_eq!(ui().configure(unconfigured), ui().client(realm));
        let other = Client::new(
            kc_model::ClientId::generate(),
            realm,
            ClientIdentifier::from_builtin(admin_ui::CLIENT_ID),
        );
        assert_eq!(ui().configure(other.clone()), other);
    }
}

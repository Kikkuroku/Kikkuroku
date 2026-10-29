use std::collections::BTreeMap;
use std::time::Duration;

use kc_model::realm::RealmDefaults;
use kc_model::vocabulary::scope::{EMAIL, PROFILE};
use kc_model::{
    AssertionCipher, AssertionEncryption, Client, ClientAuthentication, ClientId,
    ClientRegistration, ClientScopeId, ClientSecret, IdpInitiatedSso, MapperContainer, Mapping,
    NameIdFormat, NameIdPolicy, ProtocolMapper, Realm, RegistrationAuth, RequestSigning, Role,
    RoleId, SamlEndpoints, SamlSettings, ScopeBinding, ScopeParameter, SecretHash, SignedParts,
    StoredSecret, TokenTarget, UserConsent, UserOrigin, X509Certificate,
};
use url::Url;

use super::{Fixture, assert_kind, at, parse};
use crate::{ClientQuery, ErrorKind, Page, Store};

pub async fn clients(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let clients = tx.clients();

    let web = clients
        .create(f.client("web-app").with_mapper(
            parse("email"),
            ProtocolMapper::new(Mapping::Subject, [TokenTarget::AccessToken]),
        ))
        .await
        .unwrap();
    clients.create(f.client("backend")).await.unwrap();
    assert_kind(
        clients.create(f.client("web-app")).await,
        ErrorKind::Duplicate,
    );
    assert_eq!(
        clients
            .get_by_client_id(f.realm, &parse("web-app"))
            .await
            .unwrap(),
        Some(web.clone())
    );
    assert_eq!(clients.count(f.realm).await.unwrap(), 2);
    let query = ClientQuery {
        client_id: Some("APP".into()),
        ..ClientQuery::default()
    };
    let found: Vec<String> = clients
        .search(f.realm, &query, Page::ALL)
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.client_id.into())
        .collect();
    assert_eq!(found, ["web-app"]);
    assert_kind(
        clients
            .update(web.with_scope(ClientScopeId::generate(), ScopeBinding::Default))
            .await,
        ErrorKind::InvalidReference,
    );

    let provider = clients
        .create(
            f.client("https://sp.example/metadata")
                .with_saml(SamlSettings {
                    logout: SamlEndpoints {
                        post: None,
                        redirect: Some(Url::parse("https://sp.example/slo").unwrap()),
                    },
                    name_id: NameIdPolicy::Forced {
                        format: NameIdFormat::Persistent,
                    },
                    signed: SignedParts::ResponseAndAssertions,
                    requests: RequestSigning::Required {
                        certificates: vec![X509Certificate::new("MIIB")],
                    },
                    encryption: AssertionEncryption::Enabled {
                        certificate: X509Certificate::new("MIIC"),
                        method: AssertionCipher::Aes128Gcm,
                    },
                    idp_initiated: IdpInitiatedSso::Enabled {
                        name: parse("portal"),
                        relay_state: Some("/home".to_owned()),
                    },
                    assertion_lifespan: Some(Duration::from_secs(120)),
                    ..SamlSettings::new(Url::parse("https://sp.example/acs").unwrap())
                }),
        )
        .await
        .unwrap();
    assert_eq!(
        clients.get(f.realm, provider.id).await.unwrap().as_ref(),
        Some(&provider)
    );
    let initiated = |name: &str| ClientQuery {
        idp_initiated: Some(parse(name)),
        ..ClientQuery::default()
    };
    for (name, expected) in [("portal", vec![provider.id]), ("other", Vec::new())] {
        let found: Vec<ClientId> = clients
            .search(f.realm, &initiated(name), Page::ALL)
            .await
            .unwrap()
            .into_iter()
            .map(|client| client.id)
            .collect();
        assert_eq!(found, expected, "{name}");
    }
    assert!(clients.delete(f.realm, provider.id).await.unwrap());

    let secret = StoredSecret {
        hash: SecretHash::from_phc("$sha256$c2VjcmV0").unwrap(),
        expires_at: None,
    };
    let service = clients
        .create(Client {
            registration: Some(ClientRegistration {
                token: SecretHash::from_phc("$sha256$dG9rZW4").unwrap(),
                auth: RegistrationAuth::Anonymous,
            }),
            ..f.client("service")
                .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
                    secret,
                )))
        })
        .await
        .unwrap();
    assert_eq!(
        clients.get(f.realm, service.id).await.unwrap().as_ref(),
        Some(&service)
    );
    let reader = tx
        .roles()
        .create(Role::client_role(
            RoleId::generate(),
            f.realm,
            service.id,
            parse("reader"),
        ))
        .await
        .unwrap();
    let account = tx
        .users()
        .create(
            f.user("service-account-service")
                .with_origin(UserOrigin::ServiceAccount(service.id)),
        )
        .await
        .unwrap();
    assert_kind(
        tx.users()
            .create(
                f.user("service-account-2")
                    .with_origin(UserOrigin::ServiceAccount(service.id)),
            )
            .await,
        ErrorKind::Duplicate,
    );
    let alice = tx.users().create(f.user("alice")).await.unwrap();
    tx.users()
        .grant_role(f.realm, alice.id, reader.id)
        .await
        .unwrap();
    tx.user_consents()
        .create(UserConsent::new(f.realm, alice.id, service.id, at()))
        .await
        .unwrap();
    let service_account = tx
        .users()
        .get_service_account(f.realm, service.id)
        .await
        .unwrap();
    assert_eq!(service_account.map(|u| u.id), Some(account.id));

    assert!(clients.delete(f.realm, service.id).await.unwrap());
    assert!(tx.roles().get(f.realm, reader.id).await.unwrap().is_none());
    assert!(tx.users().get(f.realm, account.id).await.unwrap().is_none());
    assert!(
        tx.users()
            .role_mappings(f.realm, alice.id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        tx.user_consents()
            .get(f.realm, alice.id, service.id)
            .await
            .unwrap()
            .is_none()
    );
}

pub async fn client_scopes(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let scopes = tx.client_scopes();

    let profile = scopes.create(f.scope(PROFILE)).await.unwrap();
    let email = scopes.create(f.scope(EMAIL)).await.unwrap();
    assert_kind(scopes.create(f.scope(EMAIL)).await, ErrorKind::Duplicate);
    let names: Vec<String> = scopes
        .list(f.realm)
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.name.into())
        .collect();
    assert_eq!(names, [EMAIL, PROFILE]);
    let organization = scopes
        .create(
            f.scope("organization")
                .with_parameter(ScopeParameter::Organization),
        )
        .await
        .unwrap();
    assert_eq!(
        scopes.get(f.realm, organization.id).await.unwrap(),
        Some(organization.clone())
    );
    assert_eq!(email.parameter, ScopeParameter::None);
    assert_eq!(
        scopes
            .get_by_name(f.realm, &parse(EMAIL))
            .await
            .unwrap()
            .map(|s| s.id),
        Some(email.id)
    );

    let client = tx
        .clients()
        .create(
            f.client("app")
                .with_scope(profile.id, ScopeBinding::Default)
                .with_scope(email.id, ScopeBinding::Optional),
        )
        .await
        .unwrap();
    let realm = tx.realms().get(f.realm).await.unwrap().unwrap();
    tx.realms()
        .update(Realm {
            defaults: RealmDefaults {
                client_scopes: BTreeMap::from([(profile.id, ScopeBinding::Default)]),
                ..RealmDefaults::default()
            },
            ..realm
        })
        .await
        .unwrap();
    let user = tx.users().create(f.user("alice")).await.unwrap();
    tx.user_consents()
        .create(UserConsent::new(f.realm, user.id, client.id, at()).granting([profile.id], at()))
        .await
        .unwrap();

    assert!(scopes.delete(f.realm, profile.id).await.unwrap());
    let client = tx.clients().get(f.realm, client.id).await.unwrap().unwrap();
    assert_eq!(client.scopes_bound_as(ScopeBinding::Default).count(), 0);
    assert_eq!(
        client
            .scopes_bound_as(ScopeBinding::Optional)
            .collect::<Vec<_>>(),
        [email.id]
    );
    let realm = tx.realms().get(f.realm).await.unwrap().unwrap();
    assert!(realm.defaults.client_scopes.is_empty());
    let consent = tx
        .user_consents()
        .get(f.realm, user.id, client.id)
        .await
        .unwrap()
        .unwrap();
    assert!(consent.scopes.is_empty());
}

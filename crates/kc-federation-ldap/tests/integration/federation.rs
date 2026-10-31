use kc_federation::{FederationErrorKind, Lookup, UserFederation};
use kc_federation_ldap::LdapUserFederation;
use kc_model::vocabulary::component;
use kc_model::{
    Component, ComponentId, CustomComponent, LdapAttribute, LdapConnection, LdapDn, LdapFederation,
    LdapScope, LdapUrl, LdapUsers, RealmId, TenantContext, TenantId,
};

use crate::common::{PEOPLE, PERSON_CLASS, Server, email, person, server};

const CLOSED: &str = "ldap://127.0.0.1:1";

fn attribute(name: &str) -> LdapAttribute {
    LdapAttribute::parse(name).unwrap()
}

fn settings(server: &Server) -> LdapFederation {
    LdapFederation::new(
        server.connection(),
        LdapUsers {
            dn: LdapDn::parse(PEOPLE).unwrap(),
            scope: LdapScope::OneLevel,
            object_classes: vec![attribute(PERSON_CLASS)],
            filter: None,
            username_attribute: attribute("uid"),
            rdn_attribute: attribute("uid"),
            uuid_attribute: attribute("entryUUID"),
        },
    )
}

fn provider(id: ComponentId, settings: LdapFederation) -> Component {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    Component::new(id, realm, "directory", settings)
}

fn kind<T>(result: kc_federation::FederationResult<T>) -> Option<FederationErrorKind> {
    result.err().map(|err| err.kind())
}

#[tokio::test]
async fn users_are_found_by_name_or_address_and_checked_by_binding() {
    let server = server().await;
    let federation = LdapUserFederation::default();
    let directory = provider(ComponentId::generate(), settings(&server));
    let (uid, _, password) = person(1);
    let username = uid.parse().unwrap();
    let found = federation
        .find(&directory, Lookup::Username(&username))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.username, username);
    assert_eq!(
        found.email.as_ref().map(ToString::to_string),
        Some(email(1))
    );
    assert_eq!(found.first_name.as_deref(), Some("Given 1"));
    assert_eq!(found.last_name.as_deref(), Some("Person"));
    assert_ne!(found.external_id, "");

    let address = email(1).parse().unwrap();
    let by_email = federation
        .find(&directory, Lookup::Email(&address))
        .await
        .unwrap();
    assert_eq!(by_email.as_ref(), Some(&found));
    assert_eq!(
        federation
            .get(&directory, &found.external_id)
            .await
            .unwrap()
            .as_ref(),
        Some(&found)
    );
    assert!(
        federation
            .authenticate(&directory, &found.external_id, &password)
            .await
            .unwrap()
    );
    assert!(
        !federation
            .authenticate(&directory, &found.external_id, "wrong")
            .await
            .unwrap()
    );
    assert!(
        !federation
            .authenticate(&directory, "no-such-entry", &password)
            .await
            .unwrap()
    );
    let nobody = "nobody".parse().unwrap();
    assert_eq!(
        federation
            .find(&directory, Lookup::Username(&nobody))
            .await
            .unwrap(),
        None
    );
    federation.check(&directory).await.unwrap();
}

#[tokio::test]
async fn searches_keep_to_the_filter_and_refuse_ambiguous_names() {
    let server = server().await;
    let federation = LdapUserFederation::default();
    let filtered = provider(
        ComponentId::generate(),
        LdapFederation {
            users: LdapUsers {
                filter: Some("(uid=user2)".to_owned()),
                ..settings(&server).users
            },
            ..settings(&server)
        },
    );
    let (first, ..) = person(1);
    let (second, ..) = person(2);
    let find = |name: String, provider: &Component| {
        let federation = &federation;
        let provider = provider.clone();
        async move {
            let username = name.parse().unwrap();
            federation
                .find(&provider, Lookup::Username(&username))
                .await
        }
    };
    assert_eq!(find(first, &filtered).await.unwrap(), None);
    assert!(find(second, &filtered).await.unwrap().is_some());

    let by_surname = provider(
        ComponentId::generate(),
        LdapFederation {
            users: LdapUsers {
                username_attribute: attribute("sn"),
                ..settings(&server).users
            },
            ..settings(&server)
        },
    );
    assert_eq!(
        kind(find("person".to_owned(), &by_surname).await),
        Some(FederationErrorKind::Refused)
    );
}

#[tokio::test]
async fn changed_connections_are_used_at_once() {
    let server = server().await;
    let federation = LdapUserFederation::default();
    let id = ComponentId::generate();
    let reachable = provider(id, settings(&server));
    federation.check(&reachable).await.unwrap();
    let moved = provider(
        id,
        LdapFederation {
            connection: LdapConnection {
                urls: vec![LdapUrl::parse(CLOSED).unwrap()],
                ..server.connection()
            },
            ..settings(&server)
        },
    );
    assert_eq!(
        kind(federation.check(&moved).await),
        Some(FederationErrorKind::Unavailable)
    );
    federation.check(&reachable).await.unwrap();

    let custom = Component {
        config: CustomComponent::new(
            component::USER_FEDERATION.parse().unwrap(),
            "custom".parse().unwrap(),
        )
        .into(),
        ..reachable
    };
    assert_eq!(
        kind(federation.check(&custom).await),
        Some(FederationErrorKind::Misconfigured)
    );
}

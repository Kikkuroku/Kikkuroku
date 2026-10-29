use std::sync::Arc;

use kc_federation::{
    FederatedUser, FederationErrorKind, FederationProvider, FederationResult, Lookup,
    UserFederation,
};
use kc_federation_ldap::{Entry, EntryMapper, LdapMappers, LdapUserFederation, MapperKind};
use kc_model::vocabulary::{attribute, component};
use kc_model::{
    Component, ComponentId, CustomComponent, LdapAttribute, LdapConnection, LdapDn, LdapFederation,
    LdapMapper, LdapScope, LdapUrl, LdapUsers, RealmContext, RealmId, RoleId, TenantContext,
    TenantId,
};

use crate::common::{PEOPLE, PERSON_CLASS, Server, email, person, server};

const CLOSED: &str = "ldap://127.0.0.1:1";
/// The provider id of the extension's mapper.
const SHOUTING: &str = "shouting-name";
const DISPLAY: &str = "display";

fn attribute(name: &str) -> LdapAttribute {
    LdapAttribute::parse(name).unwrap()
}

fn realm() -> RealmContext {
    TenantContext::new(TenantId::generate()).realm(RealmId::generate())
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

fn component(id: ComponentId, settings: LdapFederation) -> Component {
    Component::new(id, realm(), "directory", settings)
}

/// The default mappers of `provider`, and the mappers of `extra`.
fn mappers(provider: &Component, extra: Vec<Component>) -> Vec<Component> {
    LdapMapper::defaults()
        .into_iter()
        .map(|(name, mapper)| {
            Component::new(ComponentId::generate(), realm(), name, mapper).child_of(provider.id)
        })
        .chain(extra)
        .collect()
}

fn kind<T>(result: FederationResult<T>) -> Option<FederationErrorKind> {
    result.err().map(|err| err.kind())
}

/// An extension's mapper: the user attribute `display` is `cn` in capitals.
struct Shouting;

impl EntryMapper for Shouting {
    fn attributes(&self) -> Vec<String> {
        vec!["cn".to_owned()]
    }

    fn map(&self, entry: &Entry, user: FederatedUser) -> FederatedUser {
        let shouted = entry
            .values("cn")
            .iter()
            .map(|cn| cn.to_uppercase())
            .collect();
        user.with_attribute(DISPLAY, shouted)
    }
}

impl MapperKind for Shouting {
    fn mapper(&self, _: &Component) -> FederationResult<Box<dyn EntryMapper>> {
        Ok(Box::new(Shouting))
    }
}

fn shouting(provider: &Component) -> Component {
    Component::new(
        ComponentId::generate(),
        realm(),
        "shouting",
        CustomComponent::new(
            component::LDAP_MAPPER.parse().unwrap(),
            SHOUTING.parse().unwrap(),
        ),
    )
    .child_of(provider.id)
}

#[tokio::test]
async fn users_are_found_by_name_or_address_read_by_mappers_and_checked_by_binding() {
    let server = server().await;
    let federation = LdapUserFederation::default();
    let directory = component(ComponentId::generate(), settings(&server));
    let role = RoleId::generate();
    let hardcoded = Component::new(
        ComponentId::generate(),
        realm(),
        "role",
        LdapMapper::HardcodedRole { role },
    )
    .child_of(directory.id);
    let mappers = mappers(&directory, vec![hardcoded]);
    let provider = FederationProvider {
        component: &directory,
        mappers: &mappers,
    };
    let (uid, _, password) = person(1);
    let username = uid.parse().unwrap();
    let found = federation
        .find(provider, Lookup::Username(&username))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.username, username);
    assert_eq!(found.attributes[attribute::EMAIL], [email(1)]);
    assert_eq!(found.attributes[attribute::FIRST_NAME], ["Given 1"]);
    assert_eq!(found.attributes[attribute::LAST_NAME], ["Person"]);
    assert!(found.roles.contains(&role));
    assert_ne!(found.external_id, "");

    let address = email(1).parse().unwrap();
    let by_email = federation
        .find(provider, Lookup::Email(&address))
        .await
        .unwrap();
    assert_eq!(by_email.as_ref(), Some(&found));
    let without_email = FederationProvider {
        component: &directory,
        mappers: &[],
    };
    assert_eq!(
        federation
            .find(without_email, Lookup::Email(&address))
            .await
            .unwrap(),
        None,
        "addresses are looked up through the mapper reading them"
    );
    assert_eq!(
        federation
            .get(provider, &found.external_id)
            .await
            .unwrap()
            .as_ref(),
        Some(&found)
    );
    assert!(
        federation
            .authenticate(provider, &found.external_id, &password)
            .await
            .unwrap()
    );
    assert!(
        !federation
            .authenticate(provider, &found.external_id, "wrong")
            .await
            .unwrap()
    );
    assert!(
        !federation
            .authenticate(provider, "no-such-entry", &password)
            .await
            .unwrap()
    );
    let nobody = "nobody".parse().unwrap();
    assert_eq!(
        federation
            .find(provider, Lookup::Username(&nobody))
            .await
            .unwrap(),
        None
    );
    federation.check(provider).await.unwrap();
}

#[tokio::test]
async fn extensions_add_kinds_of_mapper() {
    let server = server().await;
    let directory = component(ComponentId::generate(), settings(&server));
    let mappers = mappers(&directory, vec![shouting(&directory)]);
    let provider = FederationProvider {
        component: &directory,
        mappers: &mappers,
    };
    let username = person(2).0.parse().unwrap();

    let without = LdapUserFederation::default();
    assert_eq!(
        kind(without.find(provider, Lookup::Username(&username)).await),
        Some(FederationErrorKind::Misconfigured),
        "a mapper of an unknown kind is not passed over"
    );

    let extended = LdapUserFederation::new(
        LdapMappers::built_in().with(SHOUTING, Arc::new(Shouting) as Arc<dyn MapperKind>),
    );
    let found = extended
        .find(provider, Lookup::Username(&username))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.attributes[DISPLAY], ["PERSON 2"]);
    assert_eq!(found.attributes[attribute::LAST_NAME], ["Person"]);
}

#[tokio::test]
async fn searches_keep_to_the_filter_and_refuse_ambiguous_names() {
    let server = server().await;
    let federation = LdapUserFederation::default();
    let filtered = component(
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
    let find = |name: String, component: &Component| {
        let federation = &federation;
        let component = component.clone();
        async move {
            let username = name.parse().unwrap();
            federation
                .find(
                    FederationProvider {
                        component: &component,
                        mappers: &[],
                    },
                    Lookup::Username(&username),
                )
                .await
        }
    };
    assert_eq!(find(first, &filtered).await.unwrap(), None);
    assert!(find(second, &filtered).await.unwrap().is_some());

    let by_surname = component(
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
    let check = |component: &Component| {
        let federation = &federation;
        let component = component.clone();
        async move {
            federation
                .check(FederationProvider {
                    component: &component,
                    mappers: &[],
                })
                .await
        }
    };
    let reachable = component(id, settings(&server));
    check(&reachable).await.unwrap();
    let moved = component(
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
        kind(check(&moved).await),
        Some(FederationErrorKind::Unavailable)
    );
    check(&reachable).await.unwrap();

    let custom = Component {
        config: CustomComponent::new(
            component::USER_FEDERATION.parse().unwrap(),
            "custom".parse().unwrap(),
        )
        .into(),
        ..reachable
    };
    assert_eq!(
        kind(check(&custom).await),
        Some(FederationErrorKind::Misconfigured)
    );
}

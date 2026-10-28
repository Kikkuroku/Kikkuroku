use std::collections::BTreeMap;

use chrono::{TimeDelta, Utc};
use kc_model::{
    Alias, AttributeName, AttributeNameFormat, AttributeValues, Client, ClientId, ClientIdentifier,
    Email, Organization, OrganizationId, RealmId, RoleId, SamlAttribute, SamlAttributeMapping,
    SamlValue, SessionKind, TenantContext, TenantId, User, UserField, UserId, UserSession,
    UserSessionId, Username,
};
use kc_oidc::{GrantedRole, RoleOwner, SubjectOrganization, TokenSubject};
use kc_saml::{MappedAttribute, mapped_attributes};

fn subject() -> TokenSubject {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let now = Utc::now();
    let user = User::new(
        UserId::generate(),
        realm,
        Username::parse("alice").unwrap(),
        now,
    )
    .with_email(Email::parse("alice@example.com").unwrap(), true)
    .with_attribute("department", ["sales".to_owned(), "support".to_owned()]);
    let session = UserSession {
        notes: BTreeMap::from([("origin".to_owned(), "kiosk".to_owned())]),
        ..UserSession::new(
            UserSessionId::generate(),
            realm,
            user.id,
            SessionKind::Online,
            now,
            now + TimeDelta::hours(1),
        )
    };
    let role = |name: &str| GrantedRole {
        id: RoleId::generate(),
        name: name.to_owned(),
        owner: RoleOwner::Realm,
    };
    TokenSubject {
        user,
        session: Some(session),
        client: Client::new(
            ClientId::generate(),
            realm,
            ClientIdentifier::parse("https://sp.example/metadata").unwrap(),
        ),
        roles: vec![role("admin"), role("viewer"), role("admin")],
        groups: vec!["/staff/admins".to_owned(), "/partners".to_owned()],
        organizations: vec![SubjectOrganization {
            organization: Organization::new(
                OrganizationId::generate(),
                realm,
                "Acme",
                Alias::parse("acme").unwrap(),
            ),
            groups: Vec::new(),
            roles: Vec::new(),
        }],
        audiences: BTreeMap::new(),
        acr: None,
    }
}

fn mapping(value: SamlValue, name: &str, values: AttributeValues) -> SamlAttributeMapping {
    SamlAttributeMapping {
        value,
        attribute: SamlAttribute {
            name: name.to_owned(),
            friendly_name: None,
            name_format: AttributeNameFormat::Basic,
            values,
        },
    }
}

fn values(attributes: &[MappedAttribute]) -> Vec<(&str, Vec<&str>)> {
    attributes
        .iter()
        .map(|mapped| {
            (
                mapped.attribute.name.as_str(),
                mapped.values.iter().map(String::as_str).collect(),
            )
        })
        .collect()
}

#[test]
fn mappings_read_the_subject() {
    let one = AttributeValues::OneAttribute;
    let mappings = [
        mapping(
            SamlValue::User {
                field: UserField::Email,
            },
            "mail",
            one,
        ),
        mapping(
            SamlValue::User {
                field: UserField::Attribute(AttributeName::parse("department").unwrap()),
            },
            "department",
            AttributeValues::AttributePerValue,
        ),
        mapping(
            SamlValue::User {
                field: UserField::LastName,
            },
            "sn",
            one,
        ),
        mapping(SamlValue::Roles, "Role", one),
        mapping(SamlValue::Groups { full_path: false }, "groups", one),
        mapping(SamlValue::Groups { full_path: true }, "paths", one),
        mapping(
            SamlValue::Hardcoded {
                value: "gold".to_owned(),
            },
            "tier",
            one,
        ),
        mapping(
            SamlValue::SessionNote {
                note: "origin".to_owned(),
            },
            "origin",
            one,
        ),
        mapping(
            SamlValue::SessionNote {
                note: "missing".to_owned(),
            },
            "missing",
            one,
        ),
        mapping(SamlValue::Organizations, "organization", one),
    ];
    let mapped = mapped_attributes(&mappings, &subject());
    assert_eq!(
        values(&mapped),
        [
            ("mail", vec!["alice@example.com"]),
            ("department", vec!["sales"]),
            ("department", vec!["support"]),
            ("Role", vec!["admin", "viewer"]),
            ("groups", vec!["admins", "partners"]),
            ("paths", vec!["/staff/admins", "/partners"]),
            ("tier", vec!["gold"]),
            ("origin", vec!["kiosk"]),
            ("organization", vec!["acme"]),
        ]
    );
}

use std::collections::BTreeSet;

use kc_model::{
    ClientScope, ClientScopeId, ConsentScreen, ProtocolMapper, RealmContext, RoleId, ScopeBinding,
    ScopeName,
};

use super::mappers::{
    ACCESS_TOKEN, ALL_TOKENS, ID_AND_ACCESS_TOKEN, plain, role_mappings, session_note,
    user_attribute, user_property,
};

pub(super) struct BuiltInScope {
    pub(super) scope: ClientScope,
    pub(super) binding: ScopeBinding,
}

struct Spec {
    name: &'static str,
    description: &'static str,
    binding: ScopeBinding,
    consent: ConsentScreen,
    include_in_token_scope: bool,
    mappers: Vec<(&'static str, ProtocolMapper)>,
}

pub(super) fn built_in_scopes(realm: RealmContext, offline_access: RoleId) -> Vec<BuiltInScope> {
    specs()
        .into_iter()
        .map(|spec| {
            let scope = ClientScope {
                description: Some(spec.description.to_owned()),
                consent_screen: spec.consent,
                include_in_token_scope: spec.include_in_token_scope,
                scope_mappings: if spec.name == "offline_access" {
                    BTreeSet::from([offline_access])
                } else {
                    BTreeSet::new()
                },
                ..ClientScope::new(
                    ClientScopeId::derived(
                        realm.realm_id(),
                        &format!("client-scope:{}", spec.name),
                    ),
                    realm,
                    ScopeName::parse(spec.name).expect("built-in scope names are valid"),
                )
            };
            let scope = spec
                .mappers
                .into_iter()
                .fold(scope, |scope, (name, mapper)| {
                    scope.with_mapper(name, mapper)
                });
            BuiltInScope {
                scope,
                binding: spec.binding,
            }
        })
        .collect()
}

#[expect(
    clippy::too_many_lines,
    reason = "declarative table of the built-in scopes"
)]
fn specs() -> Vec<Spec> {
    vec![
        Spec {
            name: "basic",
            description: "Subject and authentication time",
            binding: ScopeBinding::Default,
            consent: ConsentScreen::Hidden,
            include_in_token_scope: false,
            mappers: vec![
                ("sub", plain("oidc-sub-mapper", ACCESS_TOKEN)),
                (
                    "auth_time",
                    session_note("AUTH_TIME", "auth_time", "long", ID_AND_ACCESS_TOKEN),
                ),
            ],
        },
        Spec {
            name: "profile",
            description: "OpenID Connect standard profile claims",
            binding: ScopeBinding::Default,
            consent: ConsentScreen::Shown,
            include_in_token_scope: true,
            mappers: vec![
                ("full name", plain("oidc-full-name-mapper", ALL_TOKENS)),
                (
                    "username",
                    user_attribute("username", "preferred_username", "String"),
                ),
                (
                    "given name",
                    user_attribute("firstName", "given_name", "String"),
                ),
                (
                    "family name",
                    user_attribute("lastName", "family_name", "String"),
                ),
                (
                    "middle name",
                    user_attribute("middleName", "middle_name", "String"),
                ),
                ("nickname", user_attribute("nickname", "nickname", "String")),
                ("profile", user_attribute("profile", "profile", "String")),
                ("picture", user_attribute("picture", "picture", "String")),
                ("website", user_attribute("website", "website", "String")),
                ("gender", user_attribute("gender", "gender", "String")),
                (
                    "birthdate",
                    user_attribute("birthdate", "birthdate", "String"),
                ),
                ("zoneinfo", user_attribute("zoneinfo", "zoneinfo", "String")),
                ("locale", user_attribute("locale", "locale", "String")),
                (
                    "updated at",
                    user_attribute("updatedAt", "updated_at", "long"),
                ),
            ],
        },
        Spec {
            name: "email",
            description: "OpenID Connect standard e-mail claims",
            binding: ScopeBinding::Default,
            consent: ConsentScreen::Shown,
            include_in_token_scope: true,
            mappers: vec![
                ("email", user_attribute("email", "email", "String")),
                (
                    "email verified",
                    user_property("emailVerified", "email_verified", "boolean"),
                ),
            ],
        },
        Spec {
            name: "roles",
            description: "User roles in the access token",
            binding: ScopeBinding::Default,
            consent: ConsentScreen::Shown,
            include_in_token_scope: false,
            mappers: vec![
                (
                    "realm roles",
                    role_mappings("oidc-usermodel-realm-role-mapper", "realm_access.roles"),
                ),
                (
                    "client roles",
                    role_mappings(
                        "oidc-usermodel-client-role-mapper",
                        "resource_access.${client_id}.roles",
                    ),
                ),
                (
                    "audience resolve",
                    plain("oidc-audience-resolve-mapper", ACCESS_TOKEN),
                ),
            ],
        },
        Spec {
            name: "web-origins",
            description: "Allowed web origins in the access token",
            binding: ScopeBinding::Default,
            consent: ConsentScreen::Hidden,
            include_in_token_scope: false,
            mappers: vec![(
                "allowed web origins",
                plain("oidc-allowed-origins-mapper", ACCESS_TOKEN),
            )],
        },
        Spec {
            name: "acr",
            description: "Authentication context class reference",
            binding: ScopeBinding::Default,
            consent: ConsentScreen::Hidden,
            include_in_token_scope: false,
            mappers: vec![(
                "acr loa level",
                plain("oidc-acr-mapper", ID_AND_ACCESS_TOKEN),
            )],
        },
        Spec {
            name: "address",
            description: "OpenID Connect standard address claim",
            binding: ScopeBinding::Optional,
            consent: ConsentScreen::Shown,
            include_in_token_scope: true,
            mappers: vec![("address", plain("oidc-address-mapper", ALL_TOKENS))],
        },
        Spec {
            name: "phone",
            description: "OpenID Connect standard phone claims",
            binding: ScopeBinding::Optional,
            consent: ConsentScreen::Shown,
            include_in_token_scope: true,
            mappers: vec![
                (
                    "phone number",
                    user_attribute("phoneNumber", "phone_number", "String"),
                ),
                (
                    "phone number verified",
                    user_attribute("phoneNumberVerified", "phone_number_verified", "boolean"),
                ),
            ],
        },
        Spec {
            name: "offline_access",
            description: "Offline tokens",
            binding: ScopeBinding::Optional,
            consent: ConsentScreen::Shown,
            include_in_token_scope: true,
            mappers: vec![],
        },
        Spec {
            name: "organization",
            description: "Organizations the subject belongs to",
            binding: ScopeBinding::Optional,
            consent: ConsentScreen::Shown,
            include_in_token_scope: true,
            mappers: vec![(
                "organization",
                plain("oidc-organization-membership-mapper", ID_AND_ACCESS_TOKEN),
            )],
        },
    ]
}

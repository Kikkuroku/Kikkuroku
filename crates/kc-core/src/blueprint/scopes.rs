use std::collections::BTreeSet;

use kc_model::vocabulary::{attribute, claim, scope};
use kc_model::{
    ClaimType, ClientScope, ClientScopeId, ConsentScreen, MapperContainer, MapperName, Mapping,
    ProtocolMapper, RealmContext, RoleId, ScopeBinding, ScopeName, ScopeParameter, UserField,
};

use super::derivation_name;
use super::mappers::{
    ACCESS_TOKEN, ALL_TOKENS, ID_AND_ACCESS_TOKEN, client_roles, organizations, plain, realm_roles,
    user, user_attribute,
};
use crate::vocabulary::{id_namespace, mapper};

pub(super) struct BuiltInScope {
    pub(super) scope: ClientScope,
    pub(super) binding: ScopeBinding,
}

struct Spec {
    name: &'static str,
    description: &'static str,
    binding: ScopeBinding,
    parameter: ScopeParameter,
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
                parameter: spec.parameter,
                consent_screen: spec.consent,
                include_in_token_scope: spec.include_in_token_scope,
                scope_mappings: if spec.name == scope::OFFLINE_ACCESS {
                    BTreeSet::from([offline_access])
                } else {
                    BTreeSet::new()
                },
                ..ClientScope::new(
                    ClientScopeId::derived(
                        realm.realm_id(),
                        &derivation_name(id_namespace::CLIENT_SCOPE, spec.name),
                    ),
                    realm,
                    ScopeName::parse(spec.name).expect("built-in scope names are valid"),
                )
            };
            let scope = spec
                .mappers
                .into_iter()
                .fold(scope, |scope, (name, mapper)| {
                    let name = MapperName::parse(name).expect("built-in mapper names are valid");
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
            name: scope::BASIC,
            description: "Subject and authentication time",
            binding: ScopeBinding::Default,
            parameter: ScopeParameter::None,
            consent: ConsentScreen::Hidden,
            include_in_token_scope: false,
            mappers: vec![
                (mapper::SUBJECT, plain(Mapping::Subject, ACCESS_TOKEN)),
                (
                    mapper::AUTH_TIME,
                    plain(Mapping::AuthTime, ID_AND_ACCESS_TOKEN),
                ),
            ],
        },
        Spec {
            name: scope::PROFILE,
            description: "OpenID Connect standard profile claims",
            binding: ScopeBinding::Default,
            parameter: ScopeParameter::None,
            consent: ConsentScreen::Shown,
            include_in_token_scope: true,
            mappers: vec![
                (mapper::FULL_NAME, plain(Mapping::FullName, ALL_TOKENS)),
                (
                    mapper::USERNAME,
                    user(
                        UserField::Username,
                        claim::PREFERRED_USERNAME,
                        ClaimType::String,
                    ),
                ),
                (
                    mapper::GIVEN_NAME,
                    user(UserField::FirstName, claim::GIVEN_NAME, ClaimType::String),
                ),
                (
                    mapper::FAMILY_NAME,
                    user(UserField::LastName, claim::FAMILY_NAME, ClaimType::String),
                ),
                (
                    mapper::MIDDLE_NAME,
                    user_attribute(
                        attribute::MIDDLE_NAME,
                        claim::MIDDLE_NAME,
                        ClaimType::String,
                    ),
                ),
                (
                    mapper::NICKNAME,
                    user_attribute(attribute::NICKNAME, claim::NICKNAME, ClaimType::String),
                ),
                (
                    mapper::PROFILE,
                    user_attribute(attribute::PROFILE, claim::PROFILE, ClaimType::String),
                ),
                (
                    mapper::PICTURE,
                    user_attribute(attribute::PICTURE, claim::PICTURE, ClaimType::String),
                ),
                (
                    mapper::WEBSITE,
                    user_attribute(attribute::WEBSITE, claim::WEBSITE, ClaimType::String),
                ),
                (
                    mapper::GENDER,
                    user_attribute(attribute::GENDER, claim::GENDER, ClaimType::String),
                ),
                (
                    mapper::BIRTHDATE,
                    user_attribute(attribute::BIRTHDATE, claim::BIRTHDATE, ClaimType::String),
                ),
                (
                    mapper::ZONEINFO,
                    user_attribute(attribute::ZONEINFO, claim::ZONEINFO, ClaimType::String),
                ),
                (
                    mapper::LOCALE,
                    user_attribute(attribute::LOCALE, claim::LOCALE, ClaimType::String),
                ),
                (
                    mapper::UPDATED_AT,
                    user_attribute(attribute::UPDATED_AT, claim::UPDATED_AT, ClaimType::Long),
                ),
            ],
        },
        Spec {
            name: scope::EMAIL,
            description: "OpenID Connect standard e-mail claims",
            binding: ScopeBinding::Default,
            parameter: ScopeParameter::None,
            consent: ConsentScreen::Shown,
            include_in_token_scope: true,
            mappers: vec![
                (
                    mapper::EMAIL,
                    user(UserField::Email, claim::EMAIL, ClaimType::String),
                ),
                (
                    mapper::EMAIL_VERIFIED,
                    user(
                        UserField::EmailVerified,
                        claim::EMAIL_VERIFIED,
                        ClaimType::Boolean,
                    ),
                ),
            ],
        },
        Spec {
            name: scope::ROLES,
            description: "User roles in the access token",
            binding: ScopeBinding::Default,
            parameter: ScopeParameter::None,
            consent: ConsentScreen::Shown,
            include_in_token_scope: false,
            mappers: vec![
                (mapper::REALM_ROLES, realm_roles()),
                (mapper::CLIENT_ROLES, client_roles()),
                (
                    mapper::AUDIENCE_RESOLVE,
                    plain(Mapping::AudienceResolve, ACCESS_TOKEN),
                ),
            ],
        },
        Spec {
            name: scope::WEB_ORIGINS,
            description: "Allowed web origins in the access token",
            binding: ScopeBinding::Default,
            parameter: ScopeParameter::None,
            consent: ConsentScreen::Hidden,
            include_in_token_scope: false,
            mappers: vec![(
                mapper::ALLOWED_WEB_ORIGINS,
                plain(Mapping::AllowedWebOrigins, ACCESS_TOKEN),
            )],
        },
        Spec {
            name: scope::ACR,
            description: "Authentication context class reference and methods",
            binding: ScopeBinding::Default,
            parameter: ScopeParameter::None,
            consent: ConsentScreen::Hidden,
            include_in_token_scope: false,
            mappers: vec![
                (
                    mapper::ACR_LOA_LEVEL,
                    plain(Mapping::Acr, ID_AND_ACCESS_TOKEN),
                ),
                (mapper::AMR, plain(Mapping::Amr, ID_AND_ACCESS_TOKEN)),
            ],
        },
        Spec {
            name: scope::ADDRESS,
            description: "OpenID Connect standard address claim",
            binding: ScopeBinding::Optional,
            parameter: ScopeParameter::None,
            consent: ConsentScreen::Shown,
            include_in_token_scope: true,
            mappers: vec![(mapper::ADDRESS, plain(Mapping::Address, ALL_TOKENS))],
        },
        Spec {
            name: scope::PHONE,
            description: "OpenID Connect standard phone claims",
            binding: ScopeBinding::Optional,
            parameter: ScopeParameter::None,
            consent: ConsentScreen::Shown,
            include_in_token_scope: true,
            mappers: vec![
                (
                    mapper::PHONE_NUMBER,
                    user_attribute(
                        attribute::PHONE_NUMBER,
                        claim::PHONE_NUMBER,
                        ClaimType::String,
                    ),
                ),
                (
                    mapper::PHONE_NUMBER_VERIFIED,
                    user_attribute(
                        attribute::PHONE_NUMBER_VERIFIED,
                        claim::PHONE_NUMBER_VERIFIED,
                        ClaimType::Boolean,
                    ),
                ),
            ],
        },
        Spec {
            name: scope::OFFLINE_ACCESS,
            description: "Offline tokens",
            binding: ScopeBinding::Optional,
            parameter: ScopeParameter::None,
            consent: ConsentScreen::Shown,
            include_in_token_scope: true,
            mappers: vec![],
        },
        Spec {
            name: scope::ORGANIZATION,
            description: "Organizations the subject belongs to",
            binding: ScopeBinding::Optional,
            parameter: ScopeParameter::Organization,
            consent: ConsentScreen::Shown,
            include_in_token_scope: true,
            mappers: vec![(mapper::ORGANIZATION, organizations())],
        },
    ]
}

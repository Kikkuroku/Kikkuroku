use std::collections::BTreeMap;

use kc_core::RealmBlueprint;
use kc_model::vocabulary::management;
use kc_model::{
    Group, GroupId, HardcodedRole, IdentityProvider, IdentityProviderId, IdentityProviderMapper,
    IdentityProviderMapperId, IdpHardcodedGroup, IdpHardcodedRole, IdpMapping, MapperContainer,
    Mapping, OidcProviderConfig, ProtocolMapper, ProviderClientAuthentication, RealmId, RoleId,
    Secret, TenantContext, TenantId, TokenTarget,
};
use serde_json::{Value, json};

use super::*;

fn contents() -> Contents {
    let realm = Realm::new(
        RealmId::generate(),
        TenantContext::new(TenantId::generate()),
        "shop".parse().unwrap(),
    );
    let blueprint = RealmBlueprint::new(realm);
    Contents {
        realm: blueprint.realm,
        administration: kc_core::Administration::Realm,
        scopes: blueprint.client_scopes,
        clients: blueprint.clients,
        roles: blueprint.roles,
        groups: Vec::new(),
        service_accounts: BTreeMap::new(),
        users: Vec::new(),
        policies: Vec::new(),
        permissions: Vec::new(),
        usernames: BTreeMap::new(),
        organizations: BTreeMap::new(),
        flows: BTreeMap::new(),
        identity_providers: Vec::new(),
        idp_mappers: Vec::new(),
        localization: Vec::new(),
    }
}

fn exported(contents: &Contents) -> Value {
    serde_json::to_value(export(contents, ExportOptions::default()).unwrap()).unwrap()
}

#[test]
fn a_new_realm_exports_as_its_settings_alone() {
    assert_eq!(
        exported(&contents()),
        json!({"version": 1, "realm": {"name": "shop", "displayName": null, "enabled": true,
               "tlsRequired": "external", "organizationsEnabled": false,
               "subgroupAttributes": "own"}})
    );
}

#[test]
fn changed_built_in_entities_are_exported() {
    let base = contents();
    let changed = |role: &Role| role.name.as_str() == "default-roles-shop";
    let realm_role = base
        .roles
        .iter()
        .find(|role| changed(role))
        .unwrap()
        .clone();
    let management_client = base
        .clients
        .iter()
        .find(|client| client.client_id == management::CLIENT_ID)
        .unwrap()
        .clone();
    let custom = Role::new(
        RoleId::generate(),
        base.realm.context(),
        RoleContainer::Client(management_client.id),
        "auditor".parse().unwrap(),
    );
    let contents = Contents {
        roles: base
            .roles
            .iter()
            .map(|role| {
                if changed(role) {
                    role.clone().with_composites([custom.id])
                } else {
                    role.clone()
                }
            })
            .chain([custom.clone()])
            .collect(),
        scopes: base
            .scopes
            .iter()
            .map(|scope| {
                if scope.name == "profile" {
                    ClientScope {
                        description: Some("Who you are".to_owned()),
                        ..scope.clone()
                    }
                } else {
                    scope.clone()
                }
            })
            .collect(),
        ..base
    };
    let document = exported(&contents);
    assert_eq!(document["clientScopes"][0]["name"], "profile");
    assert_eq!(document["clientScopes"].as_array().unwrap().len(), 1);
    assert_eq!(
        document["roles"],
        json!([{"name": realm_role.name, "description": realm_role.description,
                "composites": {"realm": ["offline_access"],
                               "clients": {"account": ["manage-account", "view-profile"],
                                           "realm-management": ["auditor"]}}}])
    );
    assert_eq!(document["clients"][0]["clientId"], management::CLIENT_ID);
    assert_eq!(
        document["clients"][0]["roles"],
        json!([{"name": "auditor", "description": null}]),
        "only the changed roles of a built-in client"
    );
}

#[test]
fn mappers_naming_missing_roles_refuse_the_export() {
    let base = contents();
    let ghost = RoleId::generate();
    let mapper = ProtocolMapper::new(
        Mapping::HardcodedRole(HardcodedRole { role: ghost }),
        [TokenTarget::AccessToken],
    );
    let scopes = base
        .scopes
        .iter()
        .map(|scope| {
            if scope.name == "profile" {
                scope.clone().with_protocol_mappers(
                    [("ghost".parse().unwrap(), mapper.clone())]
                        .into_iter()
                        .collect(),
                )
            } else {
                scope.clone()
            }
        })
        .collect();
    let error = export(&Contents { scopes, ..base }, ExportOptions::default()).unwrap_err();
    assert_eq!(error.at, "clientScopes/profile/protocolMappers/ghost");
}

#[test]
fn identity_providers_show_their_secret_only_when_asked_and_need_their_mappers_roles() {
    let base = contents();
    let provider = IdentityProvider::new(
        IdentityProviderId::generate(),
        base.realm.context(),
        "corp".parse().unwrap(),
        OidcProviderConfig::new(
            "https://idp.example",
            "shop".parse().unwrap(),
            ProviderClientAuthentication::ClientSecretBasic {
                secret: Secret::new("upstream"),
            },
        )
        .into(),
    );
    let mapper = IdentityProviderMapper::new(
        IdentityProviderMapperId::generate(),
        base.realm.context(),
        provider.alias.clone(),
        "readers".parse().unwrap(),
        IdpMapping::HardcodedRole(IdpHardcodedRole {
            role: base.roles[0].id,
        }),
    );
    let contents = Contents {
        identity_providers: vec![provider],
        idp_mappers: vec![mapper.clone()],
        ..base
    };
    let authentication = |options: ExportOptions| {
        let document = serde_json::to_value(export(&contents, options).unwrap()).unwrap();
        document["identityProviders"][0]["config"]["clientAuthentication"].clone()
    };
    assert_eq!(
        authentication(ExportOptions::default()),
        json!({"method": "client_secret_basic"})
    );
    let secrets = ExportOptions {
        secrets: Secrets::Included,
        ..ExportOptions::default()
    };
    assert_eq!(
        authentication(secrets),
        json!({"method": "client_secret_basic", "secret": "upstream"})
    );

    let ghost = IdentityProviderMapper {
        mapping: IdpMapping::HardcodedRole(IdpHardcodedRole {
            role: RoleId::generate(),
        }),
        ..mapper
    };
    let broken = Contents {
        idp_mappers: vec![ghost],
        ..contents
    };
    let error = export(&broken, ExportOptions::default()).unwrap_err();
    assert_eq!(error.at, "identityProviders/corp/mappers/readers");
}

#[test]
fn idp_mappers_name_the_groups_they_join_by_path() {
    let base = contents();
    let staff = Group::new(
        GroupId::generate(),
        base.realm.context(),
        "staff".parse().unwrap(),
    );
    let provider = IdentityProvider::new(
        IdentityProviderId::generate(),
        base.realm.context(),
        "corp".parse().unwrap(),
        OidcProviderConfig::new(
            "https://idp.example",
            "shop".parse().unwrap(),
            ProviderClientAuthentication::ClientSecretBasic {
                secret: Secret::new("upstream"),
            },
        )
        .into(),
    );
    let mapper = IdentityProviderMapper::new(
        IdentityProviderMapperId::generate(),
        base.realm.context(),
        provider.alias.clone(),
        "staff".parse().unwrap(),
        IdpMapping::HardcodedGroup(IdpHardcodedGroup { group: staff.id }),
    );
    let contents = Contents {
        groups: vec![staff],
        identity_providers: vec![provider],
        idp_mappers: vec![mapper],
        ..base
    };
    let document =
        serde_json::to_value(export(&contents, ExportOptions::default()).unwrap()).unwrap();
    assert_eq!(
        document["identityProviders"][0]["mappers"]["staff"]["mapping"],
        json!({"type": "hardcoded_group", "group": "/staff"})
    );
}

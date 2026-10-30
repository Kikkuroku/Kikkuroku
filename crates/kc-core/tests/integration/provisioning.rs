use std::collections::BTreeSet;

use chrono::{TimeZone, Utc};
use kc_core::{
    Administration, FirstAdmin, RealmBlueprint, TenantProvisioning, built_in_client_role,
    create_realm, default_keys, effective_roles, expand_roles, provision, provision_tenant, redeem,
};
use kc_crypto::KeyRing;
use kc_model::vocabulary::role::{DEFAULT_ROLES_PREFIX, OFFLINE_ACCESS};
use kc_model::vocabulary::{account, management};
use kc_model::{
    ClientInitialAccess, ClientInitialAccessId, Credential, CredentialData, CredentialId, Group,
    GroupId, InitialAccessToken, Realm, RealmId, Role, RoleContainer, RoleId, ScopeBinding, Secret,
    SecretHash, Tenant, TenantId, Timestamp, User, UserId,
};
use kc_storage::{GroupParent, Page, Store};
use kc_storage_memory::MemoryStore;

fn at() -> Timestamp {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0)
        .single()
        .expect("valid timestamp")
}

async fn provisioned(store: &MemoryStore) -> (Tenant, Realm) {
    let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), at());
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), at())
        .await
        .unwrap();
    provision_tenant(store, tenant, realm_id, "main".parse().unwrap(), keys)
        .await
        .unwrap()
}

#[tokio::test]
async fn realms_get_an_identifier_secret_unless_they_bring_one() {
    let store = MemoryStore::new();
    let (tenant, provisioned) = provisioned(&store).await;
    let tx = store.begin(tenant.context()).await.unwrap();
    let realm =
        |name: &str| Realm::new(RealmId::generate(), tenant.context(), name.parse().unwrap());
    let fresh = create_realm(tx.as_ref(), RealmBlueprint::new(realm("fresh")), Vec::new())
        .await
        .unwrap();
    let brought = create_realm(
        tx.as_ref(),
        RealmBlueprint::new(realm("brought").with_identifier_secret(Secret::new("brought"))),
        Vec::new(),
    )
    .await
    .unwrap();
    assert!(fresh.identifier_secret.is_some());
    assert_ne!(fresh.identifier_secret, provisioned.identifier_secret);
    assert_eq!(brought.identifier_secret, Some(Secret::new("brought")));
}

#[tokio::test]
async fn provisioned_tenant_has_a_bootstrapped_realm() {
    let store = MemoryStore::new();
    let (tenant, realm) = provisioned(&store).await;
    let tx = store.begin(tenant.context()).await.unwrap();
    let ctx = realm.context();

    assert_eq!(tx.realms().get(ctx).await.unwrap(), Some(realm.clone()));
    assert!(realm.identifier_secret.is_some());
    let not_defaults: Vec<String> = tx
        .client_scopes()
        .list(ctx)
        .await
        .unwrap()
        .into_iter()
        .filter(|scope| !realm.defaults.client_scopes.contains_key(&scope.id))
        .map(|scope| scope.name.to_string())
        .collect();
    assert_eq!(not_defaults, [kc_model::vocabulary::scope::ADMIN_API]);
    let default_scopes = realm
        .defaults
        .client_scopes
        .values()
        .filter(|b| **b == ScopeBinding::Default)
        .count();
    assert_eq!(default_scopes, 6);
    assert_eq!(realm.flows.iter().count(), 5);
    let default_role = tx
        .roles()
        .get(ctx, realm.defaults.role_id.unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        default_role.name,
        format!("{DEFAULT_ROLES_PREFIX}main").as_str()
    );
    let offline = tx
        .roles()
        .get_by_name(ctx, RoleContainer::Realm, &OFFLINE_ACCESS.parse().unwrap())
        .await
        .unwrap();
    let account_roles = [account::role::VIEW_PROFILE, account::role::MANAGE_ACCOUNT]
        .map(|name| built_in_client_role(ctx.realm_id(), account::CLIENT_ID, name));
    assert_eq!(
        default_role.composites,
        offline
            .into_iter()
            .map(|r| r.id)
            .chain(account_roles)
            .collect()
    );
    assert_eq!(
        tx.required_actions()
            .list(ctx)
            .await
            .unwrap()
            .first()
            .map(|a| a.alias.to_string())
            .as_deref(),
        Some("terms-and-conditions")
    );
    let management = tx
        .clients()
        .get_by_client_id(ctx, &management::CLIENT_ID.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    let admin_roles = tx
        .roles()
        .list(ctx, RoleContainer::Client(management.id), None, Page::ALL)
        .await
        .unwrap();
    assert_eq!(admin_roles.len(), 18);
    let realm_admin = admin_roles
        .iter()
        .find(|r| r.name == management::role::REALM_ADMIN)
        .unwrap();
    assert_eq!(
        expand_roles(tx.as_ref(), ctx, BTreeSet::from([realm_admin.id]))
            .await
            .unwrap(),
        admin_roles.iter().map(|r| r.id).collect()
    );
    let ring = KeyRing::load(&tx.keys().list(ctx).await.unwrap()).unwrap();
    assert!(
        ring.signer(realm.tokens.signature_algorithm.into())
            .is_some()
    );
    let published: Vec<Option<String>> =
        ring.jwks().keys.into_iter().map(|jwk| jwk.usage).collect();
    assert_eq!(
        published,
        [Some("sig".to_owned()), Some("enc".to_owned())],
        "the signing key, then the key content is encrypted for"
    );
    assert_eq!(
        tx.groups()
            .list_children(ctx, GroupParent::Realm, None, Page::ALL)
            .await
            .unwrap(),
        Vec::<Group>::new()
    );
}

#[tokio::test]
async fn effective_roles_follow_groups_composites_and_defaults() {
    let store = MemoryStore::new();
    let (tenant, realm) = provisioned(&store).await;
    let ctx = realm.context();
    let tx = store.begin(tenant.context()).await.unwrap();
    let role = |name: &str| Role::realm_role(RoleId::generate(), ctx, name.parse().unwrap());

    let auditor = tx.roles().create(role("auditor")).await.unwrap();
    let admin = tx
        .roles()
        .create(role("admin").with_composites([auditor.id]))
        .await
        .unwrap();
    let viewer = tx.roles().create(role("viewer")).await.unwrap();
    let unrelated = tx.roles().create(role("unrelated")).await.unwrap();
    let staff = tx
        .groups()
        .create(
            Group::new(GroupId::generate(), ctx, "staff".parse().unwrap()).with_roles([viewer.id]),
        )
        .await
        .unwrap();
    let admins = tx
        .groups()
        .create(
            Group::child_of(&staff, GroupId::generate(), "admins".parse().unwrap())
                .with_roles([admin.id]),
        )
        .await
        .unwrap();
    let user = tx
        .users()
        .create(User::new(
            UserId::generate(),
            ctx,
            "alice".parse().unwrap(),
            at(),
        ))
        .await
        .unwrap();
    tx.users()
        .join_group(ctx, user.id, admins.id)
        .await
        .unwrap();

    let effective = effective_roles(tx.as_ref(), ctx, user.id).await.unwrap();
    let names: BTreeSet<String> = tx
        .roles()
        .get_many(ctx, &effective)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.name.into())
        .collect();
    let expected = [
        "admin",
        "auditor",
        &format!("{DEFAULT_ROLES_PREFIX}main"),
        account::role::MANAGE_ACCOUNT,
        OFFLINE_ACCESS,
        account::role::VIEW_PROFILE,
        "viewer",
    ];
    assert_eq!(names, expected.iter().map(ToString::to_string).collect());
    assert!(!effective.contains(&unrelated.id));
}

#[tokio::test]
async fn tenants_get_an_admin_realm_with_their_first_administrator() {
    let store = MemoryStore::new();
    let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), at());
    let realm = Realm::new(
        RealmId::generate(),
        tenant.context(),
        "master".parse().unwrap(),
    );
    let ctx = realm.context();
    let user = User::new(UserId::generate(), ctx, "root".parse().unwrap(), at());
    let password = Credential::new(
        CredentialId::generate(),
        ctx,
        user.id,
        CredentialData::Password(
            SecretHash::from_phc("$argon2id$v=19$m=64,t=1,p=1$c2FsdA$aGFzaA").unwrap(),
        ),
        at(),
    );
    let provisioning = TenantProvisioning {
        keys: default_keys(ctx, at()).await.unwrap(),
        realm: RealmBlueprint::administering(realm, Administration::Tenant),
        admin: Some(FirstAdmin {
            user: user.clone(),
            password,
        }),
        tenant,
    };
    let (tenant, realm) = provision(&store, provisioning).await.unwrap();

    let tx = store.begin(tenant.context()).await.unwrap();
    let roles = expand_roles(
        tx.as_ref(),
        ctx,
        tx.users().role_mappings(ctx, user.id).await.unwrap(),
    )
    .await
    .unwrap();
    let names: BTreeSet<String> = tx
        .roles()
        .get_many(ctx, &roles)
        .await
        .unwrap()
        .into_iter()
        .map(|role| role.name.to_string())
        .collect();
    assert!(names.contains(management::role::REALM_ADMIN));
    assert!(names.contains(management::role::MANAGE_REALMS));
    assert!(!names.contains(management::role::MANAGE_TENANTS));
    assert_eq!(
        tx.credentials()
            .list_for_user(ctx, user.id)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(realm.name, "master");
}

#[tokio::test]
async fn initial_access_tokens_are_redeemed_until_used_up() {
    let store = MemoryStore::new();
    let (tenant, realm) = provisioned(&store).await;
    let ctx = realm.context();
    let (secret, hash) = kc_crypto::generate_secret().unwrap();
    let access = ClientInitialAccess::new(
        ClientInitialAccessId::generate(),
        ctx,
        hash,
        std::num::NonZeroU32::new(2).unwrap(),
        at(),
        None,
    );
    let tx = store.begin(tenant.context()).await.unwrap();
    tx.client_initial_access()
        .create(access.clone())
        .await
        .unwrap();
    let token = InitialAccessToken {
        id: access.id,
        secret: secret.clone(),
    };
    let wrong = InitialAccessToken {
        id: access.id,
        secret: kc_model::Secret::new("guess"),
    };
    assert_eq!(redeem(tx.as_ref(), ctx, &wrong, at()).await.unwrap(), None);
    let parsed = InitialAccessToken::parse(&token.to_string()).unwrap();
    let remaining = |redeemed: Option<ClientInitialAccess>| redeemed.map(|access| access.remaining);
    assert_eq!(
        remaining(redeem(tx.as_ref(), ctx, &parsed, at()).await.unwrap()),
        Some(1)
    );
    assert_eq!(
        remaining(redeem(tx.as_ref(), ctx, &token, at()).await.unwrap()),
        Some(0)
    );
    assert_eq!(redeem(tx.as_ref(), ctx, &token, at()).await.unwrap(), None);
}

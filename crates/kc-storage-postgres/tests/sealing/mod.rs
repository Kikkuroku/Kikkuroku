//! Secrets at rest: sealed in every row that holds one, opened by the tenant's own data keys
//! only, and refused when changed or when the key encryption key is missing.

use std::sync::Arc;
use std::time::Duration;

use chrono::{TimeZone, Utc};
use kc_model::realm::{OtpAlgorithm, OtpDigits, SmtpAuth, SmtpEncryption, SmtpSettings};
use kc_model::{
    Component, ComponentId, Credential, CredentialData, CredentialId, FederatedIdentity,
    IdentityProvider, IdentityProviderId, KeyAlgorithm, KeyMaterial, LdapAttribute, LdapBind,
    LdapBindName, LdapConnection, LdapDn, LdapFederation, LdapScope, LdapUrl, LdapUsers,
    OidcProviderConfig, OtpCredential, OtpMode, ProviderClientAuthentication, Realm, RealmContext,
    RealmId, RealmKey, RealmKeyId, Secret, Tenant, TenantId, Timestamp, User, UserId,
};
use kc_storage::{ErrorKind, KeyEncryptionKeys, StorageError, Store};
use kc_storage_postgres::PgStore;
use sea_query::{Alias as Name, Expr, ExprTrait, Func, Iden, Query};
use sqlx::PgConnection;

use crate::row_level_security::{bind_tenant, scalars, tenant_tables};
use crate::support::{TestKey, TestStore, fresh_store};

const SMTP_PASSWORD: &str = "smtp-Pa55-7qX9";
const IDENTIFIER_SECRET: &str = "ident-S3cret-4Lb2";
const PROVIDER_SECRET: &str = "idp-S3cret-9Hk1";
const BIND_PASSWORD: &str = "ldap-Bind-2Wm8";
const OTP_SEED: &str = "OTPSEEDJBSWY3DPE";
const KEY_MATERIAL: &str = "hmac-K3y-8Jd5";
const BROKER_TOKEN: &str = "broker-T0ken-3Zq6";
const SECRETS: [&str; 7] = [
    SMTP_PASSWORD,
    IDENTIFIER_SECRET,
    PROVIDER_SECRET,
    BIND_PASSWORD,
    OTP_SEED,
    KEY_MATERIAL,
    BROKER_TOKEN,
];
const SEALED: &str = "$kc-sealed$";
const PROVIDER: &str = "corp";
const REALMS: &str = "realms";
const NAME: &str = "name";
const SETTINGS: &str = "settings";
const FEDERATED_IDENTITIES: &str = "federated_identities";
const TOKEN: &str = "token";
const DATA_KEYS: &str = "data_keys";

#[derive(Iden)]
enum Function {
    RowToJson,
}

fn at() -> Timestamp {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0)
        .single()
        .expect("valid timestamp")
}

fn parse<T: std::str::FromStr<Err: std::fmt::Debug>>(raw: &str) -> T {
    raw.parse().expect("valid test value")
}

fn keys(key: &Arc<TestKey>) -> KeyEncryptionKeys {
    KeyEncryptionKeys::new(Arc::clone(key) as Arc<dyn kc_storage::KeyEncryptionKey>)
}

/// What a seeded tenant's secrets are found by.
struct Seeded {
    tenant: TenantId,
    realm: RealmContext,
    user: UserId,
    component: ComponentId,
    credential: CredentialId,
    key: RealmKeyId,
}

fn smtp() -> SmtpSettings {
    SmtpSettings {
        host: "smtp.example".to_owned(),
        port: 587,
        encryption: SmtpEncryption::StartTls,
        auth: Some(SmtpAuth::Password {
            username: "mailer".to_owned(),
            password: Secret::new(SMTP_PASSWORD),
        }),
        from: parse("noreply@example.com"),
        from_display_name: None,
        reply_to: None,
        envelope_from: None,
    }
}

fn directory() -> LdapFederation {
    let attribute = |name: &str| LdapAttribute::parse(name).unwrap();
    LdapFederation::new(
        LdapConnection::new(
            vec![LdapUrl::parse("ldaps://directory.example").unwrap()],
            LdapBind::Simple {
                name: LdapBindName::parse("cn=realm,dc=example").unwrap(),
                password: Secret::new(BIND_PASSWORD),
            },
        ),
        LdapUsers {
            dn: LdapDn::parse("ou=people,dc=example").unwrap(),
            scope: LdapScope::Subtree,
            object_classes: vec![attribute("inetOrgPerson")],
            filter: None,
            username_attribute: attribute("uid"),
            rdn_attribute: attribute("uid"),
            uuid_attribute: attribute("entryUUID"),
        },
    )
}

fn otp() -> CredentialData {
    CredentialData::Otp(OtpCredential {
        secret: Secret::new(OTP_SEED),
        algorithm: OtpAlgorithm::default(),
        digits: OtpDigits::default(),
        mode: OtpMode::Totp {
            period: Duration::from_secs(30),
            last_used_step: None,
        },
    })
}

/// A tenant holding every kind of secret storage keeps: the realm's SMTP password and
/// identifier secret, an identity provider's client secret, an LDAP bind password, an OTP seed,
/// realm key material and a brokered token.
async fn seed(store: &dyn Store, name: &str) -> Seeded {
    let sys = store.begin_system().await.unwrap();
    let tenant = sys
        .tenants()
        .create(Tenant::new(TenantId::generate(), parse(name), at()))
        .await
        .unwrap();
    sys.commit().await.unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let realm = tx
        .realms()
        .create(Realm {
            email: Some(smtp()),
            identifier_secret: Some(Secret::new(IDENTIFIER_SECRET)),
            ..Realm::new(RealmId::generate(), tenant.context(), parse("main"))
        })
        .await
        .unwrap()
        .context();
    tx.identity_providers()
        .create(IdentityProvider::new(
            IdentityProviderId::generate(),
            realm,
            parse(PROVIDER),
            OidcProviderConfig::new(
                "https://idp.example",
                parse("realm-client"),
                ProviderClientAuthentication::ClientSecretPost {
                    secret: Secret::new(PROVIDER_SECRET),
                },
            )
            .into(),
        ))
        .await
        .unwrap();
    let component = tx
        .components()
        .create(Component::new(
            ComponentId::generate(),
            realm,
            "directory",
            directory(),
        ))
        .await
        .unwrap()
        .id;
    let user = tx
        .users()
        .create(User::new(UserId::generate(), realm, parse("jane"), at()))
        .await
        .unwrap()
        .id;
    let credential = tx
        .credentials()
        .create(Credential::new(
            CredentialId::generate(),
            realm,
            user,
            otp(),
            at(),
        ))
        .await
        .unwrap()
        .id;
    let key = tx
        .keys()
        .create(RealmKey::new(
            RealmKeyId::generate(),
            realm,
            "hs-1",
            KeyAlgorithm::Hs512,
            KeyMaterial::Symmetric(Secret::new(KEY_MATERIAL)),
            at(),
        ))
        .await
        .unwrap()
        .id;
    tx.federated_identities()
        .create(
            FederatedIdentity::new(realm, user, parse(PROVIDER), "subject-1")
                .with_token(Secret::new(BROKER_TOKEN)),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    Seeded {
        tenant: tenant.id,
        realm,
        user,
        component,
        credential,
        key,
    }
}

/// Every row of every tenant table bound to `tenant`, as JSON text.
async fn rows_of(conn: &mut PgConnection, tenant: TenantId) -> Vec<String> {
    bind_tenant(conn, tenant).await;
    let mut rows = Vec::new();
    for table in tenant_tables(conn).await {
        let statement = Query::select()
            .expr(Func::cust(Function::RowToJson).arg(Expr::col(Name::new(&table))))
            .from(Name::new(&table))
            .to_owned();
        rows.extend(
            scalars::<serde_json::Value>(conn, &statement)
                .await
                .iter()
                .map(ToString::to_string),
        );
    }
    rows
}

/// The secrets of `seeded` as `store` reads them back.
async fn read_back(store: &dyn Store, seeded: &Seeded) -> Result<Vec<String>, StorageError> {
    let tx = store.begin(seeded.realm.tenant()).await?;
    let realm = tx.realms().get(seeded.realm).await?.unwrap();
    let Some(SmtpAuth::Password { password, .. }) = realm.email.and_then(|email| email.auth) else {
        panic!("the realm keeps its SMTP password");
    };
    let provider = tx
        .identity_providers()
        .get_by_alias(seeded.realm, &parse(PROVIDER))
        .await?
        .unwrap();
    let component = tx
        .components()
        .get(seeded.realm, seeded.component)
        .await?
        .unwrap();
    let credential = tx
        .credentials()
        .get(seeded.realm, seeded.credential)
        .await?
        .unwrap();
    let key = tx.keys().get(seeded.realm, seeded.key).await?.unwrap();
    let identity = tx
        .federated_identities()
        .get(seeded.realm, seeded.user, &parse(PROVIDER))
        .await?
        .unwrap();
    tx.rollback().await?;
    let LdapBind::Simple {
        password: bind_password,
        ..
    } = &component.config.ldap_federation().unwrap().connection.bind
    else {
        panic!("a simple bind");
    };
    let CredentialData::Otp(otp) = credential.data else {
        panic!("an OTP credential");
    };
    let KeyMaterial::Symmetric(material) = key.material else {
        panic!("symmetric material");
    };
    Ok(vec![
        password.expose().to_owned(),
        realm.identifier_secret.unwrap().expose().to_owned(),
        provider
            .config
            .client_authentication()
            .and_then(ProviderClientAuthentication::secret)
            .unwrap()
            .expose()
            .to_owned(),
        bind_password.expose().to_owned(),
        otp.secret.expose().to_owned(),
        material.expose().to_owned(),
        identity.token.unwrap().expose().to_owned(),
    ])
}

fn kind<T>(result: Result<T, StorageError>) -> Option<ErrorKind> {
    result.err().map(|error| error.kind())
}

fn sealed_store(base: &TestStore, key: &Arc<TestKey>) -> PgStore {
    PgStore::new(base.pool().clone()).with_encryption(keys(key))
}

#[tokio::test]
async fn secrets_are_sealed_in_every_row_and_open_again() {
    let base = fresh_store().await;
    let store = sealed_store(&base, &TestKey::generate("current"));
    let seeded = seed(&store, "acme").await;

    let mut conn = base.pool().begin().await.unwrap();
    let rows = rows_of(&mut conn, seeded.tenant).await;
    for secret in SECRETS {
        assert!(
            rows.iter().all(|row| !row.contains(secret)),
            "{secret} is stored in the open"
        );
    }
    let sealed = rows
        .iter()
        .map(|row| row.matches(SEALED).count())
        .sum::<usize>();
    assert_eq!(sealed, SECRETS.len(), "{rows:#?}");
    assert_eq!(read_back(&store, &seeded).await.unwrap(), SECRETS);
}

/// The sealed values among `rows`.
fn sealed_values(rows: &[String]) -> Vec<String> {
    rows.iter()
        .flat_map(|row| row.match_indices(SEALED).map(move |(at, _)| &row[at..]))
        .map(|from| from.split('"').next().unwrap_or_default().to_owned())
        .collect()
}

#[tokio::test]
async fn secrets_are_sealed_anew_when_their_rows_are_written_again() {
    let base = fresh_store().await;
    let store = sealed_store(&base, &TestKey::generate("current"));
    let seeded = seed(&store, "acme").await;
    let mut conn = base.pool().begin().await.unwrap();
    let before = sealed_values(&rows_of(&mut conn, seeded.tenant).await);
    conn.rollback().await.unwrap();

    let tx = store.begin(seeded.realm.tenant()).await.unwrap();
    let realm = tx.realms().get(seeded.realm).await.unwrap().unwrap();
    tx.realms().update(realm).await.unwrap();
    let provider = tx
        .identity_providers()
        .get_by_alias(seeded.realm, &parse(PROVIDER))
        .await
        .unwrap()
        .unwrap();
    tx.identity_providers().update(provider).await.unwrap();
    let component = tx
        .components()
        .get(seeded.realm, seeded.component)
        .await
        .unwrap()
        .unwrap();
    tx.components().update(component).await.unwrap();
    let credential = tx
        .credentials()
        .get(seeded.realm, seeded.credential)
        .await
        .unwrap()
        .unwrap();
    tx.credentials().update(credential).await.unwrap();
    let key = tx
        .keys()
        .get(seeded.realm, seeded.key)
        .await
        .unwrap()
        .unwrap();
    tx.keys().update(key).await.unwrap();
    let identity = tx
        .federated_identities()
        .get(seeded.realm, seeded.user, &parse(PROVIDER))
        .await
        .unwrap()
        .unwrap();
    tx.federated_identities().update(identity).await.unwrap();
    tx.commit().await.unwrap();

    let mut conn = base.pool().begin().await.unwrap();
    let rows = rows_of(&mut conn, seeded.tenant).await;
    let after = sealed_values(&rows);
    assert_eq!(after.len(), SECRETS.len(), "{rows:#?}");
    assert_eq!(
        after
            .iter()
            .filter(|sealed| before.contains(sealed))
            .count(),
        1,
        "all but the key material, which an update compares and keeps, sealed anew"
    );
    assert!(
        SECRETS
            .iter()
            .all(|secret| rows.iter().all(|row| !row.contains(secret)))
    );
    assert_eq!(read_back(&store, &seeded).await.unwrap(), SECRETS);
}

#[tokio::test]
async fn tenants_cannot_open_each_others_secrets() {
    let base = fresh_store().await;
    let store = sealed_store(&base, &TestKey::generate("current"));
    let first = seed(&store, "acme").await;
    let second = seed(&store, "globex").await;

    let mut conn = base.pool().begin().await.unwrap();
    bind_tenant(&mut conn, first.tenant).await;
    let settings = scalars::<serde_json::Value>(
        &mut conn,
        &Query::select()
            .column(Name::new(SETTINGS))
            .from(Name::new(REALMS))
            .to_owned(),
    )
    .await
    .remove(0);
    conn.rollback().await.unwrap();
    let mut conn = base.pool().begin().await.unwrap();
    bind_tenant(&mut conn, second.tenant).await;
    scalars::<String>(
        &mut conn,
        &Query::update()
            .table(Name::new(REALMS))
            .value(Name::new(SETTINGS), settings)
            .returning_col(Name::new(NAME))
            .to_owned(),
    )
    .await;
    conn.commit().await.unwrap();

    let tx = store.begin(second.realm.tenant()).await.unwrap();
    assert_eq!(
        kind(tx.realms().get(second.realm).await),
        Some(ErrorKind::Encryption)
    );
}

#[tokio::test]
async fn changed_or_unkeyed_secrets_do_not_open() {
    let base = fresh_store().await;
    let key = TestKey::generate("current");
    let store = sealed_store(&base, &key);
    let seeded = seed(&store, "acme").await;

    let mut conn = base.pool().begin().await.unwrap();
    bind_tenant(&mut conn, seeded.tenant).await;
    let token = Name::new(TOKEN);
    let stored = scalars::<String>(
        &mut conn,
        &Query::select()
            .column(token.clone())
            .from(Name::new(FEDERATED_IDENTITIES))
            .to_owned(),
    )
    .await
    .remove(0);
    let flipped = if stored.ends_with('A') { 'B' } else { 'A' };
    let changed = [&stored[..stored.len() - 1], &flipped.to_string()].concat();
    scalars::<String>(
        &mut conn,
        &Query::update()
            .table(Name::new(FEDERATED_IDENTITIES))
            .value(token.clone(), changed)
            .returning_col(token)
            .to_owned(),
    )
    .await;
    conn.commit().await.unwrap();
    assert_eq!(
        kind(read_back(&store, &seeded).await),
        Some(ErrorKind::Encryption),
        "a changed secret"
    );

    let unkeyed = PgStore::new(base.pool().clone());
    let tx = unkeyed.begin(seeded.realm.tenant()).await.unwrap();
    assert_eq!(
        kind(tx.realms().get(seeded.realm).await),
        Some(ErrorKind::Encryption),
        "a store without key encryption keys"
    );
    let other =
        PgStore::new(base.pool().clone()).with_encryption(keys(&TestKey::generate("other")));
    assert_eq!(
        kind(other.begin(seeded.realm.tenant()).await),
        Some(ErrorKind::Encryption),
        "the data key's key encryption key is not configured"
    );
    let rotated = PgStore::new(base.pool().clone()).with_encryption(
        keys(&TestKey::generate("next"))
            .with_previous(Arc::clone(&key) as Arc<dyn kc_storage::KeyEncryptionKey>),
    );
    let tx = rotated.begin(seeded.realm.tenant()).await.unwrap();
    assert!(
        tx.realms().get(seeded.realm).await.unwrap().is_some(),
        "a previous key encryption key still unwraps"
    );
}

#[tokio::test]
async fn secrets_stored_in_the_open_are_read_and_sealed_once_written() {
    let base = fresh_store().await;
    let unkeyed = PgStore::new(base.pool().clone());
    let seeded = seed(&unkeyed, "acme").await;
    let store = sealed_store(&base, &TestKey::generate("current"));
    assert_eq!(read_back(&store, &seeded).await.unwrap(), SECRETS);

    let tx = store.begin(seeded.realm.tenant()).await.unwrap();
    let identity = tx
        .federated_identities()
        .get(seeded.realm, seeded.user, &parse(PROVIDER))
        .await
        .unwrap()
        .unwrap();
    tx.federated_identities().update(identity).await.unwrap();
    tx.commit().await.unwrap();
    let mut conn = base.pool().begin().await.unwrap();
    let rows = rows_of(&mut conn, seeded.tenant).await;
    assert!(rows.iter().all(|row| !row.contains(BROKER_TOKEN)));
    assert!(
        rows.iter().any(|row| row.contains(SMTP_PASSWORD)),
        "not written again"
    );
}

async fn data_keys(conn: &mut PgConnection) -> i64 {
    scalars::<i64>(
        conn,
        &Query::select()
            .expr(Expr::col(sea_query::Asterisk).count())
            .from(Name::new(DATA_KEYS))
            .to_owned(),
    )
    .await
    .remove(0)
}

#[tokio::test]
async fn deleting_a_tenant_deletes_its_data_keys() {
    let base = fresh_store().await;
    let store = sealed_store(&base, &TestKey::generate("current"));
    let seeded = seed(&store, "acme").await;
    let mut conn = base.pool().begin().await.unwrap();
    bind_tenant(&mut conn, seeded.tenant).await;
    assert_eq!(data_keys(&mut conn).await, 1);
    conn.rollback().await.unwrap();

    let sys = store.begin_system().await.unwrap();
    assert!(sys.tenants().delete(seeded.tenant).await.unwrap());
    sys.commit().await.unwrap();
    let mut conn = base.pool().begin().await.unwrap();
    bind_tenant(&mut conn, seeded.tenant).await;
    assert_eq!(data_keys(&mut conn).await, 0);
    assert_eq!(
        kind(store.begin(seeded.realm.tenant()).await),
        Some(ErrorKind::NotFound)
    );
}

#[tokio::test]
async fn a_tenant_created_anew_seals_with_a_data_key_of_its_own() {
    let base = fresh_store().await;
    let key = TestKey::generate("current");
    let store = sealed_store(&base, &key);
    let seeded = seed(&store, "acme").await;
    let sys = store.begin_system().await.unwrap();
    assert!(sys.tenants().delete(seeded.tenant).await.unwrap());
    let tenant = sys
        .tenants()
        .create(Tenant::new(seeded.tenant, parse("acme"), at()))
        .await
        .unwrap();
    sys.commit().await.unwrap();

    let tx = store.begin(tenant.context()).await.unwrap();
    let realm = tx
        .realms()
        .create(Realm {
            identifier_secret: Some(Secret::new(IDENTIFIER_SECRET)),
            ..Realm::new(RealmId::generate(), tenant.context(), parse("main"))
        })
        .await
        .unwrap()
        .context();
    tx.commit().await.unwrap();
    let restarted = sealed_store(&base, &key);
    let tx = restarted.begin(tenant.context()).await.unwrap();
    assert_eq!(
        tx.realms()
            .get(realm)
            .await
            .unwrap()
            .unwrap()
            .identifier_secret,
        Some(Secret::new(IDENTIFIER_SECRET)),
        "sealed with the data key the tenant has now"
    );
}

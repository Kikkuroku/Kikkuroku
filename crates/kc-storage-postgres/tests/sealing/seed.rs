//! A tenant holding every kind of secret, and its secrets read back.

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
use kc_storage::{StorageError, Store};

pub(super) const SMTP_PASSWORD: &str = "smtp-Pa55-7qX9";
pub(super) const IDENTIFIER_SECRET: &str = "ident-S3cret-4Lb2";
pub(super) const PROVIDER_SECRET: &str = "idp-S3cret-9Hk1";
pub(super) const BIND_PASSWORD: &str = "ldap-Bind-2Wm8";
pub(super) const OTP_SEED: &str = "OTPSEEDJBSWY3DPE";
pub(super) const KEY_MATERIAL: &str = "hmac-K3y-8Jd5";
pub(super) const BROKER_TOKEN: &str = "broker-T0ken-3Zq6";
pub(super) const SECRETS: [&str; 7] = [
    SMTP_PASSWORD,
    IDENTIFIER_SECRET,
    PROVIDER_SECRET,
    BIND_PASSWORD,
    OTP_SEED,
    KEY_MATERIAL,
    BROKER_TOKEN,
];
pub(super) const SEALED: &str = "$kc-sealed$";
pub(super) const PROVIDER: &str = "corp";
pub(super) const REALMS: &str = "realms";
pub(super) const NAME: &str = "name";
pub(super) const SETTINGS: &str = "settings";
pub(super) const FEDERATED_IDENTITIES: &str = "federated_identities";
pub(super) const TOKEN: &str = "token";
pub(super) const DATA_KEYS: &str = "data_keys";

pub(super) fn at() -> Timestamp {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0)
        .single()
        .expect("valid timestamp")
}

pub(super) fn parse<T: std::str::FromStr<Err: std::fmt::Debug>>(raw: &str) -> T {
    raw.parse().expect("valid test value")
}

/// What a seeded tenant's secrets are found by.
pub(super) struct Seeded {
    pub(super) tenant: TenantId,
    pub(super) realm: RealmContext,
    pub(super) user: UserId,
    pub(super) component: ComponentId,
    pub(super) credential: CredentialId,
    pub(super) key: RealmKeyId,
}

pub(super) fn smtp() -> SmtpSettings {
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

pub(super) fn directory() -> LdapFederation {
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

pub(super) fn otp() -> CredentialData {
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
pub(super) async fn seed(store: &dyn Store, name: &str) -> Seeded {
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

/// The secrets of `seeded` as `store` reads them back.
pub(super) async fn read_back(
    store: &dyn Store,
    seeded: &Seeded,
) -> Result<Vec<String>, StorageError> {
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

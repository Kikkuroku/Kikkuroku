//! A tenant holding every kind of secret.

use std::time::Duration;

use kc_model::realm::{OtpAlgorithm, OtpDigits, SmtpAuth, SmtpEncryption, SmtpSettings};
use kc_model::{
    AuthenticationSession, AuthenticationSessionId, AuthorizationRequest, Client, ClientId,
    Component, ComponentId, Credential, CredentialData, CredentialId, FederatedIdentity,
    IdentityProvider, IdentityProviderId, KeyAlgorithm, KeyMaterial, LdapAttribute, LdapBind,
    LdapBindName, LdapConnection, LdapDn, LdapFederation, LdapScope, LdapUrl, LdapUsers,
    OidcProviderConfig, OtpCredential, OtpMode, OutgoingEmail, OutgoingEmailId,
    ProviderClientAuthentication, Realm, RealmContext, RealmId, RealmKey, RealmKeyId, Secret,
    SecretHash, Tenant, TenantId, User, UserId,
};
use kc_storage::{Store, TenantTransaction};

use super::secrets::{
    BIND_PASSWORD, BROKER_TOKEN, BROWSER_BINDING, IDENTIFIER_SECRET, KEY_MATERIAL, LOGIN_DAYS,
    MAIL_HTML, MAIL_SUBJECT, MAIL_TEXT, OTP_SEED, PROVIDER, PROVIDER_SECRET, SETUP_NOTE,
    SETUP_SEED, SMTP_PASSWORD, at, parse,
};

/// What a seeded tenant's secrets are found by.
pub(super) struct Seeded {
    pub(super) tenant: TenantId,
    pub(super) realm: RealmContext,
    pub(super) user: UserId,
    pub(super) component: ComponentId,
    pub(super) credential: CredentialId,
    pub(super) key: RealmKeyId,
    pub(super) email: OutgoingEmailId,
    pub(super) login: AuthenticationSessionId,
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
/// realm key material, a brokered token, a queued e-mail and a login's secret note.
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
    let email = queue_mail(tx.as_ref(), realm).await;
    let login = start_login(tx.as_ref(), realm).await;
    tx.commit().await.unwrap();
    Seeded {
        tenant: tenant.id,
        realm,
        user,
        component,
        credential,
        key,
        email,
        login,
    }
}

async fn queue_mail(tx: &dyn TenantTransaction, realm: RealmContext) -> OutgoingEmailId {
    tx.outgoing_emails()
        .enqueue(OutgoingEmail::new(
            OutgoingEmailId::generate(),
            realm,
            parse("jane@example.com"),
            MAIL_SUBJECT,
            MAIL_TEXT,
            MAIL_HTML,
            at(),
        ))
        .await
        .unwrap()
        .id
}

/// A login setting up a code generator, its seed kept as a secret note.
async fn start_login(tx: &dyn TenantTransaction, realm: RealmContext) -> AuthenticationSessionId {
    let client = tx
        .clients()
        .create(Client::new(ClientId::generate(), realm, parse("web-app")))
        .await
        .unwrap()
        .id;
    tx.authentication_sessions()
        .create(
            AuthenticationSession::new(
                AuthenticationSessionId::generate(),
                realm,
                SecretHash::from_phc(BROWSER_BINDING).unwrap(),
                client,
                AuthorizationRequest::openid_connect(parse("https://app.example/callback")),
                at(),
                at() + kc_model::TimeDelta::days(LOGIN_DAYS),
            )
            .with_secret_note(SETUP_NOTE, Secret::new(SETUP_SEED)),
        )
        .await
        .unwrap()
        .id
}

//! A seeded tenant's secrets as a store reads them back.

use kc_model::realm::SmtpAuth;
use kc_model::{CredentialData, KeyMaterial, LdapBind, ProviderClientAuthentication};
use kc_storage::{StorageError, Store};

use super::secrets::{PROVIDER, SETUP_NOTE, at, parse};
use super::seed::Seeded;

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
    let email = tx
        .outgoing_emails()
        .get(seeded.realm, seeded.email)
        .await?
        .unwrap();
    let login = tx
        .authentication_sessions()
        .get(seeded.realm, seeded.login, at())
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
        email.subject.expose().to_owned(),
        email.text.expose().to_owned(),
        email.html.expose().to_owned(),
        login.secret_notes[SETUP_NOTE].expose().to_owned(),
    ])
}

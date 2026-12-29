use std::collections::BTreeSet;

use kc_model::{Client, ContentEncryptionAlgorithm, JweAlgorithms, KeyManagementAlgorithm};

use crate::vocabulary::client_policy as refusal;

use super::executor::{PolicyExecutor, required, with_oidc};
use super::{PolicyEvent, Setup};

/// Content is encrypted for and by clients only with the allowed algorithms.
pub(super) struct EncryptionAlgorithms<'a> {
    pub(super) key_management: &'a BTreeSet<KeyManagementAlgorithm>,
    pub(super) content: &'a BTreeSet<ContentEncryptionAlgorithm>,
    pub(super) auto_configure: bool,
}

impl EncryptionAlgorithms<'_> {
    fn allows(&self, algorithms: JweAlgorithms) -> bool {
        self.key_management.contains(&algorithms.key_management)
            && self.content.contains(&algorithms.content)
    }

    /// The first allowed algorithms, when each list names one.
    fn first(&self) -> Option<JweAlgorithms> {
        Some(JweAlgorithms {
            key_management: *self.key_management.first()?,
            content: *self.content.first()?,
        })
    }
}

impl PolicyExecutor for EncryptionAlgorithms<'_> {
    fn configured(&self, client: Client, _: &Setup<'_>) -> Client {
        if !self.auto_configure {
            return client;
        }
        with_oidc(client, |settings| kc_model::OidcSettings {
            request_objects: kc_model::RequestObjects {
                encryption: settings.request_objects.encryption.or(self.first()),
                ..settings.request_objects
            },
            ..settings
        })
    }

    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        let PolicyEvent::Configure { client, .. } = event else {
            return Ok(());
        };
        let allowed = client.oidc().is_none_or(|settings| {
            let request_objects = settings.request_objects.encryption;
            request_objects.is_some()
                && [
                    settings.encryption.id_token,
                    settings.encryption.userinfo,
                    request_objects,
                ]
                .into_iter()
                .flatten()
                .all(|algorithms| self.allows(algorithms))
        });
        required(allowed, refusal::ENCRYPTION)
    }
}

#[cfg(test)]
mod tests {
    use kc_crypto::hash_secret;
    use kc_model::realm::UpdaterContext;
    use kc_model::{
        ClientEncryption, ClientId, OidcSettings, RealmId, RequestObjects, TenantContext, TenantId,
        Timestamp,
    };

    use super::*;

    const GCM: JweAlgorithms = JweAlgorithms {
        key_management: KeyManagementAlgorithm::RsaOaep256,
        content: ContentEncryptionAlgorithm::A256Gcm,
    };
    const CBC: JweAlgorithms = JweAlgorithms {
        key_management: KeyManagementAlgorithm::RsaOaep256,
        content: ContentEncryptionAlgorithm::A128CbcHs256,
    };

    fn client(id_token: Option<JweAlgorithms>, request_objects: Option<JweAlgorithms>) -> Client {
        let client = Client::new(
            ClientId::generate(),
            TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            "app".parse().unwrap(),
        );
        let settings = client.oidc().cloned().unwrap_or_default();
        client.with_oidc(OidcSettings {
            encryption: ClientEncryption {
                id_token,
                ..ClientEncryption::default()
            },
            request_objects: RequestObjects {
                encryption: request_objects,
                ..RequestObjects::default()
            },
            ..settings
        })
    }

    #[test]
    fn clients_encrypt_only_with_the_allowed_algorithms() {
        let key_management = BTreeSet::from([KeyManagementAlgorithm::RsaOaep256]);
        let content = BTreeSet::from([
            ContentEncryptionAlgorithm::A128Gcm,
            ContentEncryptionAlgorithm::A256Gcm,
        ]);
        let executor = |auto_configure| EncryptionAlgorithms {
            key_management: &key_management,
            content: &content,
            auto_configure,
        };
        let check = |client: &Client| {
            executor(false).check(&PolicyEvent::Configure {
                client,
                context: UpdaterContext::Administrator,
            })
        };
        assert!(check(&client(Some(GCM), Some(GCM))).is_ok());
        assert_eq!(
            check(&client(Some(CBC), Some(GCM))),
            Err(refusal::ENCRYPTION)
        );
        assert_eq!(check(&client(None, None)), Err(refusal::ENCRYPTION));

        let fresh_secret = hash_secret("fresh");
        let setup = Setup {
            context: UpdaterContext::Administrator,
            now: Timestamp::now(),
            fresh_secret: &fresh_secret,
        };
        let configured = executor(true).configured(client(None, None), &setup);
        assert_eq!(
            configured
                .oidc()
                .and_then(|settings| settings.request_objects.encryption),
            Some(JweAlgorithms {
                key_management: KeyManagementAlgorithm::RsaOaep256,
                content: ContentEncryptionAlgorithm::A128Gcm,
            })
        );
        assert!(check(&configured).is_ok());
    }
}

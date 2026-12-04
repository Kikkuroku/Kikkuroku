use url::Url;

use super::{Client, ClientAuthentication, JwksSource};

impl JwksSource {
    /// Where the keys are fetched from, unless they are stored with the client.
    #[must_use]
    pub const fn url(&self) -> Option<&Url> {
        match self {
            Self::Url(url) => Some(url),
            Self::Inline(_) => None,
        }
    }
}

impl ClientAuthentication {
    /// The keys the client authenticates with, unless it uses none.
    #[must_use]
    pub const fn keys(&self) -> Option<&JwksSource> {
        match self {
            Self::PrivateKeyJwt(source) | Self::SelfSignedTlsClientAuth(source) => Some(source),
            Self::None | Self::ClientSecret(_) | Self::TlsClientAuth(_) => None,
        }
    }
}

impl Client {
    /// Every URL the client names for the server to send browsers or its own requests to: its
    /// pages, redirect and logout URLs, the notification endpoint of backchannel
    /// authentication, and the URLs of its authentication and encryption keys. Whatever
    /// vouches for a client's URLs reads them here.
    pub fn named_urls(&self) -> impl Iterator<Item = &Url> {
        let settings = self.oidc();
        let keys = self
            .authentication
            .keys()
            .into_iter()
            .chain(settings.and_then(|settings| settings.encryption.keys.as_ref()))
            .filter_map(JwksSource::url);
        let registered = settings.into_iter().flat_map(|settings| {
            settings
                .redirect_uris
                .iter()
                .chain(&settings.post_logout_redirect_uris)
                .chain(&settings.frontchannel_logout_url)
                .chain(
                    settings
                        .backchannel_logout
                        .as_ref()
                        .map(|logout| &logout.url),
                )
                .chain(&settings.ciba.notification_endpoint)
        });
        self.root_url
            .iter()
            .chain(&self.home_url)
            .chain(registered)
            .chain(keys)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{BackchannelLogout, ClientCiba, ClientEncryption, OidcSettings};
    use super::*;
    use crate::context::TenantContext;
    use crate::ids::{ClientId, RealmId, TenantId};
    use crate::names::ClientIdentifier;

    const NAMED: [&str; 9] = [
        "https://app.example/",
        "https://app.example/home",
        "https://app.example/callback",
        "https://app.example/bye",
        "https://app.example/logout/front",
        "https://app.example/logout/back",
        "https://app.example/ciba",
        "https://keys.example/authentication",
        "https://keys.example/encryption",
    ];

    #[test]
    fn every_url_of_a_client_is_named() {
        let [
            root,
            home,
            redirect,
            bye,
            front,
            back,
            ciba,
            authentication,
            encryption,
        ] = NAMED.map(|url| Url::parse(url).unwrap());
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let client = Client {
            root_url: Some(root),
            home_url: Some(home),
            ..Client::new(
                ClientId::generate(),
                realm,
                ClientIdentifier::parse("web").unwrap(),
            )
        }
        .with_authentication(ClientAuthentication::PrivateKeyJwt(JwksSource::Url(
            authentication,
        )))
        .with_oidc(OidcSettings {
            redirect_uris: [redirect].into(),
            post_logout_redirect_uris: [bye].into(),
            frontchannel_logout_url: Some(front),
            backchannel_logout: Some(BackchannelLogout {
                url: back,
                session_required: true,
                revoke_offline_sessions: false,
            }),
            ciba: ClientCiba {
                delivery_mode: None,
                notification_endpoint: Some(ciba),
            },
            encryption: ClientEncryption {
                keys: Some(JwksSource::Url(encryption)),
                ..ClientEncryption::default()
            },
            ..OidcSettings::default()
        });
        let named: Vec<&str> = client.named_urls().map(Url::as_str).collect();
        assert_eq!(named, NAMED);
    }

    #[test]
    fn stored_keys_name_no_url() {
        let inline = JwksSource::Inline(String::new());
        assert_eq!(inline.url(), None);
        assert_eq!(ClientAuthentication::None.keys(), None);
        assert_eq!(
            ClientAuthentication::SelfSignedTlsClientAuth(inline.clone()).keys(),
            Some(&inline)
        );
    }
}

use kc_login::Login;
use kc_theme::{Links, LocaleLink, ProviderLink};

/// The links of a flow page.
pub(super) struct FlowLinks {
    pub(super) login: String,
    pub(super) registration: Option<String>,
    pub(super) reset_credentials: Option<String>,
    pub(super) identity_providers: Vec<ProviderButton>,
    pub(super) locales: Vec<LocaleChoice>,
}

/// The page in a locale the realm offers.
pub(super) struct LocaleChoice {
    pub(super) tag: String,
    pub(super) url: String,
    pub(super) current: bool,
}

/// A button of the login page for an identity provider.
pub(super) struct ProviderButton {
    pub(super) name: String,
    pub(super) url: String,
}

impl FlowLinks {
    pub(super) fn buttons(&self) -> Vec<ProviderLink<'_>> {
        self.identity_providers
            .iter()
            .map(|button| ProviderLink {
                name: &button.name,
                url: &button.url,
            })
            .collect()
    }

    pub(super) fn locale_links(&self) -> Vec<LocaleLink<'_>> {
        self.locales
            .iter()
            .map(|choice| LocaleLink {
                tag: &choice.tag,
                url: &choice.url,
                current: choice.current,
            })
            .collect()
    }

    /// The links of `login`'s page.
    pub(super) fn view<'a>(
        &'a self,
        buttons: &'a [ProviderLink<'a>],
        locales: &'a [LocaleLink<'a>],
        login: &Login,
    ) -> Links<'a> {
        Links {
            locales,
            login: Some(&self.login),
            registration: self.registration.as_deref(),
            reset_credentials: self.reset_credentials.as_deref(),
            identity_providers: buttons,
            cancellable: login.cancellable,
            restart: login.restartable,
            another_way: login.another_way,
        }
    }
}

use kc_model::Realm;
use kc_model::validation::Validated;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::RealmDocument;
use super::applying::Applying;
use crate::representation::settings::{
    AccountSettingsRepresentation, AcrLevelsRepresentation, AdminSettingsRepresentation,
    BruteForceRepresentation, ClientPoliciesRepresentation, EventSettingsRepresentation,
    LocaleSettingsRepresentation, LoginSettingsRepresentation, OAuthPoliciesRepresentation,
    OtpPolicyRepresentation, PasswordPolicyRepresentation, SecurityHeadersRepresentation,
    SessionSettingsRepresentation, SettingsGroup, ThemeSettingsRepresentation,
    TokenSettingsRepresentation, UserProfileRepresentation, WebAuthnSettingsRepresentation,
};
use crate::vocabulary::document::{self as member, settings as group};

/// The realm's settings by group, each as its admin endpoint below `settings/` shows it. A group
/// the document leaves out keeps the realm's.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SettingsDocument {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<LoginSettingsRepresentation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sessions: Option<SessionSettingsRepresentation>,
    /// `revokedBefore` never moves back: the later of the document's and the realm's stays.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<TokenSettingsRepresentation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brute_force: Option<BruteForceRepresentation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_policy: Option<PasswordPolicyRepresentation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp_policy: Option<OtpPolicyRepresentation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn: Option<WebAuthnSettingsRepresentation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events: Option<EventSettingsRepresentation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr_levels: Option<AcrLevelsRepresentation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<AccountSettingsRepresentation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin: Option<AdminSettingsRepresentation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locales: Option<LocaleSettingsRepresentation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_headers: Option<SecurityHeadersRepresentation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth: Option<OAuthPoliciesRepresentation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_policies: Option<ClientPoliciesRepresentation>,
    /// The logo and the panel's picture stay the realm's: images are not part of documents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme: Option<ThemeSettingsRepresentation>,
    /// Custom validators are checked against the components they name, as mappers are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_profile: Option<UserProfileRepresentation>,
}

impl SettingsDocument {
    /// The groups of `realm` that differ from those of `pristine`, a new realm.
    pub fn changed(realm: &Realm, pristine: &Realm) -> Self {
        Self {
            login: changed(realm, pristine, LoginSettingsRepresentation::read),
            sessions: changed(realm, pristine, SessionSettingsRepresentation::read),
            tokens: changed(realm, pristine, TokenSettingsRepresentation::read),
            brute_force: changed(realm, pristine, BruteForceRepresentation::read),
            password_policy: changed(realm, pristine, PasswordPolicyRepresentation::read),
            otp_policy: changed(realm, pristine, OtpPolicyRepresentation::read),
            webauthn: changed(realm, pristine, WebAuthnSettingsRepresentation::read),
            events: changed(realm, pristine, EventSettingsRepresentation::read),
            acr_levels: changed(realm, pristine, AcrLevelsRepresentation::read),
            account: changed(realm, pristine, AccountSettingsRepresentation::read),
            admin: changed(realm, pristine, AdminSettingsRepresentation::read),
            locales: changed(realm, pristine, LocaleSettingsRepresentation::read),
            security_headers: changed(realm, pristine, SecurityHeadersRepresentation::read),
            oauth: changed(realm, pristine, OAuthPoliciesRepresentation::read),
            client_policies: changed(realm, pristine, ClientPoliciesRepresentation::read),
            theme: changed(realm, pristine, shown_theme),
            user_profile: changed(realm, pristine, UserProfileRepresentation::read),
        }
    }

    /// `realm` with the groups the document holds, refused on `<group>.<field>`.
    pub fn apply(self, realm: Realm) -> Validated<Realm> {
        let tokens = self.tokens.map(|tokens| never_earlier(tokens, &realm));
        Applying::to(realm)
            .then(group::LOGIN, replaced(self.login))
            .then(group::SESSIONS, replaced(self.sessions))
            .then(group::TOKENS, replaced(tokens))
            .then(group::BRUTE_FORCE, replaced(self.brute_force))
            .then(group::PASSWORD_POLICY, replaced(self.password_policy))
            .then(group::OTP_POLICY, replaced(self.otp_policy))
            .then(group::WEBAUTHN, replaced(self.webauthn))
            .then(group::EVENTS, replaced(self.events))
            .then(group::ACR_LEVELS, replaced(self.acr_levels))
            .then(group::ACCOUNT, replaced(self.account))
            .then(group::ADMIN, replaced(self.admin))
            .then(group::LOCALES, replaced(self.locales))
            .then(group::SECURITY_HEADERS, replaced(self.security_headers))
            .then(group::OAUTH, replaced(self.oauth))
            .then(group::CLIENT_POLICIES, replaced(self.client_policies))
            .then(group::THEME, replaced(self.theme))
            .then(group::USER_PROFILE, replaced(self.user_profile))
            .done()
    }

    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

impl RealmDocument {
    /// `realm` with the document's realm representation and settings, refused on `realm.*` and
    /// `settings.*`.
    pub(crate) fn configured(&self, realm: Realm) -> Validated<Realm> {
        Applying::to(realm)
            .then(member::REALM, |realm| self.realm.clone().apply(realm))
            .then(member::SETTINGS, |realm| self.settings.clone().apply(realm))
            .done()
    }
}

fn changed<G: PartialEq>(realm: &Realm, pristine: &Realm, read: impl Fn(&Realm) -> G) -> Option<G> {
    Some(read(realm)).filter(|group| *group != read(pristine))
}

fn shown_theme(realm: &Realm) -> ThemeSettingsRepresentation {
    ThemeSettingsRepresentation {
        logo: None,
        panel: None,
        ..ThemeSettingsRepresentation::read(realm)
    }
}

fn replaced<G: SettingsGroup>(group: Option<G>) -> impl FnOnce(Realm) -> Validated<Realm> {
    move |realm| match group {
        Some(group) => group.apply(realm),
        None => Ok(realm),
    }
}

/// `tokens` revoking no later than `realm` does, so that an older document does not make
/// revoked tokens valid again.
fn never_earlier(
    tokens: TokenSettingsRepresentation,
    realm: &Realm,
) -> TokenSettingsRepresentation {
    TokenSettingsRepresentation {
        revoked_before: tokens.revoked_before.max(realm.tokens.revoked_before),
        ..tokens
    }
}

#[cfg(test)]
mod tests;

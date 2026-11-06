use kc_authn::Page;

use crate::vocabulary::template;
use crate::{
    FORM_POST_SCRIPT, FRONTCHANNEL_LOGOUT_FORM_SCRIPT, FRONTCHANNEL_LOGOUT_SCRIPT, Next, View,
};

/// The script a view's page embeds, if any.
pub(super) fn script_of(view: View<'_>) -> &'static str {
    match view {
        View::FrontchannelLogout {
            next: Some(Next::Post { .. }),
            ..
        } => FRONTCHANNEL_LOGOUT_FORM_SCRIPT,
        View::FrontchannelLogout { .. } => FRONTCHANNEL_LOGOUT_SCRIPT,
        _ => FORM_POST_SCRIPT,
    }
}

pub(super) fn template_of(page: &Page) -> &'static str {
    match page {
        Page::Login { .. } => template::LOGIN,
        Page::Username { .. } => template::USERNAME,
        Page::Password { .. } => template::PASSWORD,
        Page::Otp { .. } => template::OTP,
        Page::UpdatePassword { .. } => template::UPDATE_PASSWORD,
        Page::ConfigureTotp { .. } => template::CONFIGURE_TOTP,
        Page::Consent { .. } => template::CONSENT,
        Page::Terms => template::TERMS,
        Page::DeleteCredential { .. } => template::DELETE_CREDENTIAL,
        Page::DeleteAccount => template::DELETE_ACCOUNT,
        Page::UpdateProfile { .. } => template::UPDATE_PROFILE,
        Page::JoinOrganization { .. } => template::JOIN_ORGANIZATION,
        Page::SelectOrganization { .. } => template::SELECT_ORGANIZATION,
        Page::SelectAuthenticator { .. } => template::SELECT_AUTHENTICATOR,
        Page::UpdateEmail { .. } => template::UPDATE_EMAIL,
        Page::Register { .. } => template::REGISTER,
        Page::ResetCredentials { .. } => template::RESET_CREDENTIALS,
        Page::HumanCheck { .. } => template::HUMAN_CHECK,
        Page::EmailSent => template::EMAIL_SENT,
        Page::VerifyEmail { .. } => template::VERIFY_EMAIL,
        Page::ReviewProfile { .. } => template::REVIEW_PROFILE,
        Page::ConfirmLink { .. } => template::CONFIRM_LINK_IDP,
        Page::ConfirmCertificate { .. } => template::CONFIRM_CERTIFICATE,
        Page::LinkEmailSent { .. } => template::LINK_EMAIL_IDP,
        Page::SecurityKey { .. } | Page::Passkey { .. } => template::WEBAUTHN_AUTHENTICATE,
        Page::RegisterSecurityKey { .. } | Page::RegisterPasskey { .. } => {
            template::WEBAUTHN_REGISTER
        }
        Page::RecoveryCode { .. } => template::RECOVERY_CODE,
        Page::ConfigureRecoveryCodes { .. } => template::CONFIGURE_RECOVERY_CODES,
        Page::Component(_) => template::COMPONENT,
        _ => template::ERROR,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn front_channel_logout_posts_or_follows_its_next_step() {
        let url = url::Url::parse("https://app.example/cb").unwrap();
        let posting = View::FrontchannelLogout {
            urls: &[],
            next: Some(Next::Post {
                action: &url,
                fields: &[],
            }),
        };
        let following = View::FrontchannelLogout {
            urls: &[],
            next: Some(Next::Redirect(&url)),
        };
        assert_eq!(script_of(posting), FRONTCHANNEL_LOGOUT_FORM_SCRIPT);
        assert_eq!(script_of(following), FRONTCHANNEL_LOGOUT_SCRIPT);
        assert_eq!(script_of(View::LoggedOut), FORM_POST_SCRIPT);
    }

    #[test]
    fn pages_render_with_their_own_template() {
        assert_eq!(template_of(&Page::Terms), template::TERMS);
        assert_eq!(template_of(&Page::EmailSent), template::EMAIL_SENT);
    }
}

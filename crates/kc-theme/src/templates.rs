use crate::vocabulary::{locale, template};

pub(crate) const TEMPLATES: [(&str, &str); 40] = [
    (
        template::REGISTER,
        include_str!("../templates/register.html"),
    ),
    (
        template::RESET_CREDENTIALS,
        include_str!("../templates/reset-credentials.html"),
    ),
    (
        template::HUMAN_CHECK,
        include_str!("../templates/human-check.html"),
    ),
    (
        template::EMAIL_SENT,
        include_str!("../templates/email-sent.html"),
    ),
    (
        template::VERIFY_EMAIL,
        include_str!("../templates/verify-email.html"),
    ),
    (
        template::REVIEW_PROFILE,
        include_str!("../templates/review-profile.html"),
    ),
    (
        template::CONFIRM_LINK_IDP,
        include_str!("../templates/idp-confirm-link.html"),
    ),
    (
        template::CONFIRM_CERTIFICATE,
        include_str!("../templates/x509-confirm.html"),
    ),
    (
        template::LINK_EMAIL_IDP,
        include_str!("../templates/idp-link-email.html"),
    ),
    (template::INFO, include_str!("../templates/info.html")),
    (
        template::CONFIRM_LINK,
        include_str!("../templates/confirm-link.html"),
    ),
    (template::BASE, include_str!("../templates/base.html")),
    (template::MACROS, include_str!("../templates/macros.html")),
    (template::LOGIN, include_str!("../templates/login.html")),
    (
        template::USERNAME,
        include_str!("../templates/username.html"),
    ),
    (
        template::PASSWORD,
        include_str!("../templates/password.html"),
    ),
    (template::OTP, include_str!("../templates/otp.html")),
    (
        template::UPDATE_PASSWORD,
        include_str!("../templates/update-password.html"),
    ),
    (
        template::CONFIGURE_TOTP,
        include_str!("../templates/configure-totp.html"),
    ),
    (template::CONSENT, include_str!("../templates/consent.html")),
    (template::TERMS, include_str!("../templates/terms.html")),
    (
        template::DELETE_CREDENTIAL,
        include_str!("../templates/delete-credential.html"),
    ),
    (
        template::DELETE_ACCOUNT,
        include_str!("../templates/delete-account.html"),
    ),
    (
        template::UPDATE_PROFILE,
        include_str!("../templates/update-profile.html"),
    ),
    (
        template::JOIN_ORGANIZATION,
        include_str!("../templates/join-organization.html"),
    ),
    (
        template::SELECT_ORGANIZATION,
        include_str!("../templates/select-organization.html"),
    ),
    (
        template::UPDATE_EMAIL,
        include_str!("../templates/update-email.html"),
    ),
    (
        template::SELECT_AUTHENTICATOR,
        include_str!("../templates/select-authenticator.html"),
    ),
    (template::DEVICE, include_str!("../templates/device.html")),
    (
        template::DEVICE_APPROVED,
        include_str!("../templates/device-approved.html"),
    ),
    (
        template::WEBAUTHN_AUTHENTICATE,
        include_str!("../templates/webauthn-authenticate.html"),
    ),
    (
        template::WEBAUTHN_REGISTER,
        include_str!("../templates/webauthn-register.html"),
    ),
    (
        template::RECOVERY_CODE,
        include_str!("../templates/recovery-code.html"),
    ),
    (
        template::CONFIGURE_RECOVERY_CODES,
        include_str!("../templates/configure-recovery-codes.html"),
    ),
    (template::ERROR, include_str!("../templates/error.html")),
    (
        template::LOGOUT_CONFIRM,
        include_str!("../templates/logout-confirm.html"),
    ),
    (
        template::FRONTCHANNEL_LOGOUT,
        include_str!("../templates/frontchannel-logout.html"),
    ),
    (
        template::LOGGED_OUT,
        include_str!("../templates/logged-out.html"),
    ),
    (
        template::FORM_POST,
        include_str!("../templates/form-post.html"),
    ),
    (
        template::COMPONENT,
        include_str!("../templates/component.html"),
    ),
];

pub(crate) const BUNDLES: [(&str, &str); 2] = [
    (locale::ENGLISH, include_str!("../messages/en.json")),
    (locale::POLISH, include_str!("../messages/pl.json")),
];

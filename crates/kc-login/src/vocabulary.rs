//! Notes and token types of browser logins.

/// Authentication session notes.
pub mod note {
    /// Set once the flow succeeded and required actions run.
    pub const ACTIONS_PHASE: &str = "actions-phase";
    /// Set when the user asked to be remembered.
    pub const REMEMBER_ME: &str = "remember-me";
    /// The user code of the device the login approves.
    pub const DEVICE_USER_CODE: &str = "device-user-code";
    /// Set once the consent page was shown.
    pub const CONSENT_PHASE: &str = "consent-phase";
    /// Set once the page asking for one of the user's organizations was shown.
    pub const ORGANIZATION_PHASE: &str = "organization-phase";
    /// Set while the delegate a delegation scope names is settled; no page shows it.
    pub const DELEGATION_PHASE: &str = "delegation-phase";
    /// Notes the client session keeps when the login signs the user in.
    pub const FOR_CLIENT_SESSION: [&str; 3] = [
        kc_oidc::vocabulary::note::ORGANIZATIONS,
        kc_oidc::vocabulary::note::DELEGATE,
        kc_oidc::vocabulary::note::DELEGATE_CLIENT,
    ];
    /// The alias of the realm flow the session runs; the browser flow when unset.
    pub const FLOW: &str = "flow";
    /// Set when the session only runs required actions and ends without signing the user in.
    pub const END_AFTER_ACTIONS: &str = "end-after-actions";
    /// The id of the organization invitation the session accepts once the user is known.
    pub const INVITATION: &str = "organization-invitation";
    /// Set once the page asking to join the invitation's organization was shown.
    pub const JOIN_PHASE: &str = "join-phase";
    /// Set when the login was started over the headless API: its challenges are answered
    /// there and never as pages.
    pub const HEADLESS: &str = "headless";
    /// Notes a session keeps when the user switches to another flow: what the login is for.
    pub const KEPT_ACROSS_FLOWS: [&str; 5] = [
        INVITATION,
        kc_authn::vocabulary::note::INVITED_ADDRESS,
        DEVICE_USER_CODE,
        END_AFTER_ACTIONS,
        HEADLESS,
    ];
    pub const SET: &str = "true";
}

/// The consent page.
pub mod consent {
    /// Between a delegation scope's text and the delegate it names.
    pub const DELEGATE_SEPARATOR: &str = ": ";
    /// How long a consent's access lasts, as headless challenges say it.
    pub const SESSION: &str = "session";
    pub const UNTIL_REVOKED: &str = "until_revoked";
}

pub use kc_oidc::vocabulary::action_link as link;

/// Action token types and the aliases their lifespans are configured under.
pub mod action_token {
    /// `typ` of e-mail verification tokens.
    pub const VERIFY_EMAIL_TYPE: &str = "verify-email+jwt";
    /// `typ` of credential reset tokens.
    pub const RESET_CREDENTIALS_TYPE: &str = "reset-credentials+jwt";
    /// `typ` of tokens that let a user complete required actions an administrator chose.
    pub const EXECUTE_ACTIONS_TYPE: &str = "execute-actions+jwt";
    /// `typ` of tokens that invite into an organization.
    pub const ORGANIZATION_INVITATION_TYPE: &str = "org-invite+jwt";
    /// `typ` of tokens that confirm a new e-mail address.
    pub const UPDATE_EMAIL_TYPE: &str = "update-email+jwt";
    /// `typ` of tokens that confirm linking a brokered identity to the user's account.
    pub const VERIFY_ACCOUNT_TYPE: &str = "idp-verify-account+jwt";
    pub const VERIFY_EMAIL: &str = "verify-email";
    pub const RESET_CREDENTIALS: &str = "reset-credentials";
    pub const VERIFY_ACCOUNT: &str = "idp-verify-account-via-email";
    pub const UPDATE_EMAIL: &str = "update-email";
    /// Namespace of the single-use entries that mark tokens as used.
    pub const SINGLE_USE: &str = "action-token";
    /// Random bytes in a token's `jti`.
    pub const ID_BYTES: usize = 16;
}

/// `typ` of the restart cookie's token.
pub const RESTART_TOKEN_TYPE: &str = "restart+jwt";

/// `typ` of the logout confirmation form's token.
pub const LOGOUT_CONFIRMATION_TOKEN_TYPE: &str = "logout-confirmation+jwt";

/// `typ` of the `state` of logouts at identity providers.
pub const BROKER_LOGOUT_STATE_TYPE: &str = "broker-logout+jwt";

/// Namespace of the single-use entries that mark logout states as used.
pub const BROKER_LOGOUT_SINGLE_USE: &str = "broker-logout-state";

/// Random bytes in a logout state's `jti`.
pub const BROKER_LOGOUT_ID_BYTES: usize = 16;

/// Form fields of the pages this crate answers itself.
pub mod field {
    /// The logout confirmation form's token.
    pub const LOGOUT_CONFIRMATION: &str = "confirmation";
    /// The token of the page a form answers.
    pub const FORM_TOKEN: &str = "form_token";
    /// Present when the user starts the login over.
    pub const RESTART: &str = "restart";
}

/// Details of login and logout events.
pub mod event_detail {
    pub const REDIRECT_URI: &str = "redirect_uri";
    /// The client scopes a consent granted, space-delimited.
    pub const GRANTED_SCOPES: &str = "granted_scopes";
    pub use kc_model::vocabulary::event_detail::ORGANIZATION;
    /// Who opened an impersonation link, and where they had signed in.
    pub const IMPERSONATOR: &str = "impersonator";
    pub const IMPERSONATOR_USERNAME: &str = "impersonator_username";
    pub const IMPERSONATOR_TENANT: &str = "impersonator_tenant";
    pub const IMPERSONATOR_REALM: &str = "impersonator_realm";
}

/// `error` values of failed login events.
pub mod event_error {
    pub use kc_model::vocabulary::event_error::INVALID_CREDENTIALS;
    pub const USER_DISABLED: &str = "user_disabled";
    pub const USER_LOCKED: &str = "user_temporarily_disabled";
    pub const UNKNOWN_USER: &str = "user_not_found";
    pub const CREDENTIAL_SETUP_REQUIRED: &str = "credential_setup_required";
    pub const NOT_AUTHENTICATED: &str = "not_authenticated";
    pub const ACCESS_DENIED: &str = "access_denied";
    pub const IDENTITY_PROVIDER_ERROR: &str = "identity_provider_error";
    /// The login reached less than the essential level of authentication asked for.
    pub const UNMET_AUTHENTICATION_REQUIREMENTS: &str = "unmet_authentication_requirements";
}

/// Random bytes in the browser binding secret.
pub const BINDING_BYTES: usize = 32;

/// Random bytes in the single sign-on cookie's secret.
pub const SSO_SECRET_BYTES: usize = 32;

/// Between the session and the step a form token is computed over.
pub const FORM_TOKEN_SEPARATOR: &str = ".";

/// Between the session and the secret of the single sign-on cookie.
pub const SSO_COOKIE_SEPARATOR: &str = ".";

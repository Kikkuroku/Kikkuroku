//! Form field names and message keys of the login pages.

/// Form fields.
pub mod field {
    pub const USERNAME: &str = "username";
    pub const PASSWORD: &str = "password";
    pub const PASSWORD_NEW: &str = "password-new";
    pub const PASSWORD_CONFIRM: &str = "password-confirm";
    pub const OTP: &str = "otp";
    /// The OTP credential whose code the form carries; the first one when absent.
    pub const SELECTED_CREDENTIAL: &str = "selected_credential";
    /// Checked when the user accepts the terms and conditions on the registration form.
    pub const TERMS_ACCEPTED: &str = "terms_accepted";
    /// Where errors of a human check on a form are reported; the answer itself comes in the
    /// field the check's widget names.
    pub const HUMAN_CHECK: &str = "human_check";
    /// Present when the user asks for the other ways to authenticate.
    pub const TRY_ANOTHER_WAY: &str = "try_another_way";
    /// The step of the way to authenticate the user chose.
    pub const AUTHENTICATOR: &str = "authenticator";
    /// Checked ([`CHECKED`]) when the user wants a long-lived single sign-on session.
    pub const REMEMBER_ME: &str = "rememberMe";
    /// Checked ([`CHECKED`]) when a changed way to sign in should sign the user out everywhere
    /// else.
    pub const LOGOUT_SESSIONS: &str = "logout-sessions";
    pub const CHECKED: &str = "on";
    /// [`CONSENT_ACCEPT`] grants consent; anything else denies it.
    pub const CONSENT: &str = "consent";
    pub const CONSENT_ACCEPT: &str = "accept";
    /// [`TERMS_ACCEPT`] accepts the terms; anything else declines them.
    pub const TERMS: &str = "terms";
    pub const TERMS_ACCEPT: &str = "accept";
    /// [`JOIN_ACCEPT`] joins the organization that sent an invitation; anything else declines.
    pub const JOIN: &str = "join";
    pub const JOIN_ACCEPT: &str = "accept";
    /// The alias of the organization the user chose.
    pub const ORGANIZATION: &str = "organization";
    /// WebAuthn responses, base64url as the browser script fills them in.
    pub const CLIENT_DATA_JSON: &str = "clientDataJSON";
    pub const ATTESTATION_OBJECT: &str = "attestationObject";
    pub const AUTHENTICATOR_DATA: &str = "authenticatorData";
    pub const SIGNATURE: &str = "signature";
    pub const CREDENTIAL_ID: &str = "credentialId";
    pub const USER_HANDLE: &str = "userHandle";
    /// The authenticator's transports, separated by
    /// [`TRANSPORTS_SEPARATOR`](super::TRANSPORTS_SEPARATOR).
    pub const TRANSPORTS: &str = "transports";
    /// Set by the browser script when the WebAuthn call failed.
    pub const WEBAUTHN_ERROR: &str = "error";
    /// The name the user gives a new security key or passkey.
    pub const AUTHENTICATOR_LABEL: &str = "authenticatorLabel";
    pub const RECOVERY_CODE: &str = "recoveryCodeInput";
    /// Checked ([`CHECKED`]) once the user saved new recovery codes.
    pub const RECOVERY_CODES_SAVED: &str = "recoveryCodesSaved";
    /// Present when the user cancels an action the client asked for.
    pub const CANCEL_ACTION: &str = "cancel-aia";
    /// [`DELETE_CONFIRM`] deletes what the page names; anything else keeps it.
    pub const DELETE: &str = "delete";
    pub const DELETE_CONFIRM: &str = "confirm";
    /// [`CERTIFICATE_CONTINUE`] signs in with the TLS client certificate; anything else goes on
    /// without it.
    pub const CERTIFICATE: &str = "certificate";
    pub const CERTIFICATE_CONTINUE: &str = "continue";
}

/// Message keys, as in Keycloak's message bundles.
/// Message keys naming the ways to authenticate users may choose from.
pub mod label {
    pub const PASSWORD: &str = "authenticatorPassword";
    pub const OTP: &str = "authenticatorOtp";
    pub const RECOVERY_CODE: &str = "authenticatorRecoveryCode";
    pub const SECURITY_KEY: &str = "authenticatorSecurityKey";
    pub const PASSKEY: &str = "authenticatorPasskey";
}

pub mod message {
    pub const INVALID_CREDENTIALS: &str = "invalidUserMessage";
    pub const ACCOUNT_DISABLED: &str = "accountDisabledMessage";
    pub const ACCOUNT_TEMPORARILY_LOCKED: &str = "accountTemporarilyDisabledMessage";
    pub const INVALID_OTP: &str = "invalidTotpMessage";
    pub const MISSING_USERNAME: &str = "missingUsernameMessage";
    pub const MISSING_PASSWORD: &str = "missingPasswordMessage";
    pub const PASSWORD_MISMATCH: &str = "notMatchPasswordMessage";
    pub const INVALID_CURRENT_PASSWORD: &str = "invalidPasswordExistingMessage";
    pub const PASSWORD_READ_ONLY: &str = "readOnlyPasswordMessage";
    pub const TERMS_REQUIRED: &str = "termsAcceptanceRequired";
    pub const REGISTRATION_NOT_ALLOWED: &str = "registrationNotAllowed";
    pub const HUMAN_CHECK_FAILED: &str = "humanCheckFailed";
    pub const PASSWORD_POLICY: &str = "invalidPasswordGenericMessage";
    pub const SESSION_EXPIRED: &str = "expiredActionMessage";
    pub const AUTHENTICATION_FAILED: &str = "authenticationFailedMessage";
    pub const INVALID_REQUEST: &str = "invalidRequestMessage";
    pub const ACCESS_DENIED: &str = "access-denied";
    pub const EMAIL_SENT: &str = "emailSentMessage";
    pub const RESEND_TOO_SOON: &str = "emailSendCooldownMessage";
    pub const EMAIL_VERIFIED: &str = "emailVerifiedMessage";
    pub const EMAIL_UPDATED: &str = "emailUpdatedMessage";
    pub const ACCOUNT_UPDATED: &str = "accountUpdatedMessage";
    pub const EXPIRED_LINK: &str = "expiredActionTokenMessage";
    pub const IDENTITY_PROVIDER_FAILED: &str = "identityProviderAuthenticationFailedMessage";
    pub const INVALID_WEBAUTHN: &str = "webauthn-error-auth-verification";
    pub const WEBAUTHN_UNAVAILABLE: &str = "webauthn-error-api-get";
    pub const UNREVIEWED_CLIENT: &str = "consentUnreviewedClient";
    pub const WEBAUTHN_REGISTRATION_FAILED: &str = "webauthn-error-register-verification";
    pub const WEBAUTHN_ALREADY_REGISTERED: &str = "webauthn-error-api-invalid-state";
    pub const AUTHENTICATOR_NOT_ALLOWED: &str = "webauthn-error-registration-not-allowed";
    pub const INVALID_RECOVERY_CODE: &str = "recovery-codes-error-invalid";
    pub const RECOVERY_CODES_NOT_SAVED: &str = "recovery-codes-error-not-saved";
    pub const INVITATION_FOR_ANOTHER_ADDRESS: &str = "invitationForAnotherAddressMessage";
    pub const ACCOUNT_DELETED: &str = "userDeletedSuccessfully";
    pub const SESSION_LIMIT_EXCEEDED: &str = "sessionLimitExceeded";
}

/// Details of the events required actions record.
pub mod event_detail {
    pub const CREDENTIAL_TYPE: &str = "credential_type";
    pub const CREDENTIAL_ID: &str = "credential_id";
    pub const CREDENTIAL_LABEL: &str = "credential_user_label";
    pub const USERNAME: &str = "username";
    /// The profile attributes an update changed, separated by
    /// [`EVENT_DETAIL_LIST_SEPARATOR`](super::EVENT_DETAIL_LIST_SEPARATOR).
    pub const UPDATED_ATTRIBUTES: &str = "updated_attributes";
    /// The profile attributes `verify-profile` asked for, separated by
    /// [`EVENT_DETAIL_LIST_SEPARATOR`](super::EVENT_DETAIL_LIST_SEPARATOR).
    pub const FIELDS_TO_UPDATE: &str = "fields_to_update";
    pub const PREVIOUS_EMAIL: &str = "previous_email";
    /// Why an account's e-mail address changed without its user asking.
    pub const REASON: &str = "reason";
    /// [`REASON`]: someone else proved the address theirs, which the account never verified.
    pub const UNVERIFIED_CLAIM_RELEASED: &str = "unverified_claim_released";
    pub const UPDATED_EMAIL: &str = "updated_email";
    /// The failures counted when a lockout began.
    pub const NUM_FAILURES: &str = "num_failures";
    /// When a temporary lockout ends.
    pub const NOT_BEFORE: &str = "not_before";
}

/// Keys of required actions' configurations.
pub mod action_config {
    /// `configure-recovery-codes`: fewer unused codes than this are running low.
    pub const WARNING_THRESHOLD: &str = "warning_threshold";
}

/// Between the values of a list in an event detail.
pub const EVENT_DETAIL_LIST_SEPARATOR: &str = ",";

/// Authentication session notes.
pub mod note {
    /// Alias of the required action whose page is shown.
    pub const REQUIRED_ACTION: &str = "required-action";
    /// Before a flow step's id: the state its component kept, as a JSON object.
    pub const COMPONENT_STATE: &str = "component-state.";
    /// Before a required action's alias: the state its component kept, as a JSON object.
    pub const ACTION_STATE: &str = "component-action-state.";
    /// The TOTP secret offered while the user sets up a code generator.
    pub const TOTP_SECRET: &str = "totp-secret";
    /// The name the user gave on an identifying form.
    pub const ATTEMPTED_USERNAME: &str = "attempted-username";
    /// When the login last sent a verification e-mail, in seconds since the Unix epoch.
    pub const VERIFY_EMAIL_SENT_AT: &str = "verify-email-sent-at";
    /// The id of the user who opened an e-mail link for this login.
    pub const LINK_USER: &str = "link-user";
    /// The challenge of the WebAuthn ceremony the page started.
    pub const WEBAUTHN_CHALLENGE: &str = "webauthn-challenge";
    /// The hashes of the recovery codes shown, separated by
    /// [`CONFIG_LIST_SEPARATOR`](super::CONFIG_LIST_SEPARATOR).
    pub const RECOVERY_CODES: &str = "recovery-codes";
    /// The name the user gave a step that passed them on; later forms fill it in.
    pub const USERNAME_HINT: &str = "username-hint";
    /// The alias of the organization the authorization request names.
    pub const ORGANIZATION_HINT: &str = "organization-hint";
    /// The alias of the organization identity-first login found the login to be for.
    pub const ORGANIZATION: &str = "organization";
    /// Set once the action the client asked for (`kc_action`) was taken up.
    pub const ACTION_REQUESTED: &str = "action-requested";
    /// How the action the client asked for ended (`ActionStatus`).
    pub const ACTION_STATUS: &str = "action-status";
    /// The locale the user picked on the login's pages (`kc_locale`).
    pub const LOCALE: &str = "locale";
    /// The new e-mail address a link was sent to, to confirm the change.
    pub const UPDATE_EMAIL_PENDING: &str = "update-email-pending";
    /// The e-mail address the login was invited for: the only one it registers an account
    /// with.
    pub const INVITED_ADDRESS: &str = "invited-address";
    /// Set while the user sees the other ways to authenticate, to the step whose page they
    /// left.
    pub const CHOOSING_ALTERNATIVE: &str = "choosing-alternative";
}

/// Name the id of the user a registration creates is derived under from its authentication
/// session.
pub(crate) const REGISTERED_USER: &str = "registered-user";

/// How recently users must have authenticated for an application-initiated action to run on
/// their single sign-on session; older sessions authenticate again.
pub const ACTION_MAX_AUTH_AGE: std::time::Duration = kc_model::duration::seconds(300);

/// Between the transports of a WebAuthn response.
pub const TRANSPORTS_SEPARATOR: char = ',';

/// Between the values of a multi-valued step configuration entry.
pub const CONFIG_LIST_SEPARATOR: &str = "##";

/// Keys of the single-use entries logins store: `<namespace>:<user>`.
pub mod single_use {
    pub const SEPARATOR: &str = ":";
    /// A wrong one-time code a user gave within the window; one entry per code.
    pub const WRONG_CODE: &str = "wrong-code";
    /// A link to confirm a new e-mail address went out to the user within the cooldown.
    pub const UPDATE_EMAIL_SENT: &str = "update-email-sent";
}

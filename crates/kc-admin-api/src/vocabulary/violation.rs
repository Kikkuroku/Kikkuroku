//! Message keys and English templates of the admin API's own violations.

/// Keycloak's keys where it refuses the same way, otherwise `error-…` keys.
pub mod key {
    pub const BUILT_IN: &str = "error-built-in";
    pub const SYSTEM_TENANT: &str = "error-system-tenant";
    pub const ADMIN_REALM: &str = "error-admin-realm";
    pub const LAST_SIGNER: &str = "error-last-signer";
    pub const SERVICE_ACCOUNT: &str = "error-service-account";
    pub const FEDERATED_PASSWORD: &str = "error-federated-password";
    pub const ORGANIZATIONS_DISABLED: &str = "error-organizations-disabled";
    pub const ORGANIZATION_DISABLED: &str = "error-organization-disabled";
    pub const UNDELIVERABLE: &str = "error-undeliverable";
    pub const ALREADY_MEMBER: &str = "error-already-member";
    pub const PENDING_INVITATION: &str = "error-pending-invitation";
    pub const RESENT_TOO_SOON: &str = "error-resent-too-soon";
    pub const TOO_MANY_INVITATIONS: &str = "error-too-many-invitations";
    pub const TOO_MANY_PENDING_INVITATIONS: &str = "error-too-many-pending-invitations";
    pub const TOO_MANY_INVITED_ADDRESSES: &str = "error-too-many-invited-addresses";
    pub const CLIENT_GONE: &str = "error-client-gone";
    pub const UNREGISTERED_REDIRECT: &str = "error-unregistered-redirect";
    pub const AMBIGUOUS_REDIRECT: &str = "error-ambiguous-redirect";
    pub const UNLINKED_PROVIDER: &str = "error-unlinked-provider";
    pub const REDIRECT_WITHOUT_PROVIDER: &str = "error-redirect-without-provider";
    pub const NO_EMAIL: &str = "error-no-email";
    pub const DEFAULT_DISABLED: &str = "error-default-disabled";
    pub const CLIENT_FLOW: &str = "error-client-flow";
    pub const WRONG_KIND: &str = "error-wrong-flow-kind";
    pub const UNKNOWN_PROVIDER: &str = "error-unknown-provider";
    pub const UNKNOWN_OPERATION: &str = "error-unknown-operation";
    pub const FORM_AS_STEP: &str = "error-form-as-step";
    pub const CONDITION_OUTSIDE: &str = "error-condition-outside";
    pub const FORM_ACTION_OUTSIDE: &str = "error-form-action-outside";
    pub const NOT_A_FORM_ACTION: &str = "error-not-a-form-action";
    pub const NOT_A_FORM: &str = "error-not-a-form";
    pub const HISTORY_NOT_ADDRESSABLE: &str = "error-history-not-addressable";
    pub const SECRET_REQUIRED: &str = "error-secret-required";
    pub const ONE_KEY_SOURCE: &str = "error-one-key-source";
    pub const NO_SERVICE_ACCOUNT: &str = "error-no-service-account";
    pub const NOT_A_REALM_GROUP: &str = "error-not-a-realm-group";
    pub const UNKNOWN_ATTRIBUTE_GROUP: &str = "error-unknown-attribute-group";
    pub const INPUT_WITHOUT_OPTIONS: &str = "error-input-without-options";
    pub const UNKNOWN_OPTION_LABEL: &str = "error-unknown-option-label";
    pub const INVERTED_BOUNDS: &str = "error-inverted-bounds";
    pub const MULTIVALUED_IDENTITY: &str = "error-multivalued-identity";
    pub const CLIENT_POLICY: &str = "error-client-policy";
    pub const DEFAULT_FOR_ROOT_ATTRIBUTE: &str = "error-default-for-root-attribute";
    pub const INVALID_DEFAULT_VALUE: &str = "error-invalid-default-value";
    pub const BELOW_MIN_LENGTH: &str = "error-below-min-length";
    pub const TOO_LONG_LIFESPAN: &str = "error-too-long-lifespan";
    pub const NOT_A_CURSOR: &str = "error-not-a-cursor";
    pub const OUTDATED: &str = "error-outdated";
    pub const NOT_AN_ENTITY_TAG: &str = "error-not-an-entity-tag";
    pub const POLICY_CYCLE: &str = "error-policy-cycle";
    pub const POLICY_TOO_DEEP: &str = "error-policy-too-deep";
    pub const POLICY_TOO_LARGE: &str = "error-policy-too-large";
    pub const POLICY_IN_USE: &str = "error-policy-in-use";
    pub const NOT_OPENID_CONNECT: &str = "error-not-openid-connect";
    pub const UNKNOWN_SCOPES: &str = "error-unknown-scopes";
    pub const FOREIGN_ORGANIZATION: &str = "error-foreign-organization";
    pub const ADMIN_ROLE_NOT_HELD: &str = "error-admin-role-not-held";
    pub const SUPERIOR: &str = "error-superior";
    pub const REALM_ADMIN_ONLY: &str = "error-realm-admin-only";
    pub const ROLE_NOT_SUPERVISED: &str = "error-role-not-supervised";
    pub const UNSUPERVISED: &str = "error-unsupervised";
    pub const NOT_IMPERSONABLE: &str = "error-not-impersonable";
    pub const IMPERSONATION_DISABLED: &str = "error-impersonation-disabled";
    pub const NO_HOME_URL: &str = "error-no-home-url";
    pub const NO_OWN_SESSION: &str = "error-no-own-session";
    pub const REVERSED_INTERVAL: &str = "error-reversed-interval";
    pub const MISSING_PASSWORD: &str = "missingPasswordMessage";
    pub const UNSUPPORTED_PASSWORD_HASH: &str = "unsupportedPasswordHashMessage";
    pub const MISSING_CREDENTIAL_LABEL: &str = "missingCredentialLabel";
    pub const CREDENTIAL_LABEL_TOO_LONG: &str = "credentialLabelTooLongMessage";
    pub const DANGLING_REFERENCE: &str = "error-dangling-reference";
    pub const QUOTA_REACHED: &str = "error-quota-reached";
    pub const PLAINTEXT_CREDENTIALS: &str = "error-plaintext-credentials";
    pub const UNMAPPED_ACR: &str = "error-unmapped-acr";
    pub const UNUSABLE_KEY: &str = "error-unusable-key";
    pub const MALWARE: &str = "error-malware";
}

/// English messages; `{0}`, `{1}`, … are the arguments.
pub mod template {
    pub const BUILT_IN: &str = "built-in entities cannot be deleted or renamed";
    pub const SYSTEM_TENANT: &str = "the system tenant cannot be suspended or deleted";
    pub const ADMIN_REALM: &str = "the tenant's admin realm cannot be deleted";
    pub const LAST_SIGNER: &str = "the realm would have no active key left for {0}";
    pub const SERVICE_ACCOUNT: &str = "service accounts cannot do this";
    pub const FEDERATED_PASSWORD: &str =
        "the user's password belongs to their user federation provider";
    pub const ORGANIZATIONS_DISABLED: &str = "organizations are disabled in this realm";
    pub const ORGANIZATION_DISABLED: &str = "the organization is disabled";
    pub const UNDELIVERABLE: &str = "e-mails cannot be sent in this realm";
    pub const ALREADY_MEMBER: &str = "the address belongs to a member already";
    pub const PENDING_INVITATION: &str = "the address has a pending invitation; resend it instead";
    pub const RESENT_TOO_SOON: &str = "the invitation was sent a moment ago; resend it later";
    pub const TOO_MANY_PENDING_INVITATIONS: &str =
        "the organization has as many pending invitations as it may hold; revoke some or wait";
    pub const TOO_MANY_INVITED_ADDRESSES: &str =
        "the organization invited as many new addresses as a period allows; invite later";
    pub const TOO_MANY_INVITATIONS: &str =
        "the address got as many invitations as a period allows; invite it later";
    pub const CLIENT_GONE: &str = "the invitation's client no longer exists";
    pub const UNREGISTERED_REDIRECT: &str = "not a redirect URI of the client";
    pub const AMBIGUOUS_REDIRECT: &str =
        "needed: the client has no single redirect URI the organization uses";
    pub const UNLINKED_PROVIDER: &str = "not an identity provider of the organization";
    pub const REDIRECT_WITHOUT_PROVIDER: &str = "redirecting needs an identity provider";
    pub const NO_EMAIL: &str = "requires an e-mail address";
    pub const DEFAULT_DISABLED: &str = "a disabled required action cannot be a default action";
    pub const CLIENT_FLOW: &str = "client authentication flows cannot be bound here";
    pub const WRONG_KIND: &str = "the flow is of another kind";
    pub const UNKNOWN_PROVIDER: &str = "no authenticator is registered under this id";
    pub const UNKNOWN_OPERATION: &str = "this API has no such operation here";
    pub const FORM_AS_STEP: &str = "forms belong to form flows, not to steps";
    pub const CONDITION_OUTSIDE: &str = "conditions belong to conditional sub-flows";
    pub const FORM_ACTION_OUTSIDE: &str = "form actions belong to forms";
    pub const NOT_A_FORM_ACTION: &str = "only form actions can be steps of a form";
    pub const NOT_A_FORM: &str = "not a form";
    pub const HISTORY_NOT_ADDRESSABLE: &str = "password history cannot be addressed";
    pub const SECRET_REQUIRED: &str = "a client switching to secret authentication needs a secret";
    pub const ONE_KEY_SOURCE: &str = "exactly one of jwksUri and jwks is needed";
    pub const NO_SERVICE_ACCOUNT: &str = "the client does not use the client credentials grant";
    pub const NOT_A_REALM_GROUP: &str = "not a group of the realm";
    pub const UNKNOWN_ATTRIBUTE_GROUP: &str = "unknown attribute group";
    pub const INPUT_WITHOUT_OPTIONS: &str =
        "this input offers the values of an options validation, which is missing";
    pub const UNKNOWN_OPTION_LABEL: &str = "labels a value the options validation does not offer";
    pub const INVERTED_BOUNDS: &str = "the minimum lies above the maximum";
    pub const MULTIVALUED_IDENTITY: &str = "username and email take one value";
    pub const CLIENT_POLICY: &str = "a client policy refuses the client: {0}";
    pub const DEFAULT_FOR_ROOT_ATTRIBUTE: &str =
        "username, email, first and last name take no default value";
    pub const INVALID_DEFAULT_VALUE: &str = "the attribute's validations refuse the default value";
    pub const BELOW_MIN_LENGTH: &str = "must not be below the minimum length";
    pub const TOO_LONG_LIFESPAN: &str = "exceeds the longest allowed time";
    pub const NOT_A_CURSOR: &str = "not a cursor of this listing";
    pub const OUTDATED: &str = "the resource changed since it was read; read it again";
    pub const NOT_AN_ENTITY_TAG: &str = "expected * or quoted entity tags";
    pub const POLICY_CYCLE: &str = "an aggregate cannot contain itself";
    pub const POLICY_TOO_DEEP: &str = "aggregates nest at most {0} deep";
    pub const POLICY_TOO_LARGE: &str = "an aggregate decides at most {0} policies";
    pub const POLICY_IN_USE: &str = "an aggregate or a permission names the policy";
    pub const NOT_OPENID_CONNECT: &str =
        "only OpenID Connect clients get tokens and act as resource servers";
    pub const UNKNOWN_SCOPES: &str = "the client has no scopes {0}";
    pub const FOREIGN_ORGANIZATION: &str =
        "the user is a member of none or not all of the organizations the scope names";
    pub const ADMIN_ROLE_NOT_HELD: &str =
        "only realm admins and admins holding them may hand out admin roles";
    pub const SUPERIOR: &str = "the user holds admin roles the actor does not hold";
    pub const REALM_ADMIN_ONLY: &str = "only realm admins may do this";
    pub const ROLE_NOT_SUPERVISED: &str =
        "admins acting through permissions hand out only roles they supervise";
    pub const UNSUPERVISED: &str = "the user holds roles the actor does not supervise";
    pub const NOT_IMPERSONABLE: &str = "disabled users and service accounts are not impersonated";
    pub const IMPERSONATION_DISABLED: &str = "the client does not allow impersonation";
    pub const NO_HOME_URL: &str = "the client has no home URL to open";
    pub const NO_OWN_SESSION: &str =
        "impersonating takes a session the actor signed in to themselves";
    pub const REVERSED_INTERVAL: &str = "the first value must not come after the last";
    pub const MISSING_PASSWORD: &str = "a password is required";
    pub const UNSUPPORTED_PASSWORD_HASH: &str = "no verifier takes this password hash";
    pub const MISSING_CREDENTIAL_LABEL: &str = "a label is required";
    pub const CREDENTIAL_LABEL_TOO_LONG: &str = "the label must be at most {0} characters long";
    pub const DANGLING_REFERENCE: &str = "{0} refers to a role or client that no longer exists";
    pub const QUOTA_REACHED: &str = "the tenant holds as many {0} as its quotas allow";
    pub const PLAINTEXT_CREDENTIALS: &str = "credentials need an encrypted connection";
    pub const UNMAPPED_ACR: &str = "the realm maps no level to this acr value";
    pub const UNUSABLE_KEY: &str = "the key cannot be imported: {0}";
    pub const MALWARE: &str = "the content holds malware ({0})";
}

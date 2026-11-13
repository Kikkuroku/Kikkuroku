//! Keycloak's protocol mappers: their kinds (`protocolMapper`) and configuration keys.

/// The kinds of OpenID Connect mappers with a native counterpart.
pub(crate) mod kind {
    pub(crate) const USER_ATTRIBUTE: &str = "oidc-usermodel-attribute-mapper";
    pub(crate) const USER_PROPERTY: &str = "oidc-usermodel-property-mapper";
    pub(crate) const SESSION_NOTE: &str = "oidc-usersessionmodel-note-mapper";
    pub(crate) const HARDCODED_CLAIM: &str = "oidc-hardcoded-claim-mapper";
    pub(crate) const REALM_ROLES: &str = "oidc-usermodel-realm-role-mapper";
    pub(crate) const CLIENT_ROLES: &str = "oidc-usermodel-client-role-mapper";
    pub(crate) const GROUPS: &str = "oidc-group-membership-mapper";
    pub(crate) const AUDIENCE: &str = "oidc-audience-mapper";
    pub(crate) const AUDIENCE_RESOLVE: &str = "oidc-audience-resolve-mapper";
    pub(crate) const ALLOWED_ORIGINS: &str = "oidc-allowed-origins-mapper";
    pub(crate) const HARDCODED_ROLE: &str = "oidc-hardcoded-role-mapper";
    pub(crate) const ROLE_NAME: &str = "oidc-role-name-mapper";
    pub(crate) const ORGANIZATIONS: &str = "oidc-organization-membership-mapper";
    pub(crate) const SUBJECT: &str = "oidc-sub-mapper";
    pub(crate) const FULL_NAME: &str = "oidc-full-name-mapper";
    pub(crate) const ADDRESS: &str = "oidc-address-mapper";
    pub(crate) const ACR: &str = "oidc-acr-mapper";
    pub(crate) const AMR: &str = "oidc-amr-mapper";
    /// The admin API's audience (Keycloak 26.8.2), in the scope `kc-admin-api`.
    pub(crate) const ADMIN_API_AUDIENCE: &str = "oidc-admin-api-audience-mapper";
    /// `sid`, which tokens of a session always carry here.
    pub(crate) const SESSION_STATE: &str = "oidc-session-state-mapper";
    /// `nonce` in access tokens, for old adapters; not ported.
    pub(crate) const NONCE: &str = "oidc-nonce-backwards-compatible-mapper";
}

/// Keys of a mapper's `config`.
pub(crate) mod config {
    pub(crate) const TRUE: &str = "true";
    pub(crate) const CLAIM_NAME: &str = "claim.name";
    pub(crate) const JSON_TYPE: &str = "jsonType.label";
    pub(crate) const MULTIVALUED: &str = "multivalued";
    pub(crate) const ACCESS_TOKEN: &str = "access.token.claim";
    pub(crate) const ID_TOKEN: &str = "id.token.claim";
    pub(crate) const USERINFO: &str = "userinfo.token.claim";
    pub(crate) const INTROSPECTION: &str = "introspection.token.claim";
    pub(crate) const LIGHTWEIGHT: &str = "lightweight.claim";
    /// The attribute, or for property mappers the property.
    pub(crate) const USER_ATTRIBUTE: &str = "user.attribute";
    pub(crate) const SESSION_NOTE: &str = "user.session.note";
    pub(crate) const CLAIM_VALUE: &str = "claim.value";
    pub(crate) const REALM_ROLE_PREFIX: &str = "usermodel.realmRoleMapping.rolePrefix";
    pub(crate) const CLIENT_ROLE_CLIENT: &str = "usermodel.clientRoleMapping.clientId";
    pub(crate) const CLIENT_ROLE_PREFIX: &str = "usermodel.clientRoleMapping.rolePrefix";
    pub(crate) const FULL_PATH: &str = "full.path";
    pub(crate) const CLIENT_AUDIENCE: &str = "included.client.audience";
    pub(crate) const CUSTOM_AUDIENCE: &str = "included.custom.audience";
    pub(crate) const ROLE: &str = "role";
    pub(crate) const NEW_ROLE_NAME: &str = "new.role.name";
    pub(crate) const ORGANIZATION_ID: &str = "addOrganizationId";
    pub(crate) const ORGANIZATION_ATTRIBUTES: &str = "addOrganizationAttributes";
}

/// Values of `jsonType.label`.
pub(crate) mod json_type {
    pub(crate) const STRING: &str = "String";
    pub(crate) const LONG: &str = "long";
    pub(crate) const INT: &str = "int";
    pub(crate) const BOOLEAN: &str = "boolean";
    pub(crate) const JSON: &str = "JSON";
}

/// The properties of Keycloak's `UserModel` property mappers read.
pub(crate) mod property {
    pub(crate) const ID: &str = "id";
    pub(crate) const USERNAME: &str = "username";
    pub(crate) const EMAIL: &str = "email";
    pub(crate) const EMAIL_VERIFIED: &str = "emailVerified";
    pub(crate) const FIRST_NAME: &str = "firstName";
    pub(crate) const LAST_NAME: &str = "lastName";
    pub(crate) const CREATED_TIMESTAMP: &str = "createdTimestamp";
}

/// Session notes Keycloak's mappers read that are native claims here.
pub(crate) mod session_note {
    /// The time the user of the session authenticated.
    pub(crate) const AUTH_TIME: &str = "AUTH_TIME";
}

/// Keycloak's names of roles in mappers.
pub(crate) mod role {
    /// Between a client's `clientId` and its role's name.
    pub(crate) const CLIENT_SEPARATOR: char = '.';
}

//! The admin API's own violations; [`kc_model::Invalid`] covers those any input may have.

use crate::vocabulary::violation::{key, template};

kc_model::violations! {
    keys: key, templates: template;
    /// Why the admin API refuses a request, beyond invalid values.
    pub enum Refusal {
        /// Built-in clients, roles and flows.
        BuiltIn = BUILT_IN,
        SystemTenant = SYSTEM_TENANT,
        AdminRealm = ADMIN_REALM,
        LastSigner { algorithms: String } = LAST_SIGNER,
        ServiceAccount = SERVICE_ACCOUNT,
        /// A password the user's federation provider owns.
        FederatedPassword = FEDERATED_PASSWORD,
        OrganizationsDisabled = ORGANIZATIONS_DISABLED,
        OrganizationDisabled = ORGANIZATION_DISABLED,
        Undeliverable = UNDELIVERABLE,
        AlreadyMember = ALREADY_MEMBER,
        PendingInvitation = PENDING_INVITATION,
        /// An invitation sent, or sent again, within the resend cooldown.
        ResentTooSoon = RESENT_TOO_SOON,
        /// More invitation mails to one address than a period allows.
        TooManyInvitations = TOO_MANY_INVITATIONS,
        /// As many pending invitations as an organization may hold.
        TooManyPendingInvitations = TOO_MANY_PENDING_INVITATIONS,
        /// More new addresses invited by an organization than a period allows.
        TooManyInvitedAddresses = TOO_MANY_INVITED_ADDRESSES,
        ClientGone = CLIENT_GONE,
        UnregisteredRedirect = UNREGISTERED_REDIRECT,
        AmbiguousRedirect = AMBIGUOUS_REDIRECT,
        UnlinkedProvider = UNLINKED_PROVIDER,
        RedirectWithoutProvider = REDIRECT_WITHOUT_PROVIDER,
        NoEmail = NO_EMAIL,
        DefaultDisabled = DEFAULT_DISABLED,
        ClientFlow = CLIENT_FLOW,
        WrongKind = WRONG_KIND,
        UnknownProvider = UNKNOWN_PROVIDER,
        /// A path the API does not route, or a permission check naming no operation that
        /// addresses a realm.
        UnknownOperation = UNKNOWN_OPERATION,
        FormAsStep = FORM_AS_STEP,
        ConditionOutside = CONDITION_OUTSIDE,
        FormActionOutside = FORM_ACTION_OUTSIDE,
        NotAFormAction = NOT_A_FORM_ACTION,
        NotAForm = NOT_A_FORM,
        HistoryNotAddressable = HISTORY_NOT_ADDRESSABLE,
        SecretRequired = SECRET_REQUIRED,
        OneKeySource = ONE_KEY_SOURCE,
        NoServiceAccount = NO_SERVICE_ACCOUNT,
        NotARealmGroup = NOT_A_REALM_GROUP,
        UnknownAttributeGroup = UNKNOWN_ATTRIBUTE_GROUP,
        /// A user profile input offering options without an `options` validation.
        InputWithoutOptions = INPUT_WITHOUT_OPTIONS,
        /// A label for a value the attribute's `options` validation does not offer.
        UnknownOptionLabel = UNKNOWN_OPTION_LABEL,
        /// A validation whose minimum lies above its maximum.
        InvertedBounds = INVERTED_BOUNDS,
        /// `username` or `email` declared multi-valued.
        MultivaluedIdentity = MULTIVALUED_IDENTITY,
        /// A client policy refuses the client as it would be stored.
        ClientPolicy { reason: String } = CLIENT_POLICY,
        /// A default value for username, e-mail, first or last name.
        DefaultForRootAttribute = DEFAULT_FOR_ROOT_ATTRIBUTE,
        /// A default value the attribute's validations refuse.
        InvalidDefaultValue = INVALID_DEFAULT_VALUE,
        BelowMinLength = BELOW_MIN_LENGTH,
        TooLongLifespan = TOO_LONG_LIFESPAN,
        NotACursor = NOT_A_CURSOR,
        /// Changed since the version a change was made against.
        Outdated = OUTDATED,
        /// An `If-Match` header that names no entity tags.
        NotAnEntityTag = NOT_AN_ENTITY_TAG,
        /// An aggregate policy containing itself, directly or through others.
        PolicyCycle = POLICY_CYCLE,
        /// Aggregate policies nested deeper than the limit.
        PolicyTooDeep { max: usize } = POLICY_TOO_DEEP,
        /// An aggregate deciding more policies than the limit, each counted as often as it is
        /// reached.
        PolicyTooLarge { max: usize } = POLICY_TOO_LARGE,
        /// A policy an aggregate or a permission still names.
        PolicyInUse = POLICY_IN_USE,
        /// A SAML client made a resource server or asked for its tokens.
        NotOpenIdConnect = NOT_OPENID_CONNECT,
        /// A `scope` naming scopes the client does not have.
        UnknownScopes { scopes: String } = UNKNOWN_SCOPES,
        /// A `scope` naming organizations the user is not in.
        ForeignOrganization = FOREIGN_ORGANIZATION,
        /// An admin role, or a role containing one, the actor does not hold.
        AdminRoleNotHeld = ADMIN_ROLE_NOT_HELD,
        /// A user holding admin roles the actor does not hold.
        Superior = SUPERIOR,
        /// What only realm admins may do: trust a provider's e-mails, export secrets, change a
        /// built-in client.
        RealmAdminOnly = REALM_ADMIN_ONLY,
        /// A role the actor, acting through fine-grained permissions, does not supervise.
        RoleNotSupervised = ROLE_NOT_SUPERVISED,
        /// A user holding roles the actor, acting through fine-grained permissions, does not
        /// supervise.
        Unsupervised = UNSUPERVISED,
        /// Impersonating a disabled user or a service account.
        NotImpersonable = NOT_IMPERSONABLE,
        /// A client that does not allow impersonation.
        ImpersonationDisabled = IMPERSONATION_DISABLED,
        /// A client without a home URL, when no redirect URI is asked for.
        NoHomeUrl = NO_HOME_URL,
        /// Impersonating with a token of no login: a service account's or an impersonator's.
        NoOwnSession = NO_OWN_SESSION,
        /// An interval of a time window whose first value comes after its last.
        ReversedInterval = REVERSED_INTERVAL,
        MissingPassword = MISSING_PASSWORD,
        UnsupportedPasswordHash = UNSUPPORTED_PASSWORD_HASH,
        MissingCredentialLabel = MISSING_CREDENTIAL_LABEL,
        CredentialLabelTooLong { max: usize } = CREDENTIAL_LABEL_TOO_LONG,
        /// SMTP credentials over a connection without TLS.
        PlaintextCredentials = PLAINTEXT_CREDENTIALS,
        /// An `acr` value the realm maps to no level and that names none.
        UnmappedAcr = UNMAPPED_ACR,
        /// Key material that does not parse, does not fit the algorithm or comes with the
        /// certificate of another key.
        UnusableKey { reason: String } = UNUSABLE_KEY,
        /// One more realm, client or user than the tenant's quotas allow.
        QuotaReached { quota: String } = QUOTA_REACHED,
        /// Uploaded content the malware scanner found malicious, by the signature that matched.
        Malware { signature: String } = MALWARE,
    }
}

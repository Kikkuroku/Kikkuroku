---
title: "M1 - domain model (kc-model)"
sidebar:
  label: "M1 - Domain model"
  order: 1
---

## Tenancy

Keycloak has no tenant; its realm is the outermost container. Here a `Tenant` owns realms and
every entity stores `tenant_id` (realm-scoped ones also `realm_id`).

- `TenantContext` / `RealmContext` say on whose behalf code runs. Entities are constructed from
  a context (`Client::new(id, realm_ctx, ...)`), so their scope is consistent by construction.
- `TenantScoped` / `RealmScoped` expose the scope generically (used by storage checks).
- Nested values (protocol mappers, flow steps, organization domains) have no ids of their own
  and share their owner's scope.

## Identifiers and names

- Typed UUID ids per entity. Fresh ids are UUIDv7 (`generate`, impure); built-in entities use
  UUIDv5 ids `derived` from their realm id, which keeps bootstrapping pure and deterministic.
- `ClientId` is the internal id, `ClientIdentifier` the OAuth `client_id` (Keycloak: `id` vs
  `clientId`).
- Validated names (`parse`, `FromStr`, serde): `TenantName` (DNS label), `RealmName`,
  `ClientIdentifier`, `ScopeName` (RFC 6749 scope token), `Alias`, `ProviderId`, `RoleName`,
  `GroupName` (no `/`), `Username` and `Email` (lower-cased like Keycloak), `DomainName`,
  `Locale`, `WebOrigin`.
- Hostile characters: no name takes control characters (Unicode `Cc`: NUL, escape sequences,
  line breaks). Names shown to people (`RoleName`, `GroupName`, `PolicyName`,
  `PermissionName`, `MapperName`, `Username`, `Email`) and `WebOrigin` also refuse invisible
  formatting characters (`Cf`: zero-width spaces, direction marks and overrides) and no-break
  spaces, which make different names look alike; Keycloak accepts all of them. A web origin is
  refused rather than cleaned by the URL parser, which would drop tabs and line breaks. Claim
  paths and LDAP distinguished names refuse control characters too; a DN writes them as `\XX`
  escapes (RFC 4514). A property test checks every name type against `Cc` and `Cf` input.
- Constructors are pure: ids and timestamps are passed in.

## Entity map

| Keycloak | Kikkuroku | Notable changes |
|----------|-------------|-----------------|
| `RealmModel` (+ `REALM_ATTRIBUTE`) | `Realm` + `realm::*` setting groups | see below |
| `ClientModel` | `Client`, `ClientAuthentication`, `ClientProtocol::OpenIdConnect(OidcSettings)` | attribute bag replaced by typed settings |
| `ClientScopeModel` | `ClientScope`, `ConsentScreen`, `ScopeBinding` | no protocol field (OIDC only for now) |
| `ProtocolMapperModel` | `ProtocolMapper`, keyed by name in its owner | no own id; name uniqueness by construction |
| `RoleModel` | `Role` + `RoleContainer` | |
| `GroupModel` | `Group` | org groups via `organization_id` |
| `UserModel` | `User`, `UserEmail`, `UserOrigin` | `email` + `verified` together; origin enum |
| `CredentialModel` | `Credential` + typed `CredentialData` | no JSON strings; no priority (ordered by kind) |
| `FederatedIdentityModel`, `UserConsentModel` | `FederatedIdentity`, `UserConsent` | natural keys, no ids |
| `IdentityProviderModel`, `IdentityProviderMapperModel` | `IdentityProvider`, `IdentityProviderMapper` | `LoginVisibility`, mapper sync mode `Option` |
| `OrganizationModel` | `Organization` | domains/IdP links as maps |
| `AuthenticationFlowModel` + `AuthenticationExecutionModel` + `AuthenticatorConfigModel` | `AuthenticationFlow` (tree of `FlowStep`s) | sub-flows and configs embedded |
| `RequiredActionProviderModel` | `RequiredAction` | |
| `ComponentModel` | `Component` | `parent_id: None` for realm-level |
| `OrganizationInvitationModel` | `OrganizationInvitation` | status derived from `expires_at` (`status(now)`), no stored invite link |
| `ClientInitialAccessModel` | `ClientInitialAccess` | `consumed(now)` is a pure transition |
| `RevokedTokenEntity` | `RevokedToken` | |
| `REALM_LOCALIZATIONS` | `LocalizedTexts` | one aggregate per (realm, locale) |
| `UPConfig` (stored in a component) | `Realm::user_profile: UserProfileConfig` | typed `Validation` enum instead of validator maps |

## Realm

`RealmModel` is split into setting groups, each in its own module:
`LoginSettings`, `SessionSettings`, `TokenSettings`, `CredentialPolicies`
(`PasswordPolicy`, `OtpPolicy`, `WebAuthnPolicy` ×2), `BruteForceProtection`, `OAuthPolicies`
(CIBA, PAR, device), `SmtpSettings`, `Localization`, `EventSettings`, `SecurityHeaders`,
`FlowBindings`, `RealmDefaults`.

| Keycloak | Kikkuroku |
|----------|-------------|
| `registrationEmailAsUsername`, `loginWithEmailAllowed`, `duplicateEmailsAllowed` | `EmailUsage::{AsUsername, Unique { login_with_email }, Shared}` |
| `rememberMe` + remember-me timeouts (0 = inherit) | `RememberMe::{Disabled, Enabled(SessionLimits)}` |
| `offlineSessionMaxLifespanEnabled` + value | `OfflineSessionLimits::max_lifespan: Option<Duration>` |
| client session timeouts, 0 = SSO value | `ClientSessionLimits` (`None` = inherit, never exceeds parent) |
| `revokeRefreshToken` + `refreshTokenMaxReuse` | `RefreshTokenPolicy::{Reusable, Rotating { max_reuse }}` |
| `bruteForceProtected`, `permanentLockout`, `maxTemporaryLockouts`, ... | `BruteForceProtection::Enabled(BruteForcePolicy { lockout: Lockout, backoff: Backoff, .. })` |
| password policy string `length(8) and digits(1)` | typed `PasswordPolicy` |
| `passwordBlacklist(file)`: a file of forbidden passwords the server operator provides, none by default | `not_common`: about 97 000 of the most common passwords (SecLists and Pwdb-Public, MIT, `kc-core/data`), compared whatever the case; on for new realms (OWASP ASVS 6.2.4) |
| - | `not_breached`: passwords that appeared in known breaches are refused when they are set (by an administrator, the `update-password` action or registration; not on import), as a Pwned Passwords range API tells (`breached_passwords` in the server's configuration: the public API by default, or a mirror). Only the first five hexadecimal digits of the password's SHA-1 leave the server, with padded answers asked for (k-anonymity). A source that does not answer within `timeout_secs` (3) lets the password through and logs a warning, so an outage does not stop password changes. Off by default, since it reaches the internet; `invalidPasswordBreachedMessage`, and the password checks list it as `unchecked` (OWASP ASVS 6.2.12) |
| - | `context_words`: words of the organization (names, products, places; 3 to 64 characters, at most 500) no password may contain, whatever the case (ASVS 6.1.2, 6.2.11); `invalidPasswordContextWordMessage` |
| `regexPattern(p)`: a Java regular expression of any size; `maxLength` optional, passwords of any length are checked | `pattern`: at most 512 characters, compiling to at most 10 MiB (`kc_core::password_pattern`; counted repetitions of Unicode classes such as `\w{8,64}` or `[\pL '-]{2,100}` need 2 to 8 MiB, so a smaller limit would refuse ordinary patterns), so checking a password costs a bounded amount of work; larger patterns are refused when the policy is saved, and a stored one over the limits refuses every password (`invalidPasswordRegexPatternMessage`) until it is shortened. Whatever the policy says, a password over 1024 characters (`MAX_PASSWORD_CHARS`) is refused as too long before any other rule reads it. The compiled pattern is kept by its source in a cache of the instance (`kc_core::pattern`: at most 1024 patterns taking at most 128 MiB together, least used first out; refused sources are kept too), so a check costs a match and the compilation happens once per pattern and instance. Compiling is a pure function of the source, so instances share nothing and nothing is invalidated |
| `passwordHistory(n)` of any size | `history` of at most 24 (`MAX_PASSWORD_HISTORY`): one change verifies the new password against each remembered hash; larger values are refused when saved, and a stored larger one is checked as 24 |
| `passwordHistory(n)`: the new password may not be one of the last `n`; without it a user may set the current password again | `history`, the same. Without it, a user choosing a new password (the `update-password` action, so also after a temporary password or a reset) may still not keep the current one (`invalidPasswordCurrentMessage`); administrators and imports may. A temporary password thus never becomes the lasting one (OWASP ASVS 6.4.1) |
| OTP `type` + `period`/`initialCounter` | `OtpKind::{Totp { period, code_reusable }, Hotp { initial_counter }}` |
| `eventsEnabled` + `eventsExpiration`, admin events flags | `Option<LoginEventStorage>`, `Option<AdminEventStorage>` |
| `internationalizationEnabled` + locales | `Option<Localization>` |
| `smtpConfig` map | `Option<SmtpSettings>` (typed, password is a `Secret`) |
| `browserSecurityHeaders` map | `SecurityHeaders` (`None` = header not sent) |
| `sslRequired` | `TlsRequirement::{All, External}`, enforced on the realm's routes: plain HTTP is refused (403) from external clients, or from all; the scheme is what trusted proxies forward (`X-Forwarded-Proto`, `Forwarded: proto`), plain HTTP otherwise. `none` is not ported |
| `notBefore` | `TokenSettings::revoked_before` (also on clients and users) |
| `defaultRole`, default groups, default client scopes | `RealmDefaults` |

## User profile

Keycloak keeps the declarative user profile as JSON inside a component. Here it is a typed
realm setting: attributes are `AttributeDefinition`s with `ProfileRole` permissions, an optional
`AttributeRequirement`, scope selectors and a list of `Validation`s (length, pattern, e-mail,
URI, integer, double, date, options, the username/person-name character checks, or a custom
validator). `UnmanagedAttributes` replaces `unmanagedAttributePolicy` (`Disabled` instead of an
absent value). Display names are plain text, not `${message}` keys.

## Not carried over

| Keycloak feature | Reason |
|------------------|--------|
| Implicit flow, `accessTokenLifespanForImplicitFlow` | removed by OAuth 2.1 |
| Resource owner password grant, direct grant flow, `admin-cli` client | removed by OAuth 2.1 |
| Redirect URI wildcards, PKCE `plain` | OAuth 2.1 / security BCP |
| `bearerOnly`, `surrogateAuthRequired`, registered cluster nodes, push revocation, `adminUrl` callbacks | legacy Java adapters |
| `client-secret-jwt`, plain-text client secrets | secrets are stored hashed; HMAC client auth would need plain text |
| Docker v2 auth, Kerberos/SPNEGO | out of scope |
| `SyncMode::LEGACY`, mapper `LEGACY` | legacy |
| Required credentials, `displayNameHtml`, `alwaysDisplayInConsole`, account/admin themes | GUI / legacy |
| Attribute bags on realm and client | replaced by typed fields |
| `microprofile-jwt` scope, `uma_authorization` role | niche; UMA returns with Authorization Services |
| `jboss-logging` listener id | no JBoss; listener ids are our own |
| Flow priorities as integers | order of steps in the `Vec` |
| Keycloak JSON import/export compatibility | no backward compatibility |

## Deferred (typed later)

- Protocol mapper config is still a string map with Keycloak-like keys; M6 introduces typed
  mapper definitions.
- Component config is typed since M16: `ComponentConfig::LdapFederation` for LDAP user
  federation, `ComponentConfig::Custom` (provider type, provider and a map) for extensions'
  components ([m16-user-profile-ldap.md](m16-user-profile-ldap.md)). Identity provider config
  and IdP mappers are typed since M14 ([m14-brokering.md](m14-brokering.md)); only custom
  providers and custom mappers keep a map.

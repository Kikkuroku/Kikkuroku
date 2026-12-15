---
title: "M23 - Keycloak compatibility profile (kc-admin-compat)"
sidebar:
  label: "M23 - Keycloak compatibility profile"
  order: 23
---

Opt-in pieces that let applications built against Keycloak run unchanged. The core and the
native APIs stay as they are; everything here sits at the edges. What applications change when
they move: [migrating-applications.md](../migrating-applications.md).

## Admin REST API

The `keycloak-compat` feature of `kc-server` (off by default) serves Keycloak's admin paths
(`/admin/realms/{realm}/…`, below the tenant prefix in path mode) next to the native API. Each
route translates the request into calls of the native admin API in the same process, with the
caller's `Authorization` and `Host` headers, and translates the answers back. Authorization,
validation, admin events and transactions are therefore the native ones.

A native call also carries what the server established about the caller's connection: how the
request reached the server (plain HTTP or TLS, as trusted proxies forward it, from an internal
or an external client) and the client's address. The native routes therefore hold a
Keycloak-style request to the realm's `tls` setting exactly as a native one (403
`HTTPS required` over plain HTTP where the realm forbids it), and admin events and the
security log of calls made through this API carry the caller's address. Nothing else of the
outer request (its routing, its other headers) reaches the native call.

Path parameters stay names. A Keycloak-style route takes its parameters decoded (`{user}`,
`{realm}`, a role or client id) and writes each of them into the native path as one escaped
segment: a `/`, `?`, `#` or `%` inside a parameter is part of the name, and `.` and `..` are
written as escapes too, so a parameter can neither add segments or a query to the native request
nor walk out of its place. A parameter that is no id of the native resource is answered by the
native route as such (404 or 400). Group paths (`/group-by-path/{path}`, the `groups` of a new
user) are split at `/` into group names, each one segment, so names with spaces or other
characters that need escaping are found.

Keycloak semantics reproduced:

- Representations in Keycloak's shape; unknown members (e.g. `access`) are ignored.
- `POST` answers `201 Created` with a `Location` header and no body.
- Listings are bare arrays. Every listing a caller pages answers a bounded page: 100 rows
  without `max` (Keycloak's default for user queries, here for every listing; an unreadable
  `max` counts as none), and at most 1000 rows whatever `max` asks for, also `max=-1` and
  `max=2147483647`, which Keycloak answers with everything. Clients that read a whole collection
  page through it with `first`. A page is read as one native page, and nothing beyond it is
  held; `max=0` answers an empty array.
- `PUT` is a partial update: members left out keep their values, an empty string clears a text
  member, `attributes` replaces every attribute. The translation reads the native resource, merges
  and replaces it with `If-Match` set to the version it read, so a change made in between is not
  overwritten: the call answers the native 412 instead.
- Field errors answer `{"error": code, "error_description": message}` with the first field
  error's message key (`invalidPasswordMinLengthMessage`, …) and English message; other errors
  `{"errorMessage": detail}`; statuses are the native ones.

| Keycloak | Native calls |
|----------|--------------|
| `GET /users` (`search`, `username`, `email`, `firstName`, `lastName`, `exact`, `enabled`, `emailVerified`, `q`, `first`, `max`) | `GET /users`, one native page |
| `GET /users/count` | `GET /users/count`; answers a bare number |
| `GET/PUT/DELETE /users/{id}` | `GET/PUT/DELETE /users/{id}`; `PUT` merges onto a `GET` |
| `POST /users` with `credentials` and `groups` (paths) | `POST /users`, `PUT /users/{id}/password` (a `value`) or `PUT /users/{id}/password-hash` (`secretData`/`credentialData` as Keycloak exports them), `GET /group-by-path/…`, `PUT /users/{id}/groups/{id}`; the user is deleted again when a later step fails |
| `PUT /users/{id}/reset-password` | `PUT /users/{id}/password`, or `…/password-hash` for an exported credential |
| `GET /users/{id}/credentials` | `GET /users/{id}/credentials` (types `password`, `otp`, `webauthn`, `webauthn-passwordless`, `recovery-authn-codes`) |
| `GET /users/{id}/groups`, `PUT/DELETE /users/{id}/groups/{group}` | same native paths |
| `GET/POST /groups`, `GET/DELETE /groups/{id}`, `GET/POST /groups/{id}/children`, `GET /groups/{id}/members`, `GET /group-by-path/{path}` | native groups; `subGroupCount` on single groups |
| `/roles/{name}…` and `/clients/{id}/roles/{name}…`: list, create, read, partial `PUT`, delete, `composites` (`GET`, `POST`/`DELETE` with a list), `composites/realm`, `composites/clients/{id}`, `users` | roles are found by name (native `search`), then addressed by id; composites change one native call per role |
| `GET /users/{id}/role-mappings` (`realmMappings`, `clientMappings` by `clientId`), `…/realm`, `…/clients/{id}`, `…/composite`, `POST`/`DELETE` with a list | native direct and effective mappings; roles in bodies by `id`, else by `name` (and `containerId`) |

Exported password credentials move in as hashes: `pbkdf2-sha256`, `pbkdf2-sha512` and `argon2`
(every variant and version; `hashLength` follows from the value) become PHC strings through
`kc_crypto::KeycloakPassword`; anything else (plain `pbkdf2`, unknown parameters) answers 400
and creates no user. `serviceAccountClientId` is not filled in.

| `GET/POST /clients` (`clientId` exact), `GET/PUT/DELETE /clients/{id}` | native clients as JSON: `publicClient` ↔ `authentication`, a written `secret` ↔ `authentication.secret` (at least 32 characters, never read back), `standardFlowEnabled`/`serviceAccountsEnabled` and the `oauth2.device.authorization.grant.enabled`/`standard.token.exchange.enabled`/`oidc.ciba.grant.enabled`/`oauth2.jwt.authorization.grant.enabled` attributes ↔ grant types, `oauth2.jwt.authorization.grant.idp` (`##`-separated aliases) ↔ `assertionProviders`, `access.token.lifespan`, `standard.token.exchange.enableRefreshRequestedTokenType` (`NO`, `SAME_SESSION`), `impersonation.token-exchange.enabled` (the attribute of a widely used impersonation extension) ↔ `impersonation` (`enabled` only for `true`), `dpop.bound.access.tokens` (`requireDpop`), `tls.client.certificate.bound.access.tokens` (`requireCertificateBinding`), `request.object.required` (`not required` ↔ optional, every other value ↔ required, read back as `request or request_uri`) and `request.object.signature.alg` (`any` and `none` ↔ any asymmetric algorithm) ↔ `requestObjects`, `authorization.signed.response.alg` ↔ `authorizationResponseAlgorithm`, `ciba.backchannel.token.delivery.mode` and `ciba.backchannel.client.notification.endpoint` ↔ `ciba` (empty clears), `id.token.encrypted.response.*`, `user.info.encrypted.response.*` and `request.object.encryption.*` (`alg` and `enc`) ↔ `encryption.idToken`, `encryption.userinfo` and `requestObjects.encryption` (an empty `alg` turns encryption off, or leaves request objects unrestricted; an `enc` alone changes encryption that is on; unsupported algorithms such as `RSA1_5` are refused), `use.jwks.url`/`jwks.url` and `use.jwks.string`/`jwks.string` ↔ `encryption.jwksUri`/`jwks` (a URL in use wins, a switch turned off clears its keys; keys of `client-jwt` authentication are not mapped), `external.token.enabled`/`external.token.idp` (`##`-separated aliases) ↔ `storedTokenProviders` (`false` clears), and `post.logout.redirect.uris` (`+`, `##`-separated) ↔ OIDC settings, client scopes by name ↔ bindings by id (Keycloak 26.8.2's `kc-admin-api` ↔ the native `admin-api`); `PUT` merges onto a `GET`; a client created or imported without `fullScopeAllowed` gets Keycloak's `true`, not the native `false`. Unlike in Keycloak, full scope does not carry the roles of the `account` client: such a client's tokens name them, and reach the account API, only once a realm admin maps them to it ([m12-account-api.md](m12-account-api.md)). SAML clients read as `protocol: saml` without settings; writing a client of another protocol than `openid-connect` is refused (SAML attributes are not mapped yet) |
| `POST /clients/{id}/client-secret` | `POST /clients/{id}/secret`: a fresh secret, `{"type": "secret", "value"}` |
| `GET /clients/{id}/service-account-user` | same |
| `GET /admin/realms/{realm}` | `GET` of the realm: `id`, `realm`, `displayName`, `enabled` |
| `GET /admin/realms`, `DELETE /admin/realms/{realm}` | the tenant's `GET /realms` and `DELETE /realms/{realm}` |
| `POST /admin/realms` (a realm export) | the import below |
| `GET/PUT /users/profile` (`UPConfig`) | `GET/PUT /settings/user-profile`: validators as Keycloak's name→config map ↔ typed native validations (unknown validators become `custom`), `selector.scopes` ↔ `selector`, `unmanagedAttributePolicy` (absent: disabled), annotations as strings |
| `GET /users/{id}?userProfileMetadata=true` | `GET /users/{id}/profile`: `userProfileMetadata.attributes` with `required` and `readOnly` |
| `POST /realms/{realm}/password-policy/validate` (`{"password", "username"?}`, the path a widely used Keycloak extension serves, outside the admin paths) | the account `username` names (`GET /users?username=…&exact=true`): `POST /users/{id}/password/validate`, needs `manage-users` on it; a login no account has, or none: `POST /settings/password-policy/validate`, needs `query-users`. Answers the extension's `{"valid", "violations": [{"messageKey", "parameters"}], "skipped": [policy ids]}`, `200` when valid, else `422`; no `password`: `400` |
| `GET /admin-events` (`operationTypes`, `resourceTypes`, `authUser`, `dateFrom`, `dateTo` as `yyyy-MM-dd` or epoch milliseconds, `first`, `max`) | `GET /admin-events`, page by cursor: the `first` events are read and skipped page by page, without being held, as offsets do; types upper case, `time` in milliseconds, `authDetails` from the actor |

Realm roles report the realm name as `containerId`. `GET /clients/{id}/client-secret` answers
`501`: secrets are stored hashed, so only a regenerated one can be read (once). The password grant
(`directAccessGrantsEnabled`) is not supported: it is accepted and reported as `false`. Only the
first of several `operationTypes`/`resourceTypes` filters is applied. `userProfileMetadata` lists
no groups and no validators.

## Impersonation

Applications that impersonate users through a widely used Keycloak extension exchange the
actor's access token with `requested_subject` at the token endpoint and read two claims through
session note mappers. The native impersonation (m18-grants.md) answers them unchanged:

| The extension | Kikkuroku |
|---------------|-------------|
| client attribute `impersonation.token-exchange.enabled` | `OidcSettings::impersonation` (above) |
| `realm-management: impersonation` | the same role, and the target's roles supervised by the actor's |
| note `IMPERSONATOR_ID` on the target's session, read as `impersonator.id` | the same note on the impersonation session |
| note `impersonation.target` on the actor's session, read as `impersonate_target` | the same note, derived while the impersonation session lasts |
| a self-targeted exchange ends it | the same |
| `act` in the target's tokens | `act: {"sub": <actor id>}` |

The dedicated `…/protocol/openid-connect/impersonate` endpoint (m18-grants.md, off by default)
takes `target` instead of `requested_subject`. Session note mappers are configured through the
native API: Keycloak's protocol mappers are not imported yet.

## Realm import

`POST /admin/realms` takes a Keycloak realm export (`RealmRepresentation`), translates it into a
native realm document (M9, `docs/migration/m9-export-import.md`) and imports that through
`POST /admin/v1/realm-imports?strategy=skip`: the realm and everything in it are created in one
transaction, so an import either completes or leaves nothing behind.

| Keycloak export | Realm document |
|-----------------|----------------|
| `realm`, `displayName`, `enabled`, `sslRequired` (`all`, anything else is `external`), `organizationsEnabled` | `realm` |
| `clientScopes` of OpenID Connect (`include.in.token.scope`, `display.on.consent.screen`, `consent.screen.text`, `parameterized.scope.type` `user-delegation`/`client-delegation`) | `clientScopes` (the delegation types as `parameter`) with their `protocolMappers` (below); `kc-admin-api` (Keycloak 26.8.2) is the realm's built-in `admin-api` scope and is not imported |
| `roles.realm` with `composites` | `roles` |
| `clients` as `POST /clients` takes them, with written secrets, and `roles.client` | `clients` with their `roles` and `protocolMappers` (below); default and optional client scopes by name |
| users with `serviceAccountClientId` | `serviceAccountRoles` of that client |
| `scopeMappings` (realm roles) and `clientScopeMappings` (client roles by their `clientId`), for a `client` or a `clientScope` | `scopeMappings` of that client or client scope, merged per holder; mappings of `realm-management` and `admin-cli` and of Keycloak's own clients, and roles of Keycloak's own clients, are left out; a holder the export does not hold fails the import |
| `groups` with `subGroups`, attributes and role mappings | `groups` |
| `users` with credentials (exported PBKDF2/Argon2 hashes, or plain `value`s), required actions, groups and role mappings | `users`; plain passwords are checked against the new realm's password policy and hashed by the server |
| Realm settings (below) | `settings`: `tokens`, `sessions`, `login`, `bruteForce`, `passwordPolicy`, `otpPolicy`, `account`, `events`, `locales`, `securityHeaders`, `oauth`, `acrLevels`, `webauthn` |
| `components` of type `org.keycloak.userprofile.UserProfileProvider`: the `kc.user.profile.config` JSON (`UPConfig`) | `settings.userProfile`, translated as `PUT /users/profile` translates it (above); applied before the users, so their attributes are managed; without the component the native profile stays; an unreadable configuration fails the import |

Realm settings move into the document's `settings` (m9-export-import.md), a group only when the
export sets any of its members, each checked like a `PUT` of it; a value the import cannot read or
the native group refuses fails the import.

| Keycloak `RealmRepresentation` | Native group |
|--------------------------------|--------------|
| `defaultSignatureAlgorithm`, `accessTokenLifespan`, `accessCodeLifespan`, `accessCodeLifespanLogin`, `accessCodeLifespanUserAction`, `actionTokenGeneratedByAdminLifespan`, `actionTokenGeneratedByUserLifespan` (zero: the native default) | `tokens` |
| `revokeRefreshToken` with `refreshTokenMaxReuse` | `tokens.refreshTokens` `rotating` with `maxReuse`, else `reusable` |
| `notBefore` (epoch seconds, zero: none) | `tokens.revokedBefore` |
| `ssoSessionIdleTimeout`, `ssoSessionMaxLifespan`, `offlineSessionIdleTimeout` (zero or less: Keycloak's defaults, 1800, 36000, 2592000) | `sessions.sso`, `sessions.offline.idleSeconds` |
| `offlineSessionMaxLifespanEnabled` with `offlineSessionMaxLifespan` (zero: 5184000) | `sessions.offline.maxLifespanSeconds`, none when disabled |
| `rememberMe` with `ssoSessionIdleTimeoutRememberMe`, `ssoSessionMaxLifespanRememberMe` | `sessions.rememberMe`, each at least the `sso` value as Keycloak computes it; none without `rememberMe` |
| `clientSessionIdleTimeout`, `clientSessionMaxLifespan`, `clientOfflineSession…` (zero: the realm's) | `sessions.client`, `sessions.clientOffline` |
| `registrationAllowed`, `verifyEmail`, `resetPasswordAllowed`, `editUsernameAllowed` | `login` |
| `registrationEmailAsUsername`, `duplicateEmailsAllowed`, `loginWithEmailAllowed` | `login.email`: `as_username`, `shared`, or `unique` with `loginWithEmail` |
| `bruteForceProtected`, `permanentLockout` with `maxTemporaryLockouts`, `bruteForceStrategy` (`MULTIPLE`, `LINEAR`), `failureFactor`, `waitIncrementSeconds`, `maxFailureWaitSeconds`, `quickLoginCheckMilliSeconds`, `minimumQuickLoginWaitSeconds`, `maxDeltaTimeSeconds`, `maxSecondaryAuthFailures` (zero: none) | `bruteForce` (`permanent_after` the temporary lockouts, `permanent`, `temporary`) |
| `otpPolicyType` (`totp`, `hotp`), `otpPolicyAlgorithm` (`HmacSHA1/256/512`), `otpPolicyDigits`, `otpPolicyLookAheadWindow`, `otpPolicyPeriod`, `otpPolicyCodeReusable`, `otpPolicyInitialCounter` | `otpPolicy` |
| `passwordPolicy` rules `length`, `maxLength`, `digits`, `lowerCase`, `upperCase`, `specialChars`, `passwordHistory`, `regexPattern`, `forceExpiredPasswordChange` (days), with Keycloak's defaults when a rule has no value | `passwordPolicy` (a count of zero: no rule; the pattern is a Rust regular expression, so look-arounds are refused) |
| `passwordPolicy` rules `notUsername`, `notContainsUsername`, `notEmail` | `notUsername`, `notEmail`: the native rules refuse passwords *containing* the username or e-mail, stricter than Keycloak's `notUsername` and `notEmail` (equal to it) |
| `passwordPolicy` rule `maxAuthAge` (seconds) | `account.reauthenticationSeconds` |
| `passwordPolicy` rules `hashAlgorithm`, `hashIterations`, `recoveryCodesWarningThreshold` | left out: the server hashes with its own algorithm (Argon2id) |
| `passwordPolicy` rule `passwordBlacklist` | `notCommon`: the server's list of common passwords stands for Keycloak's file, which an export does not carry |
| `passwordPolicy` rule `passwordAge` | refused: no counterpart |
| `eventsEnabled` with `eventsExpiration`, `adminEventsEnabled` with `adminEventsDetailsEnabled` and the attribute `adminEventsExpiration` (seconds, zero: kept forever) | `events.loginEvents`, `events.adminEvents` (`includeRepresentation`) |
| `eventsListeners` | `events.listeners` by the same name; `jboss-logging`, Keycloak's default, is left out (the native `log` listener logs every event at `INFO`, where Keycloak logs successes at `DEBUG`); `enabledEventTypes` is not read: every event is stored |
| `internationalizationEnabled`, `supportedLocales`, `defaultLocale` | `locales`; without internationalization `en` alone, as Keycloak's pages are then in English |
| `browserSecurityHeaders` | `securityHeaders`; an empty value sends no header, a header left out keeps the native default |
| attributes `cibaBackchannelTokenDeliveryMode` (`poll`, `ping`), `cibaExpiresIn`, `cibaInterval`, `parRequestUriLifespan`; `oauth2DeviceCodeLifespan`, `oauth2DevicePollingInterval` | `oauth.ciba`, `oauth.par`, `oauth.device` (zero lifespans: the defaults) |
| attribute `acr.loa.map` (JSON, levels as numbers or numeric text) | `acrLevels` |
| `webAuthnPolicy…` and `webAuthnPolicyPasswordless…`: `RpEntityName`, `RpId` (empty: the server's host), `SignatureAlgorithms`, `AttestationConveyancePreference`, `AuthenticatorAttachment`, `ResidentKey` (else the former `RequireResidentKey` `Yes`/`No`), `UserVerificationRequirement`, `CreateTimeout` (zero: none), `AvoidSameAuthenticatorRegister`, `AcceptableAaguids`, `ExtraOrigins`; `webAuthnPolicyPasswordlessPasskeysEnabled` | `webauthn.secondFactor`, `webauthn.passwordless`, `webauthn.passkeysEnabled`; `not specified` leaves the choice to the browser; algorithms without a native verifier (`RS1`, `RS384`, `RS512`, …) are left out, all of them: the native defaults; `Mediation` is not read |

Protocol mappers of OpenID Connect move in by name (`kc-admin-compat/src/import/mappers`, one type
per kind). `claim.name` (dots nest, `\.` escapes, as natively), `jsonType.label` (`String`, `long`,
`int`, `boolean`, `JSON`) and `multivalued` become the claim. The tokens follow
`access.token.claim`, `id.token.claim`, `userinfo.token.claim`, `lightweight.claim` and
`introspection.token.claim`, which follows the access token when unset, as in Keycloak; only
`"true"` is true.

| Keycloak `protocolMapper` | Native mapping |
|---------------------------|----------------|
| `oidc-usermodel-attribute-mapper` (`user.attribute`) | `user_attribute` |
| `oidc-usermodel-property-mapper` (`id`, `username`, `email`, `emailVerified`, `firstName`, `lastName`, `createdTimestamp`) | `user_property` |
| `oidc-usersessionmodel-note-mapper` (`user.session.note`) | `session_note`; the note `AUTH_TIME` is `auth_time` |
| `oidc-hardcoded-claim-mapper` (`claim.value`) | `hardcoded` |
| `oidc-usermodel-realm-role-mapper`, `oidc-usermodel-client-role-mapper` (prefixes, `usermodel.clientRoleMapping.clientId`) | `realm_roles`, `client_roles` |
| `oidc-group-membership-mapper` (`full.path`) | `groups` |
| `oidc-audience-mapper` (`included.client.audience`, else `included.custom.audience`) | `client_audience`, `custom_audience` |
| `oidc-hardcoded-role-mapper`, `oidc-role-name-mapper` (`role` as `name` or `clientId.name`, split at the last dot; `new.role.name`) | `hardcoded_role`, `role_rename` |
| `oidc-organization-membership-mapper` (`addOrganizationId`, `addOrganizationAttributes`) | `organizations`, detailed when either is set |
| `oidc-sub-mapper`, `oidc-full-name-mapper`, `oidc-address-mapper`, `oidc-acr-mapper`, `oidc-amr-mapper`, `oidc-audience-resolve-mapper`, `oidc-allowed-origins-mapper` | the same claims |
| `oidc-admin-api-audience-mapper` (Keycloak 26.8.2: the realm's admin API URL as audience) | the audience `admin-api`, which alone reaches no admin API (m8-admin-api.md) |

`oidc-session-state-mapper` is left out, as tokens of a session always carry `sid`. So is
`oidc-nonce-backwards-compatible-mapper`: access tokens carry no `nonce` here, a legacy feature not
ported. SAML mappers are left out with their clients. Other kinds (script, pairwise subject,
parameterized scope, claims parameter mappers) and configurations that do not translate fail the
import, which names the mapper.

`account`, `account-console`, `broker` and `security-admin-console` have no counterpart and are
left out with their roles, and references to their roles are dropped. `realm-management` and
`admin-cli` come with every new realm and are kept as they are; so are the blueprint's client
scopes and roles. Errors of the native import name the member of the translated document, e.g.
`clients[1].roles[0].composites`.

Differences to the previous call-by-call import:
- A confidential client needs its secret in the export; no secret nobody would see is
  generated.
- A client's default or optional scope must be one of the export's client scopes or the realm's.

Not imported yet: realm settings beyond the table above (SMTP, default client scopes and groups,
per-action token lifespans `actionTokenGeneratedByUserLifespan.<action>`), identity providers,
user federation, flows, other components, organizations, and the
`realm-management` roles Keycloak has but Kikkuroku does not (`create-client`,
`view-identity-providers`, `manage-identity-providers`, `view-authorization`,
`manage-authorization`): mappings to them fail the import.

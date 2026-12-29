---
title: "M8 - Admin API (kc-admin-api)"
sidebar:
  label: "M8 - Admin API"
  order: 8
---

Keycloak's admin REST API (`/admin/realms/{realm}/...`, `RealmsAdminResource` and friends,
`AdminAuth`, `AdminPermissions`) is replaced by an own, versioned JSON API. Its
representations are not compatible with Keycloak's.

## JSON conventions

Members of request and response bodies, query parameters and the field paths of validation
errors are camelCase (Rust fields stay snake_case and are renamed by serde); enum values such
as `client_secret` or `service_account` are snake_case. The protocol endpoints keep the names
their RFCs define (`access_token`, `client_id`, ...).

## Paths and mounting

Every route lives below `/admin/v1/realms/{realm}`, next to the realm's protocol routes:
`/t/{tenant}/admin/v1/realms/{realm}/...` when tenants are resolved from the path,
`{tenant}.{domain}/admin/v1/realms/{realm}/...` in host mode. The version segment follows
decision 9. The crate exposes `kc_admin_api::router(AdminState) -> Router<S>`; the server
builds the `AdminState` from its store, its cached key rings and a `Tenancy` port (tenant
resolution, issuer URLs, system tenant, admin realm name) and merges the router into its
tenant routes.

| Keycloak | Kikkuroku (below `/admin/v1/realms/{realm}`) |
|----------|-----------------------------------------------|
| `GET /admin/realms`, `POST /admin/realms`, `DELETE /admin/realms/{realm}` | `GET/POST /admin/v1/realms` (paged; a new realm comes from the blueprint with fresh keys), `DELETE /admin/v1/realms/{realm}`; only tokens of the tenant's or the system's admin realm with `view-realms`/`manage-realms`; the admin realm cannot be deleted |
| No tenants (one installation, realms only) | `GET/POST /admin/v1/tenants`, `GET/PUT/DELETE /admin/v1/tenants/{name}` for operators, through the system tenant (see Tenants); tenant documents with `GET /admin/v1/tenants/{name}/document` and `POST /admin/v1/tenant-imports` (m9-export-import.md) |
| `GET /admin/serverinfo` (every admin; themes, providers, profile, memory) | `GET /admin/v1/server-info` for operators (`view-tenants`, through the system tenant): version, key algorithms, grant types, flow step providers and the ids at each extension point (`providers`, m4-server.md); realm admins list the providers at `/authentication/providers` |
| `GET /localization`, `GET/POST/DELETE /localization/{locale}`, `GET/PUT/DELETE /localization/{locale}/{key}` (plain text) | `GET /localization` (the locales with texts, sorted), `GET/PUT/DELETE /localization/{locale}` (`{"texts": {"<key>": "<text>"}}`, replaced as a whole and versioned; a locale without texts reads as empty, and replacing with none removes it), `PUT/DELETE /localization/{locale}/{message}` (`{"text"}`); `view-realm`/`manage-realm`; keys not blank and at most 255 characters, texts at most 10 000, at most 5 000 per locale; `RealmLocalization` admin events. Locales need not be among the realm's supported ones, as in Keycloak |
| `GET/PUT /admin/realms/{realm}` (one huge `RealmRepresentation`) | `GET/PUT` (identity and switches) + `GET/PUT /settings/{login,sessions,tokens,brute-force,password-policy,otp-policy,events,acr-levels,email,account,locales,security-headers,webauthn,oauth,theme}` (`account`: the account API's step-up, see [m12-account-api.md](m12-account-api.md); `theme`: the login pages' layout and colour, see [m7-browser-login.md](m7-browser-login.md)); flow bindings at `/authentication/bindings` |
| `internationalizationEnabled`, `supportedLocales`, `defaultLocale` | `GET/PUT /settings/locales`: `{"defaultLocale"?, "supportedLocales"}`; supported locales without a default one are refused at `defaultLocale`; without a default locale, pages offer every language the theme has texts for, English by default |
| `browserSecurityHeaders` (a string map) | `GET/PUT /settings/security-headers`: one member per header in camelCase (`contentSecurityPolicy`, `xFrameOptions`, …); a member left out takes the default, `null` or a blank value leaves the header out, values that are not valid header values (e.g. with line breaks) are field errors |
| `webAuthnPolicy*` and `webAuthnPolicyPasswordless*` (twelve flat members each) | `GET/PUT /settings/webauthn`: `{"secondFactor": {...}, "passwordless": {...}, "passkeysEnabled"}`, each policy with `relyingPartyName`, `relyingPartyId`?, `algorithms` (`ES256`, `RS256`, `EdDSA`, …, most preferred first), `attestation`?, `authenticatorAttachment`?, `residentKey`?, `userVerification`?, `timeoutSeconds`?, `avoidSameAuthenticator`, `acceptableAaguids`, `extraOrigins`, `signCountRegression`. A blank name, no or repeated algorithms, a zero timeout and origins with a path are field errors. `acceptableAaguids` needs `attestationRoots` (base64 DER certificates, not in Keycloak): without a root, or with one that is no certificate, the policy is refused (m13-webauthn.md) |
| `cibaBackchannelTokenDeliveryMode`, `cibaExpiresIn`, `cibaInterval`, `parRequestUriLifespan`, `oauth2DeviceCodeLifespan`, `oauth2DevicePollingInterval` (realm attributes) | `GET/PUT /settings/oauth`: `{"ciba": {"deliveryMode", "expiresInSeconds", "intervalSeconds"}, "par": {"requestUriLifespanSeconds"}, "device": {"codeLifespanSeconds", "pollingIntervalSeconds"}}`; lifespans must be positive |
| client registration policies (components of type `ClientRegistrationPolicy`, sub-types `anonymous`/`authenticated`) | `GET/PUT /settings/client-registration`: `{"anonymous": [...], "authenticated": [...]}` of typed policies (see [m17](m17-registration-policies.md)) |
| `smtpServer` of `RealmRepresentation` (a string map; the password answered as `**********` and kept when sent back) | `GET/PUT /settings/email` (`view-realm`/`manage-realm`): `{"smtp": {"host", "port", "encryption": "tls"\|"start_tls"\|"none", "auth"?, "from", "fromDisplayName"?, "replyTo"?, "envelopeFrom"?}}`, `{}` for a realm that sends no e-mails. `auth` is `{"mechanism": "password", "username", "password"?}` or `{"mechanism": "oauth2", "username", "tokenUrl", "clientId", "clientSecret"?, "scope"?}`. Secrets are write-only. An update without one keeps the stored secret only while host, port, username and, for `oauth2`, token URL and client stay the same; otherwise it is a field error at `smtp.auth.password` / `smtp.auth.clientSecret`, so an administrator cannot point a stored secret at another server. Credentials with `encryption: none` are refused at `smtp.auth` (`error-plaintext-credentials`); a blank host or port 0 are field errors. Admin events carry the representation without secrets. The entity tag does not cover the secrets |
| `GET /default-default-client-scopes`, `GET /default-optional-client-scopes`, `PUT/DELETE` one scope at a time; `GET/PUT/DELETE /default-groups/{id}` | `GET/PUT /settings/default-client-scopes` (`{"clientScopes": {"<id>": "default" or "optional"}}`) and `GET/PUT /settings/default-groups` (`{"groups": ["<id>"]}`), replaced as a whole like every setting group; an unknown scope is refused at `clientScopes.<id>`, groups other than the realm's own (organization groups) as one field error naming the ids |
| `/clients`, `/clients/{id}` | same, ids are internal client ids; `clientId` filter; `fullScopeAllowed` defaults to `false` (m6-oidc.md) |
| `POST /clients/{id}/client-secret` | `POST /clients/{id}/secret?gracePeriodSeconds=` |
| `GET/POST /clients-initial-access`, `DELETE /clients-initial-access/{id}` (`expiration`, `count`; the token a signed JWT) | `GET/POST /client-initial-access`, `DELETE /client-initial-access/{id}` (`expiresInSeconds`, unset for none; `count`, default 1): the token is `{id}.{secret}` with 256 random bits, shown once in the creation's answer; only the secret's SHA-256 hash is stored. `view-clients` lists, `manage-clients` creates and revokes |
| `/clients/{id}/roles/{role-name}`, `/roles/{role-name}`, `/roles-by-id/{id}` | `/clients/{id}/roles/{role}` and `/roles/{role}` by role id |
| `/roles-by-id/{id}/composites` (bodies with role lists) | `GET .../composites`, `PUT/DELETE .../composites/{role}` one role at a time |
| `/client-scopes` | same |
| `/clients/{id}/protocol-mappers/models`, `.../models/{id}`, `.../add-models` (`protocolMapper` id and a string `config`) | `GET /clients/{id}/protocol-mappers`, `GET/PUT/DELETE .../protocol-mappers/{name}`: typed mappings addressed by name, see below; the same below `/client-scopes/{id}` |
| `/clients/{id}/scope-mappings/realm`, `.../clients/{client}` (role lists), `.../available`, `.../composite` | `GET /clients/{id}/scope-mappings` (direct), `PUT/DELETE .../scope-mappings/{role}` one role at a time, for realm and client roles alike; the same below `/client-scopes/{id}`; no `available` or `composite` listings. Adding a role asks what handing it out asks (403 `error-admin-role-not-held`), and a role of the `account` client, or one containing it, is added by realm admins only (403 `error-realm-admin-only`): a client carrying `manage-account` acts on the account of everyone who signs in to it. The same holds for every other way a client comes to carry such a role: a `hardcoded_role` mapper, a composite put into a role (the role may be the client's own or lie in a role scope), a role mapped to a service account, and binding a client scope whose role scope holds one, when a client is created (the realm's default scopes included) or updated. What the default role contains was for realm admins already; clients have no default roles of their own. The Keycloak-compatible routes call these routes as the caller and are held to the same checks |
| `/groups`, `/groups/{id}/children`, `/groups/{id}/members` | same; moving a group is a `PUT` with another `parentId`, and `POST /groups/{id}/children` only creates subgroups (Keycloak's also moves existing ones) |
| No attribute inheritance between groups | the realm switch `subgroupAttributes`: `own` (default) or `inherited`, where a new subgroup, of the realm or of an organization, starts with its parent's attributes and its own win per name; later changes to the parent do not propagate, moves change nothing, and imports write groups as the document describes them |
| `GET /admin-events` (`operationTypes`, `resourceTypes`, `authUser`, `dateFrom`, `dateTo`) | `GET /admin-events` (`operation`, `resource`, `actor`, `from`, `to` as RFC 3339), newest first, by cursor |
| `GET /events` (`type`, `client`, `user`, `ipAddress`, `dateFrom`, `dateTo`) | `GET /events` (`kind`, `client`, `user`, `from`, `to`), newest first, by cursor; no IP filter |
| `GET /users?search=&briefRepresentation=…`, `GET /users/count`, `GET /roles/{role}/users`, `GET /groups/{id}/members` | besides those: `POST /users/query?max=&cursor=` and `POST /users/query/count` with criteria in the body (see User queries) |
| `GET /users/{id}/credentials` | same; metadata only (`id`, `kind`, `label`, `createdAt`), never secrets |
| `DELETE /users/{id}/credentials/{credentialId}` | same; the password takes the password history along; recorded as `delete` on `Credential` (`users/{id}/credentials/{credentialId}`) instead of an `ACTION` on the user |
| `PUT /users/{id}/credentials/{credentialId}/userLabel` (plain text) | `PUT .../credentials/{credentialId}/label` (`{"label"}`): trimmed, 1 to 255 characters (`missingCredentialLabel`, `credentialLabelTooLongMessage`); answers the credential and records an `update`, which Keycloak does not |
| `PUT /users/{id}/disable-credential-types` (`["otp", ...]`) | `DELETE /users/{id}/credentials?kind=otp`: deletes every credential of one kind; the password history is not addressable on its own |
| `GET /attack-detection/brute-force/users/{id}` (`disabled`, `numFailures`, `numSecondaryAuthFailures`, `numTemporaryLockouts`, `lastFailure`, `lastIPFailure`, `failedLoginNotBefore`) | `GET /users/{id}/login-failures` (`locked`, `lockedUntil`, `failures`, `secondFactorFailures`, `temporaryLockouts`, `lastFailure`, `lastIp`), zeros when there are none |
| `DELETE /attack-detection/brute-force/users/{id}`, `DELETE /attack-detection/brute-force/users` | `DELETE /users/{id}/login-failures` (404 for unknown users), `DELETE /login-failures`; `delete` on `UserLoginFailure`; this ends temporary lockouts, a permanently locked out user stays disabled until enabled |
| `GET /users/{id}/sessions`, `GET /users/{id}/offline-sessions/{client}` | `GET /users/{id}/sessions`: online and offline sessions (`kind`) with the sorted `clientId`s taking part |
| `GET /clients/{id}/user-sessions`, `GET /clients/{id}/offline-sessions`, the console's session list | `GET /sessions` (`user`, `client` by id, `kind`): the realm's live sessions, oldest first, by cursor, each with its `userId`; needs `view-users` |
| `POST /users/{id}/logout` | `DELETE /users/{id}/sessions` ends the online sessions; `?scope=all` also the offline ones and sets the user's `revokedBefore` to now, so every token issued to the user so far is rejected. Clients using back-channel logout get logout tokens after the commit; a client that cannot be told is logged |
| `DELETE /sessions/{session}` (`isOffline`) | same, for online and offline sessions alike; the session's user must be one the actor may manage (403 `error-superior`), as for `DELETE /users/{id}/sessions` |
| `GET /users/{id}/consents`, `DELETE /users/{id}/consents/{clientId}` | same, the client by internal id; revoking a consent also ends the client's part of the user's offline sessions and offline sessions left without clients, as Keycloak revokes the offline tokens |
| `POST /logout-all`, `POST /push-revocation` | `revokedBefore` of `/settings/tokens` (the realm) or of a client. The realm's, like a user's, also ends single sign-on: a browser whose session was last authenticated before it signs in again. The sessions stay listed until they expire; Keycloak's `logout-all` deletes them |
| `GET /keys` (`KeysMetadataRepresentation`: active `kid`s by algorithm, keys with provider, `publicKey`, `certificate`) | `GET /keys`: `id`, `kid`, `algorithm` (a JWS algorithm, or `RSA-OAEP` for encryption keys), `status` (`active` signs and verifies, `passive` only verifies, `disabled` neither; an encryption key is encrypted for and decrypts while active, only decrypts while passive), `priority`, `createdAt` and the public part as a JWK (`use: enc` for encryption keys); never private material |
| Key providers as components (`rsa-generated`, `hmac-generated`, `ecdsa-generated`, … with `priority`, `active`, `enabled`) | `POST /keys` (`{"algorithm", "priority"?, "status"?}`) generates a key, by default above every key of its algorithm; `POST /keys/rotations` (`{"algorithm"}`) adds a signing key above them and makes the algorithm's other active keys passive; `PUT /keys/{id}` (`{"status", "priority"}`); `DELETE /keys/{id}`. A change leaving an algorithm without an active key is a 409. `POST /keys/imports` imports a key made elsewhere (PKCS #8 PEM and certificate, or an HMAC secret; m3-crypto.md); keystores are not read |
| `/authentication/flows`, `.../flows/{alias}/executions` (executions with `index` and `level`, raise/lower priority, `authenticationConfig` by id) | `GET/POST /authentication/flows`, `GET/PUT/DELETE /authentication/flows/{id}` with the whole step tree as one document: steps `{"type": "authenticator", "requirement", "provider", "config"?}` or `{"type": "sub_flow", "requirement", "name", "form"?, "steps"}`. `PUT` replaces the tree; a step sent back with its `id` keeps it, so logins in progress keep their place. Steps are checked against the login engine's providers: unknown providers, conditions outside conditional sub-flows, form actions outside forms a `form` that is no form and configurations the step cannot run with (`steps[i].config.<key>`) are field errors on `steps[i]…`; a disabled step may name a provider that is not available. Built-in flows are read-only, client authentication flows are built in only |
| `POST /authentication/flows/{alias}/copy` (`newName`) | `POST /authentication/flows/{id}/copies` (`{"alias", "description"?}`): not built in, fresh step ids |
| `browserFlow`, `registrationFlow`, `resetCredentialsFlow`, `clientAuthenticationFlow`, `firstBrokerLoginFlow` on the realm (aliases) | `GET/PUT /authentication/bindings` by flow id; every bound flow must exist and be of the binding's kind; deleting a bound flow is a 409 |
| `/authentication/required-actions/{alias}` with raise/lower priority and `/config`; `POST /authentication/register-required-action` and `/unregistered-required-actions` | `GET /authentication/required-actions` (by priority), `PUT .../{alias}` (`{"enabled", "defaultAction", "priority", "config"}`); a disabled default action is refused. `POST /authentication/required-actions` (`{"alias", "name", "provider", "enabled", "defaultAction", "priority", "config"}`) registers an action of a provider the server offers or of one of the realm's installations performing required actions (m24), whose usage schema checks `config` here and on every change; without `priority` it runs after the realm's others. Aliases are unique (409). `DELETE .../{alias}` removes it, unless its provider is built in (409: disable those) |
| `/authentication/authenticator-providers`, `/form-providers`, `/form-action-providers` | `GET /authentication/providers`: the id and kind (`authenticator`, `condition`, `form`, `form_action`) of every provider of the login engine; their configuration is not described yet |
| `GET /clients/{id}/service-account-user` | same (`view-clients`), 404 for clients without the client credentials grant |
| `GET/PUT /users/profile` (`UPConfig`) | `GET/PUT /settings/user-profile`: attributes, groups, unmanaged attribute policy in camelCase; validations as `{"type": "length", "min": 3}`; duplicate attributes, unknown groups and invalid patterns are field errors |
| `GET /users/{id}?userProfileMetadata=true` | `GET /users/{id}/profile`: the attributes an administrator sees, each `read_only`, `optional` or `required` |
| `GET /group-by-path/{path}` | same; also `path` on every group of `GET /users/{id}/groups` |
| `GET /roles/{name}/users`, `GET /clients/{id}/roles/{name}/users` | `GET /roles/{id}/users`, `GET /clients/{id}/roles/{id}/users`: direct holders, by username, paged; `view-users` |
| `GET /roles/{name}/groups`, `GET /clients/{id}/roles/{name}/groups` | `GET /roles/{id}/groups`, `GET /clients/{id}/roles/{id}/groups`: groups with a direct mapping, realm and organization groups alike (`organizationId` on the latter), by name, paged; `view-users` |
| `GET /users?q=name:value …` | whitespace-separated pairs, all must match, at most 16; no quoting, so names and values cannot contain spaces; a pair without `:` is a 400 |
| `GET /roles/{name}/users` needs view of the role's container and `query-users` | `view-users` alone (it already shows every user's role mappings) |
| `/groups/{id}/role-mappings/realm`, `.../clients/{client}` | `/groups/{id}/role-mappings`, `PUT/DELETE .../role-mappings/{role}` |
| `/users`, `/users/count` | same filters (`search`, `username`, `email`, `firstName`, `lastName`, `exact`, `enabled`, `emailVerified`, `serviceAccounts`), and `origin` (`local` or `federated`) |
| `/users/{id}/role-mappings/...`, `.../composite` | `/users/{id}/role-mappings` (direct), `.../effective`, `PUT/DELETE .../role-mappings/{role}` |
| `/users/{id}/groups/{group}` | same |
| `PUT /users/{id}/reset-password` (`CredentialRepresentation`) | `PUT /users/{id}/password` (`{"password", "temporary"}`) |
| `PUT /users/{id}/execute-actions-email?client_id&redirect_uri&lifespan` (body: actions) | `POST /users/{id}/execute-actions-emails` (`{"actions", "clientId", "redirectUri"}`): the actions must be enabled required actions of the realm (field errors on `actions[i]`), the client's redirect URIs must contain `redirectUri`, and both are required; the link lives as long as `admin_issued` action tokens. The e-mail is queued in the outbox with the request and goes out once it committed (204); an `action` admin event on `users/{id}/execute-actions-emails` is recorded. Keycloak's `lifespan` override is not ported |
| `PUT /users/{id}/send-verify-email?client_id&redirect_uri` | `POST /users/{id}/verification-emails` (`{"clientId"}`): the link verifies the address and ends on an info page; queued like execute-actions e-mails, with an `action` admin event on `users/{id}/verification-emails`; Keycloak's redirect after verification is not ported |
| `POST /testSMTPConnection` (settings as a map, sent to the admin's address) | `POST /email-tests` (`{"to"}`): the realm's stored mail settings, sent at once; 204, or 502 (`bad_gateway`) with what the mail server said. A user without an address, or a realm without mail settings, is a 409 conflict (`error-no-email`, `error-undeliverable`) |
| - | `POST /users/{id}/password/validate` (`{"password"}`): `{"violations": [...], "unchecked": [...]}` with the same field errors, nothing stored; needs `manage-users`. `unchecked` names the rules the check leaves undecided by Keycloak's policy ids: `notEmail` for an account without an address, and `passwordHistory`, which only setting the password checks (comparing the candidate with the stored hashes would tell whether it is one of them) |
| - | `POST /settings/password-policy/validate` (`{"password", "username"?}`): the same answer for a login no account need have, e.g. before a registration; the login is not looked up, so the rules about it see `username` (blank: none, `notUsername` unchecked) and `notEmail` is unchecked; needs `query-users` |
| `credentials` with `secretData`/`credentialData` on user import | `PUT /users/{id}/password-hash` (`{"hash", "temporary"}`): a PHC hash one of the server's verifiers takes (built in: Argon2 with at most 64 MiB of memory, 16 passes and 16 lanes, PBKDF2-SHA-256/512 with at most 10,000,000 iterations; extensions may add others, m3-crypto.md), else `unsupportedPasswordHashMessage` on `hash` |

Collection items, role mappings and memberships are added with `PUT` and removed with
`DELETE` on their own path; no `DELETE` carries a body.

## Authentication

Callers send an access token as `Authorization: Bearer`. The token's `iss` (read before
verification only to choose the keys) must be one of three realms; the token is then verified
by `kc_oidc::endpoint::active_access_token` with that realm's keys (signature, `typ`, expiry,
revocation, enabled client and user, `revoked_before` of realm, client and user):

| Issuer | Reach |
|--------|-------|
| the addressed realm | that realm |
| the realm `master` of the addressed tenant (the tenant's admin realm) | every realm of the tenant |
| the realm `master` of the system tenant (operators) | every realm of every tenant |

Requests address a scope (`request::Scope`): one realm, a tenant as a whole for its realms, or
the installation for its tenants (addressed through the system tenant only). Every scope goes
through one pipeline - authenticate against the realms allowed to address it, open the
tenant's transaction, load the scope, authorize the action on its target (`AdminTarget::Realm`,
`AdminTarget::Tenant` or `AdminTarget::Installation`). Realm tokens never reach a tenant
target, so a realm's own admins cannot create or delete realms, and only operators reach the
installation.

This settles decision 1 for the admin API: Keycloak's `master` realm becomes the system
tenant's admin realm, and each tenant may have its own admin realm called `master`. Tokens of
any other realm are invalid (401), so a caller cannot reach another tenant, and nobody learns
whether a tenant or realm exists before presenting a valid token; afterwards unknown tenants
and realms answer 404.

The caller's admin roles are read from storage on every request: the user's effective roles
(direct, groups, default role, composites), limited to what the token's client may carry
(`granted_roles`: everything with full scope, otherwise its role scope), filtered to the roles
of the issuing realm's `realm-management` client. Keycloak reads them from the token's
`resource_access` claim; here revoking a role takes effect immediately and does not depend on
the client's mappers.

Tokens must be for the admin API, or they are invalid (401): their `aud` must contain
`admin-api`, and their client must be bound to the issuing realm's built-in `admin-api` scope
when the request comes (as a default scope, or as an optional one the token was issued for).
The scope adds the audience; it is no realm default, so applications never get it by default.
`admin-cli`, `admin-ui` and the bootstrap admin client have it as a default scope, and automation clients
get it when a realm admin binds the scope to them. The binding is checked by the scope's id on
every request, so unbinding the scope cuts off tokens already issued, and neither renaming the
scope nor another scope or mapper adding the audience reaches the API.

Only realm admins let clients reach the admin API, since every administrator who signs in to
such a client hands it their admin roles: they bind the `admin-api` scope to a client (a binding
kept by an update needs nobody), make it a realm default scope or allow it to dynamic
registrations, change or delete the scope, and change the mappers and scope mappings of the
scope and of the built-in clients (`admin-cli`, `admin-ui`, `realm-management`).

Keycloak's admin REST API took any access token of the realm until 26.8.2, so an application
holding an administrator's token (a full-scope client the administrator signed in to) could call
it. 26.8.2 added the client scope `kc-admin-api`, whose mapper `oidc-admin-api-audience-mapper`
adds the realm's admin API URL as audience; the API wants that audience and the scope in the
token's `scope` (`--spi-admin--audience-check-enabled=false` turns it off). It checks the token,
not the client's current binding, and lets `manage-clients` bind the scope. Here the audience is
`admin-api` for every realm, since the issuer already names the realm, and the check cannot be
turned off.

### Step-up before changes

A realm may ask its administrators for a recent authentication before they change anything:
`settings/admin` holds `{"stepUp": {"reauthenticationSeconds", "level"?}}`, changed by realm
admins only (`Administer`), and nothing by default. The realm that issued the token decides, so
a tenant's admin realm sets it for the tenant's administrators. A request whose actions change
something (`Manage`, `MapRoles`, `ManageMembership`, `Impersonate`, `Administer`) needs the token's session to
be a login of this server authenticated at most that long ago and, with `level`, to have reached
it within that time (`kc_oidc::step_up`, shared with the account API). Otherwise it answers 401
with `WWW-Authenticate: Bearer error="insufficient_user_authentication", max_age="…"` and
`acr_values` for a level (RFC 9470), once the actor is known to be allowed, so a forbidden
change still answers 403. Reading needs nothing more, nor does deciding what a listing shows.
Service accounts sign nobody in and are never asked; sessions JWT bearer, CIBA, impersonation
or token exchange started never pass. The setting travels in realm documents (`settings.admin`).
Keycloak has no such setting: its admin console relies on the admin realm's session lifetimes.

## Authorization

`AdminAuthorizer` is the extension point (`authorize(actor, action, target) -> Result<(),
Denied>`); `RoleAuthorizer` is the built-in, pure implementation: the target realm must be
within the actor's reach and one of its roles must grant the action, or the target is an
organization the actor administers as a member (m15-organizations.md). The default,
`PermissionAuthorizer`, adds fine-grained permissions on top (below). Authorizers get the
addressed tenant's facts through a port (`kc_core::AuthorizationFacts`) and the request time.

| Role of `realm-management` | Grants |
|---------------------------|--------|
| `view-realm` / `manage-realm` | realm settings (except events), realm roles, client scopes with their mappers and scope mappings, listing keys (changing them: `realm-admin`), flows, flow bindings, required actions |
| `view-clients` / `manage-clients` | clients, client roles, secrets, the clients' mappers and scope mappings |
| `view-users` / `manage-users` | users, groups, memberships (`ManageMembership`), role mappings (`MapRoles`), passwords, credentials, login failures, sessions, consents |
| `view-events` / `manage-events` | admin events; event settings (so `manage-realm` cannot switch off auditing) |
| `view-organizations` / `manage-organizations` | organizations, their members and groups (m15-organizations.md) |
| `view-identity-providers` / `manage-identity-providers` | identity providers (m14-brokering.md) |
| `view-realms` / `manage-realms` | only in admin realms: listing, creating, importing and deleting the tenant's realms (the system tenant's: every tenant's) |
| `view-tenants` / `manage-tenants` | only in the system tenant's admin realm: the installation's tenants |
| `impersonation` | links that open a client signed in as a user (`Impersonate`, m18-grants.md), and the impersonation token exchange |
| `realm-admin` | everything (composite of all of the above the realm holds) |

The blueprint gives a realm the roles of what its admins administer
(`kc_core::Administration`): every realm the roles above `view-realms`, a tenant's admin realm
also `view-realms`/`manage-realms`, the system tenant's admin realm also `view-tenants`/
`manage-tenants`. Keycloak has `create-realm` in its `master` realm and no tenants; regular
realms here hold no roles they could never use. Realm exports compare built-ins with the
blueprint of the realm's own administration.

`manage-*` implies `view-*` of the same area. Handlers declare their permission in their
signature (`AdminRequest<ManageClients>`), and the route table only takes handlers whose first
extractor is such a guarded request (`api::GuardedArgs` over axum's handler arguments), so a
route without a permission does not compile. The OpenAPI document lists each operation's
`x-required-roles` (the narrowest roles that together allow it; `realm-admin` always does) and
`x-addressing` (`realm`, `organization`, `tenant` or `installation`: whose tokens reach it).
`tests/integration/authorization_matrix.rs` sends every operation of the document without a token (401),
with a token without roles (403), with a role of another area (403) and with exactly the
documented roles (neither 401 nor 403), and sends every realm operation reading or deleting by
id the ids of another realm's and another tenant's entities (404, nothing deleted). A permission is one
or more actions, all required (`ManageOrganizationUsers`: organizations and users), on the
addressed realm or on the organization the path names.

`view-events` reads admin events (`manage-events` implies it); `impersonation` allows the
impersonation links and token exchange (m18-grants.md) for users whose roles the holder all supervises
(role supervision, below). `query-users` allows user queries
(`POST /users/query` and `/count`), which then show only the users fine-grained permissions let
the admin view (as in Keycloak, where `query-users` alone lists nobody); `view-users` and
`manage-users` include it and show everyone. `query-groups` does the same for
`GET /groups`, which then lists the topmost groups the admin may view (see Fine-grained
permissions). `query-clients` and `query-realms` exist and are
part of `realm-admin`, so applications can reference them in composites, but they grant nothing
yet. `view-identity-providers`/`manage-identity-providers` guard the identity providers
(m14-brokering.md); `view-authorization` and `create-client` come with the endpoints that need
them. The
bootstrap administrator gets `realm-admin` of the system tenant's `master` realm.

Getting an admin token (Keycloak 26: `bootstrap-admin user|service`, `admin-cli` with the password
grant):

- People: the device grant of the built-in `admin-cli` client of the admin realm
  (`POST …/protocol/openid-connect/auth/device` with `client_id=admin-cli`, approve in the
  browser, poll the token endpoint). Approving a device always shows a confirmation page, so a
  `verification_uri_complete` link opened in a signed-in browser never approves on its own
  (RFC 8628 section 5.4).
- Browser admin UIs: the built-in public `admin-ui` client of every admin realm (the system
  tenant's `master` and each tenant's `master`), with the authorization code grant and PKCE,
  also through headless login (m7-browser-login.md) for the UI's own sign-in form. Its redirect
  URIs come from the server's configuration, the same in every admin realm, and nobody changes
  them through the API (409 `error-built-in` for any change of the client):

  | Setting | Effect |
  |---------|--------|
  | `admin.ui.redirect_uris` (`KC_ADMIN__UI__REDIRECT_URIS='["https://admin.example.com/ds/prod/callback"]'`) | where the client sends authorization codes, compared exactly; their origins may call the admin API from browsers (CORS below). Unset, the client signs nobody in |
  | `admin.ui.post_logout_redirect_uris` | where browsers may go after signing out of the admin UI |

  Every start makes the client of each admin realm what the configuration says, and creates it
  in admin realms from before it existed; a client with the `client_id` `admin-ui` that is not
  the built-in one is left alone, with a warning. New tenants get the client as configured.
  Exports leave it out, as the configuration, not the realm, holds its URIs.

  **CORS:** for the origins of `admin.ui.redirect_uris` only, the admin API answers preflight
  requests (`GET, POST, PUT, DELETE`; `Authorization`, `Content-Type`, `If-Match`) and lets the
  answers be read, exposing `Allow`, `ETag`, `Location`, `Retry-After` and `WWW-Authenticate`.
  This holds for every path below `/admin/v1`, routed or not, and for refusals made before the
  API runs, such as those for the tenant's rate or the realm's TLS requirement. No
  credentials mode: the API reads bearer tokens, never cookies. Other origins get no CORS
  headers at all. The headless login endpoints answer preflights like the token endpoint, and
  let the login's client's web origins read their answers. Keycloak's admin console is served
  from the server's own origin and needs none of this.
- Automation: `KC_BOOTSTRAP__ADMIN_CLIENT__CLIENT_ID` and `KC_BOOTSTRAP__ADMIN_CLIENT__SECRET`
  create a confidential client in the system tenant's `master` realm whose service account holds
  `realm-admin`; it uses the client credentials grant. The operator chooses this secret, so,
  like every chosen client secret, it needs at least 32 characters (checked when the
  configuration loads), and the built-in client ids are refused. Like the bootstrap administrator it is created once and never
  changed by later starts.

The bootstrap credentials apply only to an installation nobody administers: every start (and
`kc-server import`) first looks for an effective holder of `realm-admin` in the system tenant's
`master` realm, a person or a service account, enabled or not: a user with the role mapped
directly or through a composite role, a member of a group (or of a subgroup of a group) mapped
to such a role, or any user at all when the realm's default role contains it. A group without
members administers nothing. With none, the configured
administrator and admin client are created (both on the same start); with one, nothing is
created, whatever became of the accounts the settings once created, and a warning names each
bootstrap credential that is still configured (the setting, never its value). So deleting or
renaming the bootstrap administrator after creating personal accounts is final: a restart does
not bring the account back with the configured password, and an admin client added to the
configuration of an administered installation is not created (create it through the admin API).
Only an installation left without any holder of `realm-admin` is bootstrapped again, which is
also the way back in after losing every administrator. Keycloak creates its temporary bootstrap
admin only while the master realm has no user at all.

The bootstrap administrator is created with the `update-password` required action: the
configured password signs in once, and the first login (browser, device grant approval or
headless) has to choose another, so the value kept in a secret or values file is no credential
afterwards. Remove the settings after the first start all the same.

Protected built-ins: the `realm-management`, `admin-cli` and `admin-ui` clients cannot be deleted or renamed, `admin-ui` not changed at all, the roles of `realm-management` and
the realm's default role cannot be deleted or renamed, service accounts are deleted only with
their client and have no password.

## The caller (`GET …/me`)

Keycloak's admin console learns what an administrator may do from `whoami`
(`/admin/{realm}/console/whoami`: the user, the realm and every realm's admin roles). Here
`GET /admin/v1/realms/{realm}/me` answers, for any token that reaches the realm:

- the user (`id`, `username`, names, whether a service account) and the token's `clientId`;
- the `issuer` (`tenant`, `realm`) and so the `reach`: `realm`, `tenant` (a tenant's admin
  realm) or `installation` (the system tenant's admin realm);
- the `realm-management` roles held through the token's client, composites expanded, which
  apply to every realm within reach;
- the `organizations` of the issuing realm the user administers as a member, with their names
  and `access` (`view`, `manage`);
- `stepUp`, the issuing realm's step-up before changes and whether the token's session meets it
  now (absent when the realm asks none, and for service accounts), and `authenticatedAt`, the
  session's last authentication.

It needs no role, so organization admins and fine-grained admins use it too. A client hides or
disables actions from it; every request is still decided by the server, and fine-grained
permissions may allow more on single users, groups and clients than the roles say.

## Escalation guards

Whatever authorized a request (roles or fine-grained permissions), an admin cannot hand out more
than they hold (`kc_admin_api` module `escalation`, checked after authorization):

- A role of `realm-management`, itself or through composites, reaches users only through realm
  admins and admins holding it: granting or revoking it for a user or a group, adding it to or
  removing it from a composite, joining or leaving a group that carries it (its own mappings
  and its ancestors'), moving a group below or away from such a parent and making such a group a
  default group all answer 403 `error-admin-role-not-held` otherwise. `realm-management` roles
  without an `AdminRole` (`query-clients`, `query-realms`) only realm admins hand out.
- Managing a user (every operation of the `ManageUser` kind: changing, deleting, passwords,
  credentials, login failures, sessions, consents) needs every admin role the user effectively
  holds: 403 `error-superior` otherwise, so a `manage-users` admin cannot take over a realm
  admin by resetting their password. Viewing is not guarded.
- Importing into an existing realm needs `realm-admin` (`AdminAction::Administer`): a document
  can hand out any role, membership and composite at once. Editing role supervision needs it
  too.
- Managing a client whose service account holds admin roles the actor does not hold is refused
  (403 `error-superior`): changing its credentials (a secret, a rotation, keys) would sign in
  as its service account. Keycloak lets `manage-clients` regenerate any client's secret.
- A client the `admin-api` scope is bound to is changed by realm admins only (403
  `error-realm-admin-only`): its settings, secret, protocol mappers, scope mappings and its
  deletion. Whoever repoints such a client collects the admin roles of everyone signing in to
  it, so `manage-clients` and fine-grained client permissions do not reach it.
- What lets a lesser admin take over accounts is for realm admins only (403
  `error-realm-admin-only`): trusting a provider's e-mails (`trustEmail`, which links accounts
  with the same verified e-mail), pointing an identity provider at another source (which
  would sign in as its linked users), any change to a provider that may grant admin roles,
  exporting with `secrets=true` (secrets and password hashes,
  from `…/document` and `…/document/users` alike),
  and changing a built-in client (`admin-cli`, `realm-management`; `admin-ui` nobody changes), whose redirect URIs could
  send admins' codes elsewhere. A provider's trust a realm admin gave stays when lesser admins
  change the provider otherwise.
- Organization admins remove only members whose admin roles they hold, and take away only
  organization groups whose roles they could hand out.
- Mapping roles to a user (`MapRoles`) and changing their memberships (`ManageMembership`) are
  managing them: both need their admin roles as well.
- Deleting a group takes the roles of its whole subtree from the members: admin roles among
  them need their holders, as for leaving the groups.
- Power that comes from no `realm-management` role is guarded alike (module `delegation`).
  Managing a user who administers an organization as its member needs the same on that
  organization: `manage-organizations` (`view-organizations` for a `view` admin), or the same
  administration of that organization. Managing a user to whom a granting fine-grained
  permission applies needs the role the permission amounts to (`manage-clients` for client
  permissions, `manage-users` for user, group and role permissions, `manage-organizations` for
  organization permissions; the `view-` role when it only views), or being someone the
  permission applies to as well: 403 `error-superior` otherwise. The permission is judged for
  the user as stored, without a client and through each client its policies name, with the
  client scopes they name; policies over token claims and time windows are judged at the
  request. Roles and groups the policies of such a permission name (through aggregates too,
  subgroups of a `subtree` group included) are handed out and taken away under the same
  condition: 403 `error-admin-role-not-held` otherwise. So a `manage-users` admin no longer
  resets the password of an organization admin or of a delegated client admin, nor joins the
  group a permission is for. Joining an organization a policy names is not guarded this way.
- Exporting a realm (`GET .../document`, `GET .../document/users`) needs `realm-admin`, with
  or without secrets: the document shows every area, identity providers, organizations,
  admin permissions and installed modules included.
- Adding a role to a composite, or taking it out, is a grant to every holder of the
  composite: besides the admin roles it needs the role supervised when fine-grained
  permissions authorized the request, and `realm-admin` when the composite is the realm's
  default role or a role of `realm-management` (403 `error-realm-admin-only`).
- Generating, importing, rotating, changing and deleting realm keys needs `realm-admin`
  (`AdminAction::Administer`): the admin API trusts every token the realm's keys verify, so
  whoever adds a key whose private part they know signs tokens for any administrator.
  `view-realm` still lists the keys. Keycloak leaves keys to `manage-realm`.

Keycloak lets admins map only admin roles they hold (and with FGAP v2 only realm admins map
admin roles) and guards impersonation the same way, but lets `manage-users` reset any user's
password and does not look through composites; here the rules are the same for every path a
role can take to a user.

## Policies (`kc-authz`)

Fine-grained permissions decide with policies, as Keycloak's Authorization Services do; the
policy core is the `kc-authz` crate, pure and shared with resource servers later (M20).

- A policy (`kc_model::authz::Policy`, a realm aggregate with a unique name) holds one rule and a
  logic (`positive`, or `negative` to invert its decision). Rules: `users` (the asking user is
  one of them), `clients` (the asking client is), `roles` (every `required` role is held and at
  least one of the roles; held means effective: through groups and composites), `groups` (a
  member of one of them, or with `subtree` of a group below it; Keycloak's `extendChildren`),
  `organizations` (a member of one of them), `time` (UTC bounds: `notBefore`, `notOnOrAfter`,
  and inclusive ranges of years, months, days of the month, hours and minutes) and `aggregate`
  (other policies combined by a strategy). The rules about the request's token, `client_scopes`
  and `claim`, are for resource servers (m20-authorization.md); the realm's policies refuse
  them (400 `error-unsupported` at `rule.client_scopes`, `rule.claim`).
- Decision strategies: `unanimous` (every decision permits), `affirmative` (one permits),
  `consensus` (more permit than deny). Without any decision every strategy denies, and a policy
  that no longer exists denies.
- Keycloak's flags are types here (`RoleRequirement::Required`, `GroupReach::Subtree`); `fetchRoles`
  and groups claims have no counterpart: the identity's roles and groups are always read from
  storage before deciding (`kc_authz::Identity`: user, client, effective roles, direct groups
  and their lineage, time). JavaScript, regex and client-scope policies are not ported; M20
  adds the policies resource servers need.
- `Policies::compile` turns a realm's policies into decision trees once: aggregates hold the
  policies they combine, so deciding reads nothing else, and an aggregate naming a missing policy
  or containing itself (directly or through others) does not compile.

## Fine-grained permissions (model)

Keycloak 26 (FGAP v2) keeps admin permissions as scope-based permissions of a hidden
`admin-permissions` client: a resource type, optionally some resources, scope names as strings
and policies. Here an admin permission (`kc_model::authz::AdminPermission`, a realm aggregate
with a unique name) holds:

- a `Grant`: the entities of one type it is about (`Targets::All` or `Targets::Only(ids)`; for
  groups `GroupTargets`, which can also name `Subtrees(ids)`: the groups and every group below
  them, present and future) and what it allows on them, typed per type so no access of another
  type can be named:
  `Users` (`view`, `manage`, `impersonate`, `delegate`, `map_roles`, `manage_group_membership`,
  `reset_password`), `Groups` (`view`, `manage`, `manage_membership`, and for their members
  `view_members`, `manage_members`, `impersonate_members`, `delegate_members`,
  `manage_membership_of_members`),
  `Clients` (`view`, `manage`, `map_roles`, `map_roles_client_scope`, `map_roles_composite`),
  `Roles` (`map_role`, `map_role_client_scope`, `map_role_composite`) and `Organizations`
  (`view`, `manage`); `delegate` and `delegate_members` let the permitted users and service
  accounts act for the users as delegates (M18, token exchange delegation);
- an `Effect`: `permit` or `deny`; Keycloak has no effect and denies through policies that do
  not match;
- the policies that select the admins it applies to, combined by a decision strategy (Keycloak
  accepts only unanimous).

The admin API manages them at `GET/POST /policies`, `GET/PUT/DELETE /policies/{policy}`,
`GET/POST /permissions` and `GET/PUT/DELETE /permissions/{permission}` (Keycloak:
`/clients/{admin-permissions client}/authz/resource-server/policy|permission/...`), with
`view-realm` to read and `realm-admin` to create, change and delete (403 for `manage-realm`
alone): permissions and their policies decide who administers what, so writing them would let
whoever manages the realm grant themselves access to clients, users, groups and organizations.
Keycloak leaves them to `manage-realm`. Bodies: a policy is `{"name", "description"?,
"logic"?, "rule"}` with the rule as `{"users": [ids]}`, `{"clients": [ids]}`,
`{"roles": {"<id>": "required" | "optional"}}`, `{"groups": {"<id>": "group" | "subtree"}}`,
`{"organizations": [ids]}`,
`{"time": {"notBefore"?, "notOnOrAfter"?, "years"?, "months"?, "daysOfMonth"?, "hours"?,
"minutes"?}}` (intervals `{"first", "last"}`) or `{"aggregate": {"policies": [ids],
"strategy"}}`; a permission is `{"name", "description"?, "grant": {"<type>": {"targets": "all" |
{"only": [ids]} | {"subtrees": [ids]} (groups only), "access": [...]}}, "effect"?, "policies":
[ids], "strategy"?}`. Everything they
name must exist in the realm (400 at e.g. `rule.users.<id>`, `grant.users.targets.<id>`,
`policies.<id>`), rules, accesses and policy lists must not be empty, time intervals must be
ordered and in range (`error-reversed-interval`, `error-out-of-range`), an aggregate must not
contain itself (`error-policy-cycle` at `rule.aggregate.policies`), aggregates nest at most 8
deep and one aggregate decides at most 1024 policies, each counted as often as it is reached
through nested aggregates (`error-policy-too-deep`, `error-policy-too-large` at the same
field), and a policy still named cannot be deleted (409 `error-policy-in-use`). Reads answer an `ETag`, changes take `If-Match`;
changes are `AuthorizationPolicy` and `AdminPermission` admin events.

Policies and permissions are stored per realm (`PolicyRepository`, `AdminPermissionRepository`;
Postgres keeps their content as JSON and the policies they name as relations): a policy an
aggregate or a permission names cannot be deleted, and the entities a grant or rule names are
plain ids, so deleting one leaves the permission or policy, which no longer matches it. Realm
documents carry them by natural key (m9-export-import.md).

## Fine-grained permissions (evaluation)

Roles decide first and permissions only add: an action a `realm-management` role grants is
allowed whatever permissions say, as in Keycloak. Otherwise, for an action on one user, group,
client or organization of the actor's own realm (admins of other realms hold no permissions
there), `kc_authz::AdminPermissions` decides:

- A permission applies to the actor when its policies, combined by its strategy, permit the
  actor (`kc_authz::Identity`: user, client, effective roles, groups and their ancestors, time).
- Permissions are considered by specificity, nearest first: those naming the entity, then for a
  user the member access of their groups by distance (direct groups, their parents, …, so member
  access reaches subgroups, whether the groups are named or subtree roots), then member access on
  all groups (for users in any group), and for a group the subtrees of its ancestors by distance
  (`GroupRepository::ancestors`), then those covering every entity of the type. The first level with an applicable permission
  decides: a denial among them wins, otherwise the action is allowed. Without an applicable
  permission at any level it is denied.
- Access is exact: `manage` does not include `view`.

Keycloak counts a permission whose policies do not match the admin as a denial, so a
permission meant for one admin blocks others, and its outcome can depend on the order
permissions are collected in. Here a permission that does not apply is ignored, denials are
explicit (`effect: deny`) and the nearest level decides, independently of order. A realm whose
policies do not compile (an aggregate cycle stored around the admin API) gets nothing from
permissions; this is logged.

What permissions allow so far (the permission types `ViewUser`, `ManageUser`, `MapUserRoles`,
`ViewGroup`, `ManageGroup`, `MapGroupRoles`, `ManageMembership`, `ViewClient`, `ManageClient`,
targeting the entities the path names): reading, updating and deleting a user, its profile,
group memberships, role mappings, credentials, passwords, login failures, sessions and
consents; granting a user roles and revoking them (`map_roles`); reading, changing, moving and
deleting a group, its subgroups (`POST /groups/{group}/children` creates one) and role mappings
(`manage`); adding users to groups and removing them (`manage_membership` on the group and
`manage_group_membership` on the user, both needed, as in Keycloak); reading, updating and
deleting a client, rotating its secret and reading its service account; the organization
endpoints. On users and on what groups confer, permissions only take effect within role
supervision (below). Still decided by roles only: the offset listings (`GET /users`,
a group's members, clients), creating top-level groups, client roles, protocol mappers and
scope mappings. A group's subgroups are listed to admins acting through permissions when they
may view the group, and each page keeps the subgroups they may view (so it may hold fewer than
`max`). `GET /groups` shows an admin holding `query-groups` but not `view-users` the topmost
groups of what they may view: every group they may view whose parent they may not, at any depth,
by name, each with its `path`, so the names of the ancestors they may not view place it in the
tree. `search` narrows this list by name, and `GET /groups/{group}/children` leads further down.
The list is worked out from the groups the permissions name, not by reading the realm's groups. Keycloak's `impersonate` and `reset-password` accesses and the `Roles` grants are stored
but not yet consulted.

Two endpoints answer questions before anyone clicks (neither exists in Keycloak):

- **`POST …/realms/{realm}/permission-checks`** (any token reaching the realm) takes up to 100
  `{"operation": "PUT /admin/v1/realms/{realm}/users/{user}", "target": {"user": "…"}}` and
  answers, in order, `{"allowed": true}` or the refusal the operation would give before
  running: `status`, `kind` and `code` (`error-superior`, `error-admin-role-not-held`, …). The
  operation is the method and the path as the OpenAPI document writes them, among the
  operations addressing a realm or an organization; `target` holds the ids of the path's
  captures, the realm being the addressed one. Each check runs the operation's own
  authorization: roles or fine-grained permissions, role supervision, the guards on its target
  and the step-up (401 when the session lacks it); a missing target is 404. What an operation
  decides from its body (which role a grant hands out, a built-in client's `clientId`) only the
  operation decides. An unknown operation is a field error at `[n].operation`
  (`error-unknown-operation`).
- **`POST …/realms/{realm}/permissions/evaluations`** (`view-realm` and `view-users`) takes
  `{"admin": "<user>", "client"?: "<client>", "access": {"type": "user", "user": "…", "access":
  "manage"}}` (also `group`, `client`, `role`, `organization`, with their accesses) and answers
  what the realm's permissions decide for that administrator (`decision`, absent when none
  applies), every permission covering the access at its most specific `level` with whether its
  policies select the administrator (`applies`), whether it `decided`, and each policy's
  decision, plus the administrator's `realm-management` roles, which allow operations by
  themselves. Keycloak evaluates resource servers' permissions
  (`clients/{client}/authorization/evaluations`, here too) but not its admin permissions.

## Subtree delegation

A permission on `{"subtrees": [ids]}` delegates whole branches of the group tree: an admin
holding `manage` on the subtree of `team` changes `team` and every group below it, now and after
they are created or moved in, without permissions per group. Keycloak has no such resource set
(its group permissions name single groups; v1 named them by path). On top of authorization:

- Moving a group needs `manage` on the group and on its new parent (a top-level destination
  needs `manage-users`), so a group neither leaves nor enters a subtree the admin does not
  manage. Moves, memberships, role mappings and deletions also pass the escalation guards and,
  for admins acting through permissions, role supervision: the roles a group confers on its
  members (its mappings and its ancestors') change hands, so a move needs those of the old and
  the new parent supervised, a membership change those of the group, and a deletion those of the
  whole subtree (`kc_core::group_subtree`).
- Membership changes stay inside: the group must be in the delegated subtree, and the user one
  the admin may change memberships of and supervises.
- Whether a request was authorized by roles or by permissions is recorded with it
  (`request::Authority`), so supervision applies exactly to the latter, organization admins
  acting on their organization counting as authorized by roles.

Listings by permission (user queries, for admins holding `query-users` but not `view-users`):
the actor's applicable permissions are found once, then candidates are read in batches of
`limit::SCAN_BATCH` with their group lineages (`UserRepository::memberships_of`, one query per
batch) and kept when the permissions let the actor view them, with the same levels as for a
single user. Once a page holds a user it reads at most `limit::SCAN_BUDGET` (1000) candidates, so
it may hold fewer users than `max`; its cursor is always the last user of the page, never a
candidate the actor may not view, since a cursor is readable by its holder. The next page
therefore reads again the candidates after that user that were not shown. A page that has found
no user keeps reading up to `limit::SCAN_UNSEEN_BUDGET` (10 000) candidates; if none of them may
be viewed, the page is empty and carries no cursor, which ends the listing even when users
beyond that stretch could be viewed. The count reads the candidates the same
way, one batch after the other, up to `limit::COUNT_BUDGET` (10 000): a query that finds more is
refused as too broad (`400`, `error-too-broad` on the body) instead of answering a number that
would be a lower bound, and the admin narrows the criteria. Admins holding `view-users` count in
the database without that limit.
Keycloak instead turns view permissions into database filters (ids, groups without their
subgroups), which can disagree with what a single read allows; here both use one evaluation.
Offset listings cannot skip what they do not show, so `GET /users` keeps needing `view-users`.

## Role supervision

Admins acting through fine-grained permissions (those whose `realm-management` roles do not
allow the action) are also bound by role supervision, a relation between the roles of a realm.
Keycloak has nothing like it: it guards role mappings with `map-role` permissions on single
roles and does not keep delegated admins away from their peers.

- `Role::supervises` holds the roles a role supervises, by id; Postgres keeps it as the relation
  `role_supervisions`, and deleting either role removes the link. An admin supervises the roles
  their effective roles supervise (direct, through groups and their ancestors, the default role,
  expanded through composites), and in turn the roles those supervise (`kc_core::supervised_roles`).
  Holding a role does not mean supervising it. A role may supervise itself, which lets its
  holders administer one another; a cycle has the same effect.
- Acting on a user through permissions (viewing, managing, mapping roles) needs every role the
  user holds to be supervised (`AuthorizationFacts::held_roles`: direct mappings and those of
  their groups and the groups' ancestors, not expanded through composites, without the default
  role); 403 `error-unsupervised` otherwise. Delegated admins therefore reach neither peers nor
  superiors nor themselves. `PermissionAuthorizer` checks it after the permissions permit, so it
  combines with whatever the permissions target (subtree delegation later) by AND.
- Granting a user a role or revoking it (`PUT`/`DELETE /users/{user}/role-mappings/{role}`,
  action `MapRoles`, part of `manage-users`; through permissions the user access `map_roles`)
  needs the role to be supervised: 403 `error-role-not-supervised`. Supervising a composite
  covers what it contains. Admin roles also follow the escalation guards.
- User queries show delegated admins only the users their permissions let them view and whose
  roles they all supervise (the batch's direct mappings read at once,
  `UserRepository::role_mappings_of`).
- Only realm admins change supervision (`AdminAction::Administer`). `GET /roles/{role}/supervised`
  (and `/clients/{client}/roles/{role}/supervised`) lists what a role supervises directly, with
  the role's view permission; `PUT`/`DELETE …/supervised/{supervised}` add (idempotent) and
  remove (404 when not linked) one role of the realm or of any client. Supervision is not part
  of the role representation or its `ETag`; changes are `Role` admin events at
  `…/supervised/{id}`. Realm documents carry it as `supervises`, referencing roles like
  `composites` do (m9-export-import.md).
- Group role mappings, memberships, moves and deletions by admins acting through permissions
  need the roles they hand out or take away supervised (subtree delegation, above).
- Admins authorized by roles, and organization admins acting on their organization, are not
  bound by supervision. Views are guarded like changes, so a listing never shows a user a
  single read would refuse.

Supervision is transitive rather than explicit-only: a hierarchy (`lead` → `member` → `intern`)
is stated once per level instead of repeating every lower role at every level above it.

## Representations

- Own serde types in `kc_admin_api::representation`, each with `From<&Model>` and a pure
  `apply(self, base) -> Validated<Model>`; inputs reject unknown members.
- Read-only members (`id`, `createdAt`, `origin`, `path`, `composite`, `client`) may be sent
  back unchanged and are ignored; a different realm `name` is an error (renames would change
  every issuer).
- Durations are whole seconds in members ending in `_seconds`; interdependent settings are
  tagged enums (`{"method": "client_secret"}`, `{"protection": "enabled", ...}`,
  `{"policy": "rotating", "max_reuse": 1}`), not flags.
- Client secrets are generated by the server, stored hashed and returned once (on creation,
  when a client switches to secret authentication, on rotation, and when a secret rotation
  client policy replaces an expired one, M17). Rotation with a grace period keeps the previous
  secret valid until `previousSecretExpiresAt`; under a secret rotation policy the secret itself
  expires at `secretExpiresAt`. A secret moving from
  elsewhere is given as the write-only `authentication.secret` on creation or update: at least
  32 characters (the stored SHA-256 digest is unsalted), it replaces the stored secret at once,
  without a grace period, and is never returned. Keycloak reads and writes `secret` in plain. A client using the
  client credentials grant gets its service account (`service-account-<client_id>`)
  automatically; it stays when the grant is removed.
- A client speaks OpenID Connect (`oidc`, the default) or SAML 2.0 (`saml`, M19); a body with
  both is refused, and a read shows only the client's own. Keycloak names the protocol in
  `protocol` and keeps either's settings in `attributes`. `POST …/clients/saml-metadata`
  answers the client a service provider's SAML metadata describes, without storing it
  (Keycloak's `client-description-converter` for SAML; see m19).
- New clients get the realm's default client scopes unless `clientScopes` is sent. Protocol
  mappers and scope mappings are sub-resources of clients and client scopes and are kept when
  those are updated.
- Users: username, e-mail, names and `attributes` are the user profile and are validated by
  `kc_core::user_profile` in the admin context (permissions, requirements, validations,
  e-mail as username, unmanaged attribute policy). Its errors keep Keycloak's message keys and
  arguments (`{"field": "username", "code": "error-invalid-length", "parameters": [...]}`)
  at the JSON path of the attribute (`attributes.<name>` for others). `emailVerified`,
  `enabled` and `requiredActions` (aliases of enabled actions) are set by the admin. New users
  get the realm's default required actions and join its default groups.
- Passwords are checked against the realm's password policy (history is not checked yet) and
  hashed with Argon2id on the blocking pool; `temporary` adds `update-password`, a permanent
  password removes it, as in Keycloak. Every broken rule is a field error whose `code` is
  Keycloak's message key (`invalidPasswordMinLengthMessage`, ...) and whose `parameters` hold the
  rule's limit; login pages use the same keys.
- Imported password hashes bypass the policy, which cannot look into a hash; the replaced
  password still joins the history. Hashes of other algorithms than Argon2id are replaced with
  Argon2id at the next successful login.
- A hash is checked at every login of its user, so whoever imports one chooses what a login
  costs the server. The built-in verifiers therefore take Argon2 hashes of at most 64 MiB of
  memory, 16 passes and 16 lanes (Keycloak's default is 7 MiB and 5 passes) and PBKDF2 hashes
  of at most 10,000,000 iterations. A hash beyond that is refused when imported, and one
  already stored never matches a password: its user resets the password.

## Protocol mappers

A mapper is addressed by its name, unique within its client or client scope (1 to 255
printable characters); Keycloak's mapper ids are gone. `PUT .../protocol-mappers/{name}`
creates (201) or replaces (200) it and answers the mapper; a `name` in the body is ignored. The
body is `{"mapping": {...}, "targets": [...]}`: `mapping` is tagged by `type` and carries typed
members instead of Keycloak's string `config`, and `targets` (default `id_token`,
`access_token`, `user_info`, `introspection`; `saml_assertion` for SAML attributes, M19)
replaces the `*.claim` switches. Claims are
`{"path", "type", "multivalued"}` with `type` one of `string`, `long`, `int`, `boolean`,
`json` (Keycloak's `claim.name`, `jsonType.label`, `multivalued`). Referenced roles and clients
are ids and must exist in the realm, else a field error on `mapping.role` or `mapping.client`.

| Keycloak `protocolMapper` | `type` |
|---------------------------|--------|
| `oidc-sub-mapper` | `subject` |
| `oidc-usersessionmodel-note-mapper` for `AUTH_TIME` | `auth_time` |
| `oidc-usersessionmodel-note-mapper` | `session_note` (`note`, `claim`) |
| `oidc-usermodel-property-mapper` | `user_property` (`property`: `id`, `username`, `email`, `email_verified`, `first_name`, `last_name`, `created_at`) |
| `oidc-usermodel-attribute-mapper` | `user_attribute` (`attribute`, `claim`) |
| `oidc-full-name-mapper`, `oidc-address-mapper` | `full_name`, `address` |
| `oidc-hardcoded-claim-mapper` | `hardcoded` (`value`, `claim`) |
| `oidc-usermodel-realm-role-mapper` | `realm_roles` (`claim` path, `prefix`) |
| `oidc-usermodel-client-role-mapper` | `client_roles` (`claim` path with `${client_id}`, `client`, `prefix`) |
| `oidc-group-membership-mapper` | `groups` (`claim` path, `fullPath`) |
| `oidc-audience-mapper` | `client_audience` (`client`) or `custom_audience` (`audience`) |
| `oidc-audience-resolve-mapper`, `oidc-allowed-origins-mapper` | `audience_resolve`, `allowed_web_origins` |
| `oidc-acr-mapper`, `oidc-amr-mapper` | `acr`, `amr` |
| `oidc-organization-membership-mapper` | `organizations` (`claim` path, `format`: `{"style": "aliases"}` or `{"style": "detailed", "id", "attributes"}`) |
| `oidc-hardcoded-role-mapper`, `oidc-role-name-mapper` | `hardcoded_role` (`role`), `role_rename` (`role`, `name`) |
| other providers | `custom` (`provider`, `config`), evaluated by a registered extension and ignored without one |

Mapper changes are `ProtocolMapper` admin events on
`clients/{id}/protocol-mappers/{name}` (or `client-scopes/...`) with the mapper as
representation; scope mappings are `ScopeMapping` events on `.../scope-mappings/{role}`.

A mapper that puts a role or another client into tokens is a grant, so storing one asks what
the grant asks (Keycloak checks only `manage-clients`):

- `hardcoded_role`: the actor may hand out the role, as for a role mapping
  (403 `error-admin-role-not-held` for roles of `realm-management` it lacks and for roles the
  policies of fine-grained permissions name).
- `client_audience`, and `custom_audience` with the client id of a client of the realm: naming a
  client other than the mapper's own is for actors holding `manage-clients` for the whole realm
  (not a single client through fine-grained permissions, 403 `error-admin-role-not-held`) who
  pass the guards of managing that client (403 `error-realm-admin-only` for a client that
  reaches the admin API, `error-superior` for one whose service account outranks the actor).
  Other custom audiences (resource URLs) are stored as before.

The check runs when a mapper is created or replaced, on clients and client scopes. Mappers
stored earlier stay as they are: tokens do not re-check who stored them. Realm imports, those of
the Keycloak compatibility API included, are for realm admins, and dynamic client registration
and that API's client routes store no mappers.

A role a `hardcoded_role` mapper adds still has to lie within the client's role scope, as the
user's own roles do: tokens of a client without full scope name it only when it is mapped to the
client or to a granted client scope, which asks the same rights as storing the mapper. That
holds for stored mappers too. Keycloak adds the role whatever the scope.

Tokens name roles only through the mappings of roles (`realm_roles`, `client_roles`). The
claims roles are read from are `realm_access`, `resource_access` and the top-level claim of
every `realm_roles` or `client_roles` mapper in use. A mapper that would write anything else
below one of them (`user`, `session_note`, `hardcoded`, `groups`, `organizations`) is refused
whoever stores it (400 `error-reserved` at `mapping.claim`), and a `role_rename` giving a role
the name of another role of its realm or client is refused at `mapping.name`. Keycloak stores
both. When tokens are built, a stored mapper of that kind contributes nothing, also one that
came to write into a role claim later, because a mapper of roles was pointed at its claim.
Custom (component) mappers are not held to this: they are code a realm admin installed.

## Token preview

`GET …/clients/{client}/token-preview?user={id}&scope={scope}` answers what the client would get
for the user (Keycloak: `evaluate-scopes/generate-example-access-token`, `-id-token`,
`-userinfo` and `evaluate-scopes/protocol-mappers`). It needs `view-clients` and `view-users`, or
fine-grained permissions to view this client and this user.

- `accessToken`, `idToken`, `userinfo` and `introspection` are computed by the code that issues
  tokens and answers the endpoints. Nothing is issued, signed or stored. Custom mappers run as
  they do for a token.
- Times read as if the user signed in now. Claims only an issued token has are left out (`jti`,
  `sid`, and `cnf` of bound tokens), and so is what a login decides (`acr`, `amr`, session notes).
- `introspection` holds everything also when the client issues lightweight access tokens.
- `idToken` and `userinfo` are empty objects without the scope `openid`. With the client's own
  service account as `user`, the preview is that of the client credentials grant, which issues no
  ID token.
- `scope` takes what an authorization request takes; the default scopes always apply. A scope the
  client does not have (`error-unknown-scopes`) or an organization the user is not in
  (`error-foreign-organization`) is an error of `scope`. Where the login would ask the user to
  choose an organization, the preview shows all of theirs.
- `mappers` lists the mappers in the order they run, with the tokens each applied to and the
  top-level claims it wrote into any of them. Mappers have no ids here: `name` is unique within
  `clientScope`, null for the client's own.
- Consent and whether the user is enabled are not checked. A SAML client is refused (409
  `error-not-openid-connect`).

## Errors

Every error is an RFC 9457 problem (`application/problem+json`):
`{"type": "about:blank", "title", "status", "kind", "detail", "code"?, "errors": [{"field",
"code", "message", "parameters"}]}`.

| `kind` | Status | Cause |
|--------|--------|-------|
| `invalid_request` | 400 | malformed JSON or query, validation errors (with `errors`), references to missing entities |
| `unauthenticated` | 401 | missing or invalid bearer token (`WWW-Authenticate: Bearer`) |
| `forbidden` | 403 | the actor's roles or reach do not cover the action |
| `not_found` | 404 | unknown or malformed ids, entities of other realms, unknown tenants or realms; with the `code` `error-unknown-operation`, a path the API does not route, such as an operation of a newer server |
| `method_not_allowed` | 405 | a method the path does not serve; `Allow` names those it does |
| `conflict` | 409 | duplicates, cycles, entities in use, protected built-ins, concurrent modification |
| `unsupported_media_type` | 415 | request bodies that are not `application/json` (realm and tenant documents also `application/yaml`) |
| `unavailable` / `internal` | 503 / 500 | backend failures (details are logged, not returned) |

JSON type errors name their path (`oidc.redirect_uris[0]`) through `serde_path_to_error`;
semantic checks report every failing field at once. Validation builds `kc_model::Refused` values
at a `FieldPath` (members and indexes from the root) and collects them as `Validated<T>`
(`all`, `both`, `within`), so nested errors, e.g. of a realm import, are moved below their
parent instead of being joined as strings.

Checks of single values are rules (`kc_model::Rule`): `Range` (numbers and counts), `Length`
(characters of a text) and `NotBlank`. A rule says how a value breaks it (`OutOfRange::Below(min)`,
`Above(max)`, `Blank`) and each caller turns that into its own violation, so the same rule backs
Keycloak's keys in the password policy and user profile and `Invalid` everywhere else. Limits of
the admin API are rules too (`limit::PAGE_SIZES`, `QUERY_PAGE_SIZES`, `ATTRIBUTE_FILTERS`,
`CREDENTIAL_LABEL`).

Whether the ids an input names exist is asked of a port, `kc_core::References` (implemented for
every `TenantTransaction`); `kc_core::unknown` turns the missing ones into `error-unknown`
refusals at their places (`role`, `identityProviders.<id>`, `clientScopes.<id>`,
`mapping.role`, …).

Every refusal is a typed violation (`kc_model::Violation`) identified by its message key, the
`code`: field errors carry it per field, a conflict carries it on the problem. `message` is the
English text with the `parameters` filled in (`{0}`, `{1}`, …); clients translate by `code` and
`parameters`, never by `message`.

- Keycloak's keys are kept where the refusal has Keycloak's parameters: password policy
  (`invalidPasswordMinLengthMessage`, …), user profile (`error-invalid-length`,
  `missingUsernameMessage`, …, the attribute first as in Keycloak), `missingPasswordMessage`,
  `unsupportedPasswordHashMessage`, `missingCredentialLabel`, `credentialLabelTooLongMessage`.
- Invalid values any input may have share `kc_model::Invalid` with own keys (`error-required`,
  `error-too-long`, `error-unknown`, `error-duplicate`, `error-exists`, `error-immutable`,
  `error-reserved`, `error-malformed`, `error-out-of-range`, …): Keycloak's keys of the same
  names take other parameters (`error-invalid-length` puts the attribute first), so they are not
  reused there. `error-unknown` names the kind of entity (`role`, `client scope`, …); a realm
  import names the unknown natural keys in `parameters` instead.
- The admin API's own refusals (`kc_admin_api::violation::Refusal`) have `error-…` keys:
  built-in entities (`error-built-in`, for clients, roles and flows alike), the system tenant,
  the admin realm, the last signing key (naming the algorithms), organizations and invitations,
  misplaced flow steps, cursors and lifespans.

## OpenAPI

Keycloak publishes its admin API's OpenAPI document with its documentation; the server serves
none. Here the server can serve the document of `kc-admin-api`, and Swagger UI for it, when its
configuration asks for them (`[admin]` in `KC_CONFIG`, or the environment):

| Setting | Effect |
|---------|--------|
| `admin.openapi = true` (`KC_ADMIN__OPENAPI=true`) | `GET /admin/v1/openapi.json`: the OpenAPI 3.1 document, with every tenant's routes as its server (`{public_url}/t/{tenant}` in path mode, `{scheme}://{tenant}.{domain}` in host mode; the variable defaults to the system tenant); and `GET /admin/v1/realm-document.schema.json`, the JSON Schema of realm documents (m9-export-import.md) |
| `admin.swagger_ui = true` (`KC_ADMIN__SWAGGER_UI=true`) | also `GET /admin/v1/swagger-ui`: a static page loading `swagger-ui-dist` 5.17.14 from jsDelivr with subresource integrity, started by `GET /admin/v1/swagger-ui.js`, which points it at the document; the only HTML of the admin API, off by default and not needed for anything else. Its content security policy allows scripts from its own origin and that release, styles from the release, requests to its own origin, and no framing, forms or inline scripts (OWASP ASVS 3.4.3) |

Both are outside every tenant and need no token; the operations themselves still need a bearer
token (Swagger UI's "Authorize"), which the page keeps only while it is open, never in the
browser's storage. Every answer of the admin and account APIs carries `Cache-Control: no-store`
unless it names its own caching.

`kc-server openapi admin` (and `openapi account`) prints the same document without `servers`,
which is how releases carry it (`docs/releasing.md`).

- The document is built from the same table as the router: every route is registered with its
  summary, query types, body type and responses, so routes and document cannot drift apart.
  Paths keep the router's captures (`{*path}` becomes `{path}`); captures holding ids are
  UUIDs. The table, the document assembly and the shaping below live in `kc-openapi`, shared
  with the other JSON APIs. Each API states what its operations require through
  `kc_openapi::Requirement`; for the admin API that is `x-required-roles` and `x-addressing`.
- Schemas are JSON Schema 2020-12, OpenAPI 3.1's own dialect, derived with `schemars` from the
  serde types themselves (renames, tags, defaults and `deny_unknown_fields` included), then
  shaped for client generators (`kc-openapi`'s `shape.rs`):
  - enums of strings are closed `enum`s, their values' descriptions listed in the schema's;
  - unions tagged by a member (`type`, `method`, `kind`, …) are `oneOf` of named schemas, one per
    variant (`IdpMappingRoleIdHardcodedRole`), with a `discriminator` mapping the tag's values to
    them; unions keyed by their variant (`{"users": …}`, `"all"` or `{"only": …}` of policy
    rules, grants and targets) stay `oneOf` without one, each alternative holding a single
    required member;
  - no `anyOf`: optional members and parameters holding references are absent rather than
    `null` (the server never writes `null` for them), optional scalars may be `["…", "null"]`,
    required members holding a reference that may be `null` are `oneOf` of it and `null`;
  - generic types carry their arguments in their names (`TargetsUserId`, `Paged…`).
  Every operation answers `4XX` and `5XX` with the one `Problem` schema of the errors section.
  The document describes the native API the server compiled; the Keycloak compatibility profile
  (`keycloak-compat`) is Keycloak's own API and not part of it.
- The document is not committed: it is generated from the code, served by the server,
  printed by `cargo run -q -p kc-admin-api --example openapi` and attached to releases. Tests check that every schema
  reference resolves, that every operation declares its path parameters, a summary and a
  success response, and send every documented operation to the router, which must answer 401
  without a token.
- Every response in the admin API's integration tests is checked against the document
  (`kc_openapi::testkit::Contract`, shared with the account API's tests): its status must be
  documented for the operation (or be a client error answering the `Problem`), a documented
  body must match the schema and an undocumented one must be empty. The checker covers the part of JSON Schema 2020-12 schemars
  writes (`type`, `properties`, `required`, `additionalProperties`, `$ref`, `const`, `enum`,
  `oneOf`, `anyOf`, `allOf`, `items`, `uniqueItems`, bounds); formats are not checked. Members
  left out when empty are optional in their schemas (`#[serde(default)]` next to
  `skip_serializing_if`).

## User queries

`POST /users/query` finds users by every criterion its body gives: the name and e-mail filters
of `GET /users`, attribute values, `role` (`{"id", "holding": "direct" | "effective"}`), `group`
(`{"id", "members": "direct" | "subtree"}`), `identityProvider` (a linked alias),
`organization`, `credential` (a kind the user holds) and `origin`: `{"type": "local"}` for users
created in the realm (neither imported nor service accounts), `{"type": "federated"}` for users
imported from any user federation provider, with `"component"` from that one. Keycloak has no
such filter; its users carry a `federationLink` only. Answers are pages by username of at most 100 (`max`, default 20) with an opaque
`cursor` continuing after the page's last user (keyset, not offsets, so pages stay stable while
users are added); `POST /users/query/count` counts the same users. `view-users` allows both.

An effective role is held through the role itself, any role containing it (composites, followed
upward until no new role appears), the groups mapping one of those roles and every group below
them, and the realm's default role, which every user holds (then the role criterion matches
everyone). `kc_core::role_holders` and `member_groups` expand the criteria into the role and
group sets storage filters by (`UserQuery::holding`, `member_of`, through
`RoleRepository::containing` and the group tree); an expansion reaching more than 1000 roles or
groups is refused as too broad (400 on `role` or `group`), as are unknown roles, groups,
identity providers, organizations and components, more than 16 attribute filters and broken
cursors. Keycloak's `GET /users` offers some of these filters as query parameters, with offsets
and no effective-role or subtree queries.

`GET /users/{id}/role-mappings/effective/origins` answers the same roles as
`role-mappings/effective`, each with the ways the user holds it, shortest first: the `source`
(`direct`, `group` with the group holding the mapping, which the user is a member of or below,
or `default` for the realm's default role) and the `path` of role ids from the role the source
grants down to the role held, each containing the next as a composite. Paths never visit a role
twice; at most 20 are listed per role, and at most 10 000 partial paths are followed, so a role
of a composite graph with very many diamonds may list none (`kc_core::role_origins`). Keycloak
has no such view: its admin console shows effective roles without where they come from.

## Initial access tokens

Dynamic client registration (RFC 7591, M17) takes an initial access token as a bearer token.
Keycloak signs a JWT naming the stored allowance; here the token is opaque, `{id}.{secret}`, and
`kc_core::redeem` (for M17's registration endpoint) looks the allowance up by id, compares the
secret's hash in constant time and uses up one registration, refusing unknown, wrong, expired
and used-up tokens alike. Every use needs the stored allowance anyway (its remaining count), so a
signature adds nothing, and tokens do not depend on the realm's key rotation. Deleting an
allowance revokes its token at once; the purge job removes expired and used-up ones.

## Pagination

Listings of configuration take `first` (offset, default 0) and `max` (default 100, at most
1000; anything else is a 400 on `max`) and answer `{"items": [...], "next": <first of the next
page> | null}`.

Listings that grow without bound or change while they are read (decision 9) are keyset
listings: login and admin events (newest first), the realm's sessions (oldest first) and user
queries (by username). They take `max` (default 100, at most 1000; user queries 20 and 100) and
`cursor`, and answer `{"items": [...], "cursor"?: "..."}`; passing the cursor back continues
right after the last entry, however many entries were added or removed meanwhile. A cursor is
opaque (base64url-encoded JSON of the last entry's position: time and id, or the username);
anything else is a 400 on `cursor` (`error-not-a-cursor`). Storage keeps the order with indexes
on `(time, id)` and `(started_at, id)` and continues with a row-value comparison. Either way,
storage is asked for one entry more than requested to know whether another page follows.

## Versions (`ETag`, `If-Match`)

Keycloak has no conditional requests: two admins editing the same client overwrite each other.
Every resource read and replaced as one representation here answers its version as a strong
`ETag`: the realm, every settings group, flow bindings, clients, client scopes, roles, groups,
users, organizations, flows, protocol mappers and tenants (documented in OpenAPI as the `ETag`
header and the `If-Match` parameter). A `PUT` sent with `If-Match` applies only while the
resource is still at one of the listed versions, otherwise it answers 412 (`precondition_failed`,
`error-outdated`) and changes nothing; `*` matches any existing resource, weak tags (`W/"…"`)
never match, and a malformed header is a 400 (`error-not-an-entity-tag`). Without `If-Match` a
change applies unconditionally. Creating a protocol mapper by `PUT` with `If-Match` is refused,
as the mapper has no version yet.

The version is not a stored counter but a SHA-256 fingerprint of the representation's JSON, so
every backend has it without a schema change, and it changes exactly when what a client reads
changes (settings groups each have their own: changing the password policy leaves the session
settings' version alone). The check runs inside the change's transaction against the state it
then writes; a concurrent writer of the same rows makes the later commit fail as a concurrent
modification (Postgres `REPEATABLE READ`, the memory store's snapshot isolation), so no change is
lost between the check and the commit. A change sent with `If-Match` answers that as 412
(`error-outdated`), since the version it was made against is gone; without `If-Match` it is a
409 with `Retry-After: 1`, to send again. Tenants are checked inside the system transaction that
writes them.

## Tenants (operators)

Operators manage tenants through the system tenant (`/t/system/admin/v1/tenants` in path mode,
`system.{domain}/admin/v1/tenants` in host mode); addressed through any other tenant the
endpoints answer 404. Only tokens of the system tenant's admin realm reach them, with
`view-tenants` or `manage-tenants` (or `realm-admin` there).

| Endpoint | |
|----------|-|
| `GET /tenants` | the tenants by name, paged |
| `POST /tenants` | `{"name", "displayName"?, "enabled"?, "admin"?: {"username", "password", "temporary"?}}`: the tenant with its admin realm `master` (blueprint with `view-realms`/`manage-realms`, fresh keys) and, when given, its first administrator holding `realm-admin`; the password is checked against the new realm's policy and hashed with the server's parameters; `temporary` (the default) adds `update-password`. A taken name answers 409 |
| `GET /tenants/{name}` | one tenant |
| `PUT /tenants/{name}` | `displayName`, `enabled` and `domains`; the name cannot change. `enabled: false` suspends the tenant: none of its realms serves logins or tokens and its admins' tokens are refused (401) until it is resumed |
| `DELETE /tenants/{name}` | deletes the tenant with everything it holds (`TenantRepository::delete` purges every row of the tenant) |

`domains` (also on `POST`) is `{"canonical"?: "login.acme.example", "aliases": {"acme.example":
"redirect" | "serve"}}` (m4-server.md, Tenants' own domains): the canonical domain becomes the
host of every issuer of the tenant, so tokens issued before a change no longer verify. A domain
that is both canonical and an alias, a `redirect` alias without a canonical domain, and the
server's own names are field errors on `domains`; a domain of another tenant answers 409. The
admin API resolves tenants the same way, so it answers at the tenant's domains too.

The system tenant can be neither suspended nor deleted (409). `kc_core::provision` creates a
tenant and its first realm in two transactions and deletes the tenant again when the realm
fails; the first administrator is created in the realm's transaction (`appoint_admin`, also used
by the server's bootstrap). Changes are recorded as `Tenant` admin events with the path
`tenants/{name}` in the system tenant's admin realm, after the tenant itself is committed.

`GET /t/{tenant}/admin/v1/usage` (`view-realms`) answers what the tenant holds against each
quota: `realms`, `clients` (built-in ones included), `users` (service accounts not counted),
`extensions` and `extensionModuleBytes`, each as `{"used": n, "limit": m}` with the tenant's own
limit or the server's default, and no `limit` when unlimited. Tenant administrators read their
own tenant, operators any; tokens of other realms do not reach it (401). The counts are taken
when asked, as quota checks take them, so a client warning before a create may still be refused
(409 `error-quota-reached`) when someone else created in between.

## Admin events

Every mutation records an `AdminEvent` through `EventPublisher::record_admin` in the mutating
transaction (operation, resource, resource path below the realm such as
`clients/{id}/secret`, the actor's issuing realm, client, user and IP); listeners get it after
the commit. The representation is the normalized response body, never a secret or password,
and is dropped unless the realm stores representations. Role mappings and group memberships
have their own resources (`RoleMapping`, `GroupMembership`).

`GET …/admin-events` filters by `operation`, `resource`, `actor`, `from` and `to`, and by
`resourcePath`: the events of that path and of the paths below it, whole segments only, so
`resourcePath=clients/{id}` is the history of one client, its secret, roles and mappers
included, and never another client whose id starts the same way. Keycloak's
`resourcePath` takes `*` wildcards anywhere; here it is a prefix by segments, which an index on
`(tenant, realm, resource path)` answers in PostgreSQL (migration `0038`).

Realm creation and deletion are tenant-level changes: they are recorded as `Realm` events with
the path `realms/{name}` in the tenant's admin realm, under its event settings and in the same
transaction (a tenant without an admin realm records none). Keycloak records them in the realm
of the acting administrator with the bare realm name as path; here that is the same realm for
the tenant's own administrators, while changes by system administrators stay with the tenant
they touch instead of landing in the system tenant.

## Not done yet

- Client scope bindings by name, session listings and counts per client,
  descriptions of providers' configuration, imported keys,
  event queries.
- Listings by permission besides user queries.

---
title: "M12 - account API (kc-account-api)"
sidebar:
  label: "M12 - Account API"
  order: 12
---

Users manage their own account through a JSON API. There is no account console: applications
build their own pages on the API.

## Access

| Keycloak | Kikkuroku |
|----------|-------------|
| `/realms/{realm}/account` (`AccountRestService`, versions `v1`…, and the account console) | `/realms/{realm}/account/v1` below the tenant (`/t/{tenant}` in path mode), JSON only |
| `account` client (confidential, the console's backend) with the roles `manage-account`, `manage-account-links`, `view-profile`, `view-applications`, `view-consent`, `manage-consent`, `view-groups`, `delete-account` | built-in `account` client without grant types, a role container and the API's audience, with typed roles (`AccountRole`): `view-profile` (read), `manage-account` (change, and read), `delete-account`. Every user gets `view-profile` and `manage-account` through the realm's default roles, as in Keycloak |
| Bearer token whose audience includes `account` and that carries the client's roles (`resource_access.account`); service accounts refused | the same. Tokens get `aud: account` through the `roles` scope's audience resolution when they grant `account` roles. The roles allowed are the user's effective `account` roles that the token's client may carry: those within its role scope, mapped to the client or to a client scope of the token. Full scope carries none of them (in Keycloak it carries all): every user holds `manage-account`, so a full-scope client, which any `manage-clients` administrator can make, would act on the account of everyone signing in to it. An application calling the account API needs the `account` roles mapped to it, which only realm admins do (m8-admin-api.md). Tokens follow the same rule: under full scope they name the `account` roles in `resource_access`, and with them `aud: account`, only when the role scope maps them. Service accounts' tokens are invalid tokens |
| `Auth.require` / `requireOneOf` per endpoint | each operation names the roles any one of which allows it; the OpenAPI document lists them as `x-required-roles` |
| A realm without the `account` client, or with it disabled: 404 | the same |
| `Cors.builder().checkAllowedOrigins(token)`; preflight with any origin | the same: preflight (`OPTIONS`) is answered for any origin, since it carries no token. Actual answers carry `Access-Control-Allow-Origin` only for the web origins of the token's client (`allowed_origins`), with `Vary: Origin` |
| Errors as `ErrorRepresentation` (`errorMessage`, `field`, `params`) | RFC 9457 problems like the admin API's: `kind`, `detail`, and `errors` with `field`, `code`, `message`, `parameters` |

- `kc-account-api` is a library like `kc-admin-api`. The server mounts its router with an
  `AccountState`: the store, the key rings, the protocol mappers, the event listeners, the
  `Realms` port, through which the server resolves tenants and issuers, the login's flow
  steps and required actions (for credentials), the back-channel logout notifier and a
  `DeviceDetector` (for sessions).
- The routes and the OpenAPI document come from the same table (`kc-openapi`, shared with the
  admin API). The server serves the document at `/account/v1/openapi.json` when
  `account.openapi` is set; its server URL is every tenant's routes.

## Profile

| Keycloak | Kikkuroku |
|----------|-------------|
| `GET /` (`UserRepresentation` with `userProfileMetadata`; `view-profile` or `manage-account`) | `GET /realms/{realm}/account/v1`: `{"id", "attributes": {name: [values]}, "emailVerified", "metadata": [{"name", "displayName", "group", "multivalued", "access": "read_only"\|"optional"\|"required"}]}`. Attributes and metadata are those the realm's user profile shows in the account context (`ProfileContext::Account`), in display order; hidden attributes are left out |
| `POST /` (`manage-account`), attributes not sent are removed | `PUT` with `{"attributes": {…}}`: the profile as it shall be. Editable attributes left out are cleared, read-only ones may be left out or sent unchanged, and attributes outside the profile are refused by the profile. It answers the account as `GET` does |
| `ValidationException` → 400 with the errors | user profile errors are field errors at `attributes.<name>` (400). A username or e-mail address another user has is a 409 conflict at the same path (`kc_core::taken_identities`, shared with the login pages) |
| `UPDATE_PROFILE` event with `context=ACCOUNT` and `updated_*`/`previous_*` details | `update_profile` with the client, session and address, and `updated_attributes` listing the changed attributes |
| `GET /supportedLocales` | the realm's locales are the `locale` attribute's options in the metadata, when the realm is localized |

## Step-up for sensitive operations (RFC 9470)

| Keycloak | Kikkuroku |
|----------|-------------|
| Application-initiated actions with a maximum authentication age (`delete_account`, `delete_credential`: 5 minutes) | operations marked sensitive (`StepUp::Required`) need the token's session to have authenticated the user within `reauthentication` (5 minutes by default), and to have reached the level of the realm's `level` within that time when set. Otherwise the answer is 401 with `WWW-Authenticate: Bearer error="insufficient_user_authentication", max_age="300"` and, with a level, `acr_values="gold"`; the client logs the user in again with those parameters and retries with the new token |
| - | per realm through the admin API's `/settings/account`: `{"reauthenticationSeconds", "level"?}`. The level must be an `acr` value the realm maps, or a level as a number (`error-unmapped-acr` otherwise) |

- The check reads the session the token belongs to (`authenticated_at`, the levels reached),
  not claims in the token, so a token whose session stepped up later counts.
- Only sessions a login of this server authenticated the user in count (`SessionOrigin::Login`).
  Sessions that grants start never do: JWT bearer, CIBA, impersonation, token exchange. They
  begin authenticated as far as their tokens go, but nobody proved anything to this server
  there. Offline sessions keep the origin of the login they came from.
- Some operations are sensitive for some requests only (`StepUp::WhenSensitive`): replacing the
  profile with a new e-mail address (which recovery and account linking rely on), and ending
  a session other than the token's own, one or every other (OWASP ASVS 7.5.1, 7.5.2).
  Keycloak's account API needs no recent login for either, so whoever holds a stolen token
  could move the address elsewhere or log the user out of their other devices. Other profile
  changes and logging out the token's own session need no step-up.
- The OpenAPI document marks sensitive operations with `x-step-up: true`, and those sensitive
  for some requests with `x-step-up: "when-sensitive"`.

## Credentials

| Keycloak | Kikkuroku |
|----------|-------------|
| `GET /credentials` (`view-profile` or `manage-account`): a `CredentialContainer` per credential type of an enabled authenticator in any flow, with `category`, `displayName`, `helptext`, `iconCssClass`, `createAction`, `updateAction`, `removeable` and `userCredentialMetadatas`; `?type=` and `?user-credentials=false` | `GET /realms/{realm}/account/v1/credentials`, optionally `?kind=otp`: per kind, `{"kind", "category": "basic_authentication"\|"two_factor"\|"passwordless", "removable", "createAction"?, "updateAction"?, "credentials": [{"id", "label"?, "createdAt", "deleteAction"?}]}`. Texts and icons are the application's; there is no option to leave the credentials out |
| Types of authenticators in enabled executions of any flow; credentials of other types are not shown | kinds the enabled steps of any of the realm's flows check, and kinds the user holds credentials of, so that users see everything stored for them. A kind the user holds nothing of and cannot set up is left out, as in Keycloak. The password history is never listed |
| `createAction`/`updateAction`: required action aliases from the credential provider (`CONFIGURE_TOTP`, `UPDATE_PASSWORD`, …) | the `kc_action` values, from the realm's enabled required actions whose provider says what it does to credentials (`RequiredActionProvider::credential_action`: `SetsUp(kind)` or `Removes`) and that clients may ask for. Kinds users hold one of (password, recovery codes) get `updateAction` once the user has one, else `createAction`; the others always get `createAction` |
| - (clients build `kc_action=delete_credential:{id}` themselves) | each removable credential carries its `deleteAction` (`delete-credential:{id}`), when the realm offers that action |
| `DELETE /credentials/{id}` (deprecated in favour of `delete_credential`; `manage-account`; the token's `acr` must reach the level the credential's type is checked at, else 403) | `DELETE /credentials/{id}` (`manage-account`, sensitive): kinds users may remove only (403 for the password). Besides the step-up, the token's session must have reached, within `reauthentication`, the level that kind is checked at: the higher of the levels the realm's browser flow and the browser flow of the token's client ask for, so a client with a weaker flow of its own does not lower it; otherwise the step-up challenge asks for that level (the realm's when higher) by its `acr` value. Records `remove_credential` with `credential_type`, `credential_id` and `credential_user_label`, as the action does |
| `userCredentialMetadatas[].infoMessage` / `warningMessageTitle` (e.g. recovery codes used, few left) | per credential `details` by kind: `{"authenticator": {"aaguid"?, "transports", "backup"}}` for passkeys and security keys, `{"recoveryCodes": {"remaining", "runningLow"}}` for recovery codes, below the `warning_threshold` of `configure-recovery-codes` (default 4); none for passwords and OTP |
| `PUT /credentials/{id}/label` with a JSON string | `PUT /credentials/{id}/label` with `{"label"}` (`manage-account`): trimmed, not blank, at most 255 characters, as in the admin API; answers the credential. No event, as in Keycloak |

- Credentials of other users and the password history are 404.
- The account API does not set credentials up itself: setting up an OTP device, a passkey or a
  password needs the user's interaction with the login pages, which the application starts
  with the `kc_action` the list names.

## Sessions and devices

| Keycloak | Kikkuroku |
|----------|-------------|
| `GET /sessions` (`view-profile` or `manage-account`): `SessionRepresentation` with `ipAddress`, `started`, `lastAccess`, `expires`, `browser`, `current` and `clients` (`clientId`, `clientName`, `userConsentRequired`, `inUse`, `offlineAccess`) | `GET /realms/{realm}/account/v1/sessions`: the user's online sessions, the current one first, then the most recently used: `{"id", "ipAddress"?, "startedAt", "lastAccess", "expiresAt", "current", "device"?, "clients": [{"clientId", "name"?, "startedAt", "lastAccess"}]}`. Consent and offline access belong to the applications. Offline sessions are not listed |
| `GET /sessions/devices`: sessions grouped by a device id that a cookie keeps (`DeviceActivityManager`), the device as `os`, `osVersion`, `browser` (`Chrome/120.0`), `device`, `mobile` | no grouping and no device cookie: each session carries `device: {"browser"?: {"name", "version"?}, "os"?: {"name", "version"?}, "formFactor": "desktop"\|"mobile"\|"tablet"\|"unknown"}`, detected from the `User-Agent` the browser sent when the user last signed in with the session. Sessions not started in a browser have no device |
| `ua-parser` with the uap-core regular expressions | the `DeviceDetector` port; the built-in `ProductTokens` knows Edge, Opera, Samsung Internet, Firefox, Chrome, Chromium and Safari, and Windows, iOS, iPadOS, Android, macOS, ChromeOS and Linux. Windows 11 reports itself as 10, and iPads asking for desktop pages as macOS. Deployments plug a fuller detector in through `AccountState::with_devices` |
| `DELETE /sessions?current=false` (`manage-account`): every session but the current one, `current=true` all of them | `DELETE /sessions`: every online session but the token's own, after a step-up when there are any |
| `DELETE /sessions/{id}` (`manage-account`) | the same, for one of the user's online sessions (the token's own too, without a step-up); offline sessions and other users' sessions are 404 |
| `AuthenticationManager.backchannelLogout` per session | `kc_oidc::logout::log_out_session` per session, as the admin API: the sessions and their client sessions end, and clients using back-channel logout get logout tokens after the commit. Each ended session records `logout` with the client and address of the request |

- User sessions keep the `User-Agent` of the browser login that started or last reused them
  (`UserSession::user_agent`, at most 512 characters; offline sessions copy it from the
  online one). PostgreSQL keeps it in the session state, so no migration is needed.
- The server now serves with the client's address (`ConnectInfo`): browser logins, the user
  sessions they start, login events and admin events record the TCP peer. Behind a reverse
  proxy that is the proxy; trusted `Forwarded` / `X-Forwarded-For` headers come with M21.

## Applications and consents

| Keycloak | Kikkuroku |
|----------|-------------|
| `GET /applications?name=` (`manage-account` or `view-applications`): clients of online sessions (`inUse`), offline sessions (`offlineAccess`), consents, and clients marked `alwaysDisplayInConsole`; bearer-only clients left out | `GET /realms/{realm}/account/v1/applications` (`view-profile` or `manage-account`): clients with a part in the user's online or offline sessions or with a consent of the user, by client id: `{"clientId", "name"?, "description"?, "url"?, "consentRequired", "inUse", "offlineAccess", "consent"?: {"grantedScopes": [{"id", "name", "displayText"?}], "grantedAt", "updatedAt"}}`. No name filter, no always-displayed clients |
| `rootUrl`, `baseUrl`, `effectiveUrl` (base resolved against root); `logoUri`, `policyUri`, `tosUri` with a consent | `url`: the home URL, else the root URL. Clients have no logo, policy or terms URLs yet |
| Consented scopes as `name` (the consent screen text, else the name) and `displayText` (the text, localized, with the scope's parameter) | `name` is the scope's name; `displayText` the consent page's text (`ShownAs`), else the scope's description; not localized, no parameterized scopes |
| `DELETE /applications/{clientId}/consent` (`manage-account` or `manage-consent`): `revokeConsentToClient` removes the consent and the client's offline tokens; `revoke_grant` with `revoked_client`; unknown client 404 | the same through `kc_oidc::logout::log_out_client` (`SessionScope::Offline`), shared with the admin API's consent revocation: the client's part of the user's offline sessions ends, and offline sessions left without clients end |
| `DELETE /applications/{clientId}/sessions` (`manage-account`): the client's part of every online and offline session, back-channel logout, empty user sessions removed, `logout` with `revoked_client` per session; unknown client 204 against enumeration | the same through `log_out_client` (`SessionScope::All`); clients using back-channel logout are told after the commit |
| `POST`/`PUT /applications/{clientId}/consent`: grant or change a consent, new scopes included | `PUT /realms/{realm}/account/v1/applications/{clientId}/consent` (`manage-account`) with `{"grantedScopes": [{"id"}]}` narrows the consent to some of its scopes; a scope it lacks answers 400, since consent is given on the login's consent page, and none left revokes it. The client's part of every session ends, offline ones included (back-channel logout after the commit), so no token keeps a scope the consent lost; `revoke_grant` with `revoked_client` and the kept `granted_scopes`; unknown client or no consent 404 |

## Linked accounts

| Keycloak | Kikkuroku |
|----------|-------------|
| `GET /linked-accounts?linked=&search=&first=&max=` (`LinkedAccountRepresentation`: `connected`, `social`, `providerAlias`, `providerName`, `displayName`, `guiOrder`, `linkedUsername`); providers shown by `showInAccountConsole` (`ALWAYS`, `WHEN_LINKED`, `NEVER`) | `GET /realms/{realm}/account/v1/linked-accounts` (`view-profile` or `manage-account`): `{"provider", "displayName"?, "linked", "username"?, "linkAction"?}`, the enabled providers the user is linked to, then those they may link to, by alias. Without a separate account console setting, the login visibility decides: `shown` and `link_only` providers may be linked, `hidden` ones are listed only when linked. No filters or paging |
| Unlinked providers bound to an organization, and every unlinked provider for users whose organization signs them in (home broker), are not offered | the same: providers some organization links are not offered, and managed members of an organization with providers are offered none |
| `GET /linked-accounts/{alias}?redirectUri=` builds a client-initiated link URL (deprecated for `idp_link`) | not ported: unlinked providers carry `linkAction`, the `kc_action` the client sends (`idp-link:{alias}`, when the realm lets applications ask for the `idp-link` action) |
| `DELETE /linked-accounts/{alias}` (`manage-account`): 400 when not linked, when the provider is the organization's home broker (`federatedIdentityBoundOrganization`), or when it is the last link of a user without a password or federation (`federatedIdentityRemovingLastProviderMessage`); `remove_federated_identity` with `identity_provider` and `identity_provider_identity` | `DELETE /linked-accounts/{provider}` (`manage-account`, sensitive: a way to sign in goes, as with credentials; Keycloak asks for no recent login): 404 when not linked; 409 with the same message keys when an organization the user is a managed member of links the provider, or when the user would have no password, passkey or other link left to sign in with; `remove_federated_identity` with the same details. Sessions brokered through the provider stay, as in Keycloak |

## Account deletion

| Keycloak | Kikkuroku |
|----------|-------------|
| `delete_account` application-initiated action (with the `delete-account` role of the `account` client, re-authentication, a confirmation page) | `DELETE /realms/{realm}/account/v1` with the `delete-account` role, sensitive: answered 204 once the user, their credentials and sessions are gone. `delete_account` is recorded with the `username`. The required action stays for browser flows |

## Tests

- `kc-server/tests/integration/account_api/`: the fixture signs Jane in through the browser login
  (from `203.0.113.7`, with a Firefox user agent) and calls the API with the tokens: one module
  per area (profile, credentials, sessions, applications, deletion).
- Every answer of the account API in these tests is checked against its OpenAPI document
  (`kc_openapi::testkit::Contract`, shared with the admin API): its status must be documented
  for the operation, a documented body must match the schema and an undocumented one must be
  empty.
- `access`: every documented operation answers 401 without a token, 403 to a token whose roles
  its `x-required-roles` do not name (a client carrying only `view-profile`, and one with the
  default roles against `delete-account`), and neither to a token with one of them.
- Unit tests cover device detection, the credential kinds a flow checks, the actions offered
  for credentials, and `UserAgent`.

## Not done yet

Groups (planned); `manage-account-links`, `view-applications`, `view-consent`, `manage-consent`
and `view-groups` as separate roles (`manage-account` and `view-profile` cover them); UMA
resources and verifiable credentials (not planned). The user's organizations: see
m15-organizations.md.

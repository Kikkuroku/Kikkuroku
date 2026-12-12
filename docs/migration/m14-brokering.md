---
title: "M14 - identity brokering (kc-broker)"
sidebar:
  label: "M14 - Identity brokering"
  order: 14
---

| Keycloak | Kikkuroku |
|----------|-------------|
| `IdentityProviderModel` with a string config map | `IdentityProvider` with a typed `IdentityProviderConfig`: `Oidc(OidcProviderConfig)`, `OAuth2(OAuth2ProviderConfig)` or `Custom { provider, config }` for registered connectors |
| `OAuth2IdentityProviderConfig`, the social providers (`GitHubIdentityProvider`, `GoogleIdentityProvider`, … with their own code each) | `OAuth2ProviderConfig`: authorization, token and user endpoints, client id and authentication, scopes, `pkce`, and `UserClaims`, the claim paths into the user endpoint's answer naming the subject (a number taken as its decimal text), username, e-mail, `email_verified`, name, given and family name. `OAuth2Connector` redeems the code (shared with `OidcConnector`), reads the user endpoint with the access token and keeps its whole answer as the identity's claims, the standard ones read from the configured paths only. Well-known providers are presets (`ProviderPreset` trait, `Presets` registry in `kc-broker`, to which extensions add theirs), turned into one of these configurations when written: `github` (OAuth 2.0; the user's public e-mail, unverified), `gitlab`, `google`, `linkedin` (OpenID Connect by issuer), `microsoft` (OAuth 2.0 at the Microsoft identity platform, the user from Microsoft Graph `me`; parameter `tenant`, `common` by default, as Keycloak's `MicrosoftIdentityProvider` does), `facebook` (OAuth 2.0, the user from the Graph API `me` with the fields asked for; parameter `version` pins the Graph API version, else the app's default answers; no PKCE), `apple` (OpenID Connect at `https://appleid.apple.com`, scopes `name email`, `form_post`, no PKCE; its client authentication is `signed_client_secret`). The OAuth 2.0 presets' e-mail addresses are unverified |
| `OIDCIdentityProviderConfig` | `OidcProviderConfig`: issuer, `ProviderEndpoints::{Discovered, Configured}`, client id, `ProviderClientAuthentication`, scopes, `pkce`, `userinfo`, `clock_skew`, `logout`, `response_mode`, `assertion_grants` (the JWT bearer grant, see m18-grants.md) |
| OIDC/OAuth 2.0 IdP `prompt` (a fixed value) and `passPrompt` (the client's) | `ProviderPrompt` on both kinds: `{"mode": "unspecified"}` (default, nothing sent), `{"mode": "requested"}` (the values the client's authorization request asked the realm for, never `none`, since a login that reaches the provider shows pages), `{"mode": "always", "values": [...]}` (e.g. `select_account`) |
| Extra token request parameters (Keycloak has none; providers such as Auth0 or Azure AD v1 want `audience` or `resource`) | `TokenParameters` on both kinds (`"tokenParameters": {"audience": "…"}`), added to the code exchange. The names the token request sets itself are reserved and refused (`token_request::RESERVED`: `grant_type`, `code`, `redirect_uri`, `code_verifier`, `client_id`, `client_secret`, `client_assertion`, `client_assertion_type`, and `refresh_token`, `scope`, `username`, `password`, `assertion` of other grants), so a parameter can never replace the realm's credentials or the code |
| `response_mode=form_post` answers (Keycloak's endpoint takes them as `POST …/broker/{alias}/endpoint`, its cookies `SameSite=None`) | `ProviderResponseMode::{Query, FormPost}`; `FormPost` sends `response_mode=form_post`. `POST …/broker/{alias}/endpoint` answers 303 to the same endpoint with the posted answer as its query: the realm's cookies are `SameSite=Lax`, which a post from the provider's site does not carry and the top-level navigation that follows does |
| Apple's client secret, a JWT the admin generates every few months (Keycloak's Apple extension signs it) | `ProviderClientAuthentication::SignedClientSecret { issuer, key_id, private_key }`: for every code exchange the realm signs a fresh ES256 secret (`iss` the team id, `sub` the client id, `aud` the provider's issuer, a minute long) with the key the provider issued, imported from its PKCS #8 PEM (`SigningKey::imported`, `pkcs8_from_pem`). Sent as `client_secret` with `client_id`; OpenID Connect providers only |
| `IdentityProviderMapperModel` with a config map | `IdentityProviderMapper` with a typed `IdpMapping` and an optional per-mapper `SyncMode` |
| `hardcoded-group-idp-mapper` (`HardcodedGroupMapper`) | `IdpMapping::HardcodedGroup { group }`; documents name the group by path (`/staff/leads`) |
| `oidc-advanced-group-idp-mapper` (`AdvancedClaimToGroupMapper`: `claims` as a JSON list of `{key, value}`, `are.claim.values.regex`) | `IdpMapping::ClaimsToGroup { conditions, group }`: every condition `{claim, value, matching}` must hold (at least one), a claim holding when it, or one of the values of an array claim, matches; `matching` is `equals` (default) or `pattern`, a regular expression matching the whole value (`regex` crate, size-limited; invalid patterns are refused by the admin API and match nothing). Per condition, not one switch for all. The group is left on synchronizing logins once a condition fails |
| `hardcoded-user-session-attribute-idp-mapper` (sets a user session note in `preprocessFederatedIdentity`, on every login) | `IdpMapping::HardcodedSessionNote { note, value }`: on every login through the provider, whatever the sync mode, the note goes into the authentication session's `user_session_notes` and from there into the user session it ends in (new or reused); the `session_note` protocol mapper puts it into tokens |
| `oidc-username-idp-mapper` (Username Template Importer: `template` with `${ALIAS}`, `${CLAIM.x}`, one of `lowercase`, `uppercase`, `localpart`; `target` `LOCAL`, `BROKER_ID`, `BROKER_USERNAME`) | `IdpMapping::UsernameTemplate { template }`, parsed into `UsernameTemplate` when written: `${ALIAS}`, `${CLAIM.path}` (a claim path, first value of an array) and any chain of the three transformations (`${CLAIM.email \| localpart \| lowercase}`); kept in canonical form. Sets the local username only (Keycloak's `LOCAL`); a template rendering to nothing keeps the username |
| `IdentityProvider` SPI, `AbstractOAuth2IdentityProvider`, `OIDCIdentityProvider` | `IdentityProviderConnector` trait (`login_request`, `identity`), `Connectors` registry, `OidcConnector` |
| `SimpleHttp` | `HttpClient` port (`HttpRequest::{Get, PostForm}`); `ProviderHttp` (reqwest) in `kc-server`; `NoHttp` without outbound HTTP |
| `BrokeredIdentityContext` | `BrokeredIdentity` (subject, username, e-mail, `email_verified`, names, `sid`, raw claims); `MappedUser` for what mappers make of it |
| `IdentityProviderMapper` SPI (`importNewUser`, `updateBrokeredUser`) | `IdpMapper` per built-in mapping, `CustomIdpMapper` + `IdpMappers` registry; `MapperPhase::{Import, Update}`. Custom mappers are async, get the mapper's realm, and may fail (`BrokerResult`; `BrokerError::misconfigured` for unusable configuration), which fails the login; WebAssembly components can be custom mappers (m24-wasm-extensions.md). `MappedUser` carries roles (`granted`, `revoked`) and groups (`joined`, `left`); the account joins mapped groups that exist on creation and on synchronizing logins, and leaves the left ones |
| `IdentityBrokerService` (`…/broker/{alias}/endpoint`, `authenticated`, `afterFirstBrokerLogin`) | `LoginService::broker_endpoint` over `Broker::{start, identity, sign_in, link}` |
| `first broker login` flow (`DefaultAuthenticationFlows.firstBrokerLoginFlow`), bound on the realm and per provider (`firstBrokerLoginFlowAlias`) | built-in `first-broker-login` flow of the realm blueprint, bound as the realm's `first_broker_login` and overridable per provider (`first_broker_login_flow`); without either binding the built-in flow runs. Runs only for identities no account is linked to; the flow's result is the account to sign in |
| `idp-review-profile` (`update.profile.on.first.login`: `on`, `missing`, `off`), `login-update-profile.ftl` | `ReviewProfile`, config `update_profile`: `always`, `missing` (default), `never`; `Page::ReviewProfile` with the attributes the realm's user profile lets users fill in on a first broker login (`ProfileContext::IdentityProviderFirstLogin`), filled with the mapped profile (the username a new account would get); a changed e-mail is no longer verified |
| `idp-create-user-if-unique` | `CreateUserIfUnique`: creates and links the account (default groups, mapped roles); an account with the e-mail (where e-mails are unique) or username passes the step on, remembered for later steps |
| `idp-auto-link` (links any match once configured) | `AutoLink`: links only when the e-mail is verified on both sides, by the account and by a provider with `trust_email`; passes otherwise |
| `idp-confirm-link`, `login-idp-link-confirm.ftl` (`submitAction`: `linkAccount`, `updateProfile`) | `ConfirmLink`, `Page::ConfirmLink { provider, duplicate }`, same form values; `updateProfile` starts the flow over (`Outcome::Restart`, Keycloak's `resetFlow`) with the profile shown again and the found account forgotten. Disabled accounts and accounts linked to another identity of the provider fail the step instead of being offered |
| `idp-email-verification`, `IdpVerifyAccountLinkActionToken`, `login-idp-link-email.ftl`, e-mail `identity-provider-link` | `EmailVerification`: `Page::LinkEmailSent` and `Notification::LinkAccount`, once per login; the `idp-verify-account+jwt` action link (lifespan `idp-verify-account-via-email`) works only for the login it was sent from, verifies the address and resumes the login; e-mail `link-account`, event `send_identity_provider_link`. Passes when the account has no address or the realm no mail settings |
| `idp-username-password-form` | the `auth-password-form` (with conditional OTP) for the user `idp-confirm-link` identified |
| `idp-detect-existing-broker-user`, `idp-confirm-override-link` | not ported |
| `kc_action=idp_link:{alias}` (application-initiated linking; the older client-initiated `…/broker/{alias}/link` is not ported) | `kc_action=idp-link:{alias}` (m7-browser-login.md): the signed-in user's browser signs in at the provider, and the identity is linked to their account on the way back, synchronized as on any link, with a `federated_identity_link` event; `kc_action_status` is `success`, or `error` for an unknown or disabled provider or an identity or account linked elsewhere. An account linked to the provider already is done without leaving. `ActionOutcome::Redirect` lets required actions send the browser away. Unlinking: the admin API, and for users themselves the account API's linked accounts (m12-account-api.md), which also name this action for each provider they may link to |
| post broker login flow (`postBrokerLoginFlowAlias`), run after every login through the provider | `post_broker_login_flow`: after the provider signed a user in (an existing link, or once the first broker login ended), the flow runs for that user (`FlowEngine::confirm`): a flow none of whose steps applied lets them through, e.g. a conditional OTP sub-flow for users without a code generator; a step that fails ends the login, and a flow that identifies another user fails. Session note `broker-post-login` |
| `IdentityBrokerState` (`random.tabId.clientId` in `state`) | `LoginState`: `{authentication session id}.{random secret}`; the session keeps only the secret's hash, with `nonce` and PKCE verifier |
| `IdentityProviderAuthenticator` (`identity-provider-redirector`, `defaultProvider`) | `IdentityProviderRedirector` returning `Outcome::Redirect(Redirect::IdentityProvider(alias))`; config key `default_provider` |
| `kc_idp_hint` client note | `AuthorizationRequest::idp_hint` |
| Login page social buttons (`social.providers`, `hideOnLogin`) and `GET …/broker/{alias}/login?client_id&tab_id&session_code` | The login and username pages list the enabled providers whose visibility is `shown` (display name, else alias) under "Or sign in with", each linking to `GET …/broker/{alias}/login?session=<authentication session>`; `LoginService::broker_login` resumes the browser's own login (another browser's link answers the expiry page) while nobody is identified yet and sends it to the provider. `hidden` providers are reached only with `kc_idp_hint`, `link_only` ones never for login. Providers linked to organizations show only on pages of a login for their organization (m15-organizations.md). No buttons while brokering is off |
| broker session id `alias.sid` on the user session | `UserSession::broker: Option<BrokerSession>` with an optional `session_id`; stored in the columns `broker_provider`, `broker_session_id`, `broker_subject` (migration 0019), which `SessionQuery::broker` (`BrokerSessions`, `BrokerMatch::{Session, Subject}`) filters on |
| OIDC IdP `logoutUrl`, `backchannelSupported`, `sendIdTokenOnLogout`, `sendClientIdOnLogout`; `…/broker/{alias}/endpoint/logout_response` | `OidcProviderConfig::logout`: `kept` (default) or `browser`, and `OidcEndpoints::end_session` (else the discovery document's `end_session_endpoint`). With `browser`, a logout of the realm (RP-initiated, once the session ended and the front-channel clients were told) sends the browser to the provider's end-session endpoint with `client_id`, `post_logout_redirect_uri` = `…/broker/{alias}/logout-response` and a `state` (HS512, `broker-logout+jwt`: the provider and where the logout goes on to), and goes on from there to the client or the logged-out page. No `id_token_hint` yet. A provider that cannot be reached leaves the logout at the realm. Keycloak's own server-to-server "back-channel" call to the logout URL is not ported |
| upstream back-channel logout at `…/protocol/openid-connect/logout/backchannel-logout`, the provider found by the token's issuer | `POST …/broker/{alias}/backchannel-logout` per provider (`logout_token`, OpenID Connect Back-Channel Logout 1.0): the token verifies with the provider's keys (asymmetric only), says `iss`, `aud` containing the client id, an `iat` of the last five minutes, an unexpired `exp` if any, a `jti` not taken before (kept until the token is too old or expired), the back-channel logout event, no `nonce`, and `typ` `logout+jwt` when typed. It ends the provider session its `sid` names, else every session of its `sub`, with logout events, and the realm's own clients are told over the back channel; 200, or 400 `invalid_request`. Only OpenID Connect providers send them |
| `storeToken` on the provider; `FederatedIdentityModel.token`, the provider's token response as plain JSON with `accessTokenExpiration` added | `IdentityProvider::store_token` (admin: `storeToken`): every login through the provider (first login, later logins, linking) keeps `ProviderTokens` on the user's link (`FederatedIdentity::token`): access token, token type, `expires_at` (from `expires_in`, a number or a string of one), refresh token, the verified ID token and scope. The column is a secret, sealed at rest (m3). During a first broker login the tokens wait in the secret note `broker-first-login-tokens` of the authentication session, never among its plain notes. A login through a provider that does not, or no longer, store tokens clears them; SAML providers keep none. Keycloak's `storeTokenInSession` (tokens in user session notes) is not ported |
| `POST …/broker/{alias}/token` (Identity Brokering API V2, preview feature `identity-brokering-api-v2`) with the client attributes `external.token.enabled` and `external.token.idp`; `GET …/broker/{alias}/token` (V1) with the `broker` client's `read-token` role | `POST …/broker/{alias}/token` only, always on, for clients listing the provider in `OidcSettings::stored_token_providers` (admin: `oidc.storedTokenProviders`; the
compatibility API maps the `external.token.*` attributes, m23-keycloak-compat.md). The V1 `GET` and the `read-token` role are not ported. See below |
| `GET/POST /identity-provider/instances`, `GET/PUT/DELETE /identity-provider/instances/{alias}` (config as a string map, secrets masked as `**********`) | `GET/POST /identity-providers` (search, paged by alias), `GET/PUT/DELETE /identity-providers/{id}` (versioned), with `view-identity-providers`/`manage-identity-providers`; the typed config as `{"type": "oidc", "issuer", "endpoints"?, "clientId", "clientAuthentication": {"method": "client_secret_basic"\|"client_secret_post", "secret"?} \| {"method": "private_key_jwt", "algorithm"} \| {"method": "signed_client_secret", "issuer", "keyId", "privateKey"?}, "scopes", "pkce", "userinfo", "clockSkewSeconds", "logout", "responseMode", "prompt", "tokenParameters", "assertionGrants"}`, `{"type": "oauth2", "endpoints": {"authorization", "token", "user"}, "clientId", "clientAuthentication", "scopes", "pkce", "claims": {"subject", "username"?, "email"?, "emailVerified"?, "name"?, "givenName"?, "familyName"?}, "prompt", "tokenParameters"}`, `{"type": "preset", "preset", "clientId", "clientAuthentication", "parameters"?}` (written only: it answers the configuration the preset stands for; unknown presets and parameters are refused on `config.preset` and `config.parameters.<name>`, as are missing required and malformed parameters) or `{"type": "custom", "provider", "config"}`. The client secret and the signing key are write-only: never answered, kept when an update keeps the method without them and the provider's issuer and endpoints (an OpenID provider) or token endpoint (an OAuth 2.0 one) stay the same, required otherwise, so a stored secret goes to no other provider; a key that is no ES256 PKCS #8 PEM is refused on `config.clientAuthentication.privateKey`. The issuer must be a URL, the clock skew at most 300 seconds, the flows must exist; aliases are unique (409) |
| `GET/POST /identity-provider/instances/{alias}/mappers`, `GET/PUT/DELETE …/mappers/{id}` (config map) | `GET/POST /identity-providers/{id}/mappers`, `GET/PUT/DELETE …/mappers/{mapper}` (versioned): `{"name", "mapping": {"type": "hardcoded_role" \| "hardcoded_attribute" \| "claim_to_attribute" \| "claim_to_role" \| "custom", …}, "syncMode"?}`; names are unique within a provider (409), so realm documents key mappers by name; the role a mapping grants must exist (`mapping.role`), and admin roles only their holders map (403 `error-admin-role-not-held`, as for every other way roles reach users) |
| `GET /users/{id}/federated-identity`, `POST/DELETE /users/{id}/federated-identity/{alias}` | `GET /users/{user}/federated-identities`, `PUT/DELETE /users/{user}/federated-identities/{alias}` (`{"userId", "userName"?}`), with the user's view and manage permissions; `PUT` links or replaces the linked account, an account linked to another user is a conflict (409), an unknown provider 404; `FederatedIdentity` admin events |

## Semantics

- **How recent the login is.** A client's `max_age` goes on to OpenID Connect providers, so
  their single sign-on cannot answer for a login older than the client allows. A login that
  verified nothing here takes the provider's `auth_time` (from its ID token or user info, never
  later than now) as the user session's authentication time. The `auth_time` of the realm's ID
  token, `max_age` checks and the account API's recent-login rule then see how long ago the
  user really authenticated. A login that also verified a credential here, e.g. a second
  factor, counts from now. A provider without `auth_time` counts from the login. A provider
  that ignores `max_age` and reports an old `auth_time` cannot meet a recent-login requirement
  (`max_age`, the account API's step-up); a second factor here can. A session started after a
  revocation (`revokedBefore`) still opens with its cookie, whatever time the provider gave.
  Keycloak passes `max_age` on only with `passMaxAge` and counts brokered logins from their end.
- Every login sends a fresh `state`, `nonce` and PKCE verifier; the `S256` challenge goes out
  unless the provider is configured without PKCE. The provider's answer is only accepted from
  the browser whose binding cookie the authentication session stores, and the pending login is
  given up on first use, so answers cannot be replayed or delivered to another browser.
- RFC 9207: an `iss` in the answer must be the provider's issuer; it is required when the
  discovery document announces `authorization_response_iss_parameter_supported`.
- ID tokens: asymmetric signatures only (no `HS*`, no `none`), the key named by `kid` from the
  provider's JWKS (fetched through `JwksResolver`, cached, refetched once for unknown ids),
  `iss` byte for byte, `aud` containing the client id, `azp` equal to it (required with several
  audiences), `exp`/`nbf` with `clock_skew`, the login's `nonce`, and `at_hash` when present.
  Keycloak's switches to skip signature or audience validation are not ported.
- Userinfo is opt-in per provider; its `sub` must be the ID token's (Keycloak takes the
  userinfo `sub` silently). Its claims overlay the ID token's, except token claims such as
  `iss` and `aud`.
- Discovery documents are read at runtime and cached per issuer (10 minutes); the document must
  name the configured issuer. Keycloak imports the metadata once into the configuration.
- Client authentication at the token endpoint: `client_secret_basic` (both parts
  form-urlencoded, RFC 6749 2.3.1), `client_secret_post`, `private_key_jwt` signed with the
  realm's active key for the configured algorithm (`aud` is the token endpoint; providers read
  the realm's JWKS).
- Usernames of new accounts: the mapped username, else `preferred_username`, else the e-mail,
  else the subject - the first that is a valid username.
- First broker login (the built-in flow; realms may bind their own):
  - an existing link signs in without the flow (a disabled account is refused);
  - the user reviews the profile when the user profile finds something missing or invalid
    (e.g. no first name from the provider);
  - otherwise a user is created: realm default groups, the mapped roles that still exist, the
    e-mail verified only when trusted and verified by the provider;
  - an account with the same e-mail is linked without asking only when the provider has
    `trust_email`, the provider marked the e-mail verified, **and** the local account's e-mail
    is verified (Keycloak's `idp-auto-link` links on any match once configured; the extra
    condition prevents pre-registration account takeover). Since this lets a provider sign in
    to every account with a verified e-mail it names, only realm admins turn `trust_email` on
    (m8-admin-api.md, escalation guards). For the same reason only realm admins point an
    existing provider at another source (`IdentityProviderConfig::same_source`: another
    issuer or endpoints, other claims naming the user, another SAML entity, service,
    certificates, signature rules or principal, other custom settings): the new source would
    sign in as every account linked to the provider. Rotating its secret, scopes and the like
    stay with `manage-identity-providers`;
  - any other account with the same e-mail or username is offered on the confirm-link page;
    its owner proves it theirs by the e-mailed link when the realm sends e-mail and the account
    has an address, else by signing in (password, then OTP when they have one). Reviewing the
    profile instead may lead to a separate account;
  - the identity is linked once the flow succeeded. Refused: disabled accounts, accounts
    already linked to another identity of the same provider, identities without any valid
    username (fail the flow).
- The flow engine's `Outcome::Recorded { notes }` lets a step succeed with notes (the reviewed
  profile), and `Outcome::Restart { notes }` starts the flow over once per run. The first
  broker login lives in the authentication session note `broker-first-login`: the identity,
  the reviewed profile, the account found and whether the user asked to review the profile.
- An account also collides with a new identity when its e-mail address is the identity's
  username, or its username the identity's e-mail address (realms with unique e-mails): the
  first login offers to link it instead of creating an account under another user's name.
- A synchronized e-mail address that another account holds (as its address or its username,
  in realms with unique e-mails) is not written: the account keeps its address, the login goes
  on and a warning is logged. Keycloak fails the login. Two logins racing for one address are
  still settled by the storage: the loser fails once and succeeds on the next attempt.
- An address a provider proves (its e-mails are trusted and it says the address is verified)
  is matched with accounts that verified it only. An account holding it unverified loses the
  address before the collision check (`release_claim`, same event as for invitations), and
  the first login creates the user's own account. Where that account cannot be without the
  address (the e-mail is the username, the profile requires one, as the default profile does,
  or a user federation provider owns the account) it keeps the address and stays the
  colliding account, which now only its password proves. Keycloak offers such an account for
  linking by e-mail.
- `EmailVerification` mails a link only to an address the account verified; for an account
  that only claims its address the step passes, so the password is the only proof left, and
  `VerifyAccountLink` no longer verifies an address when opened.
- Synchronization: on first login every mapper runs. On later logins (and when an existing
  account is linked) only mappers whose sync mode - their own, else the provider's - is `Force`
  run; with `Force` on the provider the profile (e-mail, first and last name, never the
  username) is also taken from the identity. A `Force` claim-to-role mapper takes the role away
  when the claim no longer matches, but only a grant the provider owns: the role grants and group
  memberships mappers make are owned by their provider (`grant_role_through`,
  `join_group_through` with `GrantOwner::IdentityProvider`), an explicit grant (admin API, import, another provider's earlier
  grant) is not and stays. Keycloak removes the role whoever granted it. An explicit grant of a
  role the provider owns takes it over; deleting the provider leaves its grants without an
  owner, and its alias cannot change while it owns any. There is no `LEGACY` mode.
- Admin roles (not in Keycloak): unless the provider's `admin_roles` is `Allowed`
  (`"adminRoles": "allowed"`; default `refused`), mappers do not grant the realm's admin roles,
  the roles of `realm-management` and composites that include one, nor join groups whose
  roles, or their ancestors' roles, include one, so a provider's claims cannot make anyone an
  administrator by accident. Such grants and groups are dropped silently on first and later
  logins; the rest of the mapping applies. Creating, changing or deleting a provider whose
  `admin_roles` is (or becomes) `Allowed` takes a realm admin, as for its mappers and for user
  federation providers. The admin API refuses group mappers whose group
  hands out roles the acting admin does not hold, as for role mappers.
- The user session remembers the provider session (`BrokerSession`: alias, `sid`, subject):
  logouts of the realm reach the provider when it logs browsers out, and the provider's
  back-channel logouts end the sessions it signed in.
- Retrieving stored tokens (`LoginService::provider_tokens`, `Broker::stored_tokens`): the
  client authenticates as at the token endpoint and posts the user's access token as `token`.
  The token goes as a bearer token, with the request's DPoP proof, or on a request with the
  certificate it is bound to. Refusals:
  - `unauthorized_client`: a public client, a client not listing the provider, or a token
    neither issued to the client nor naming it in `aud`. Keycloak answers 403 with
    `invalid_client`, `invalid_client` and `unauthorized_client`; here all three are 400.
  - `invalid_token` (401; Keycloak 400) for a token that is not active.
  - `invalid_request` for an unknown or disabled provider.
  - `not_linked` for a user without a link.
  - `token_expired` when no tokens are kept or the provider stopped storing them.

  An access token expiring within 5 seconds (`TOKEN_MIN_VALIDITY_SECS`; Keycloak's
  per-provider `minValidityToken`, default 5) is refreshed at the provider's token endpoint
  (`IdentityProviderConnector::refreshed`), authenticated as for the code exchange and with the
  provider's token parameters. The link keeps the result: the refresh token, token type and
  scope stay when the provider sends none, and the ID token stays the login's. A refresh the
  provider refuses clears the stored tokens and answers `token_expired`, and the clearing is
  committed. A provider that cannot be reached, or answers malformed, is 503
  `temporarily_unavailable` (Keycloak 400 `invalid_request`). Concurrent refreshes of one link
  are not coordinated: with a provider that rotates refresh tokens, the losing refresh is
  refused and may clear the tokens the other one kept.

  The answer is `access_token`, `token_type`, `expires_in`, `scope` and `issued_token_type`
  (`urn:ietf:params:oauth:token-type:access_token`), with `Cache-Control: no-store`; never the
  refresh or ID token. Event `retrieve_provider_token`. No CORS headers, no
  `account-link-url`, no client policy event.
- Failures the provider or the browser caused (refused login, invalid answer, expired or
  foreign state) show `identityProviderAuthenticationFailedMessage` and record a failed login
  event `identity_provider_error`; storage failures fail the request. The warning logged with
  them quotes the provider's own text (`error_description`, which anyone can send with the
  `state` of their own login) with its control characters escaped, so it cannot forge lines
  of the plain log format.
- Server configuration `brokering` (`allow_http`, `timeout_secs`, `max_bytes`); provider calls
  never follow redirects, and reach only public addresses and `outbound.allowed_networks`
  ([m4-server.md](m4-server.md#outbound-destinations-m22)). Without it every provider is unavailable.
- Tests use `kc_broker::testkit::FakeIdp`: an axum OpenID Provider issuing codes and RS256 ID
  tokens, reachable in process or on a real port. End to end, a second tenant of the server is
  the upstream provider of the first (`kc-server/tests/integration/upstream_tenant.rs`): a first broker
  login, linking an existing account with `kc_action=idp-link:{alias}`, and a logout through
  the provider, which asks to confirm since logouts at providers carry no `id_token_hint` yet.

## Not ported yet

Apple's `user` member with the names on a first authorization (the profile review asks for
missing names instead); Microsoft's `mail` is the only e-mail read (Keycloak falls back to
`userPrincipalName`); private e-mail addresses of GitHub users (`/user/emails`); SAML (M19);
provider icons; `idp-detect-existing-broker-user` and `idp-confirm-override-link`; tokens in
user sessions (`storeTokenInSession`); `id_token_hint` and `ui_locales` on logouts at providers; JSON claim matching; signed or encrypted userinfo; `client_secret_jwt`. Providers and their mappers
are part of realm documents (m9-export-import.md), and so are users' linked accounts.

## The return from a provider's logout

`…/broker/{alias}/logout-response` (and a SAML `LogoutResponse` at the broker endpoint) only
sends the browser on to where the logout's signed `state` says. It leaves the identity cookie
alone: the request that started the logout already ended the session and cleared the cookie.
The state works once and only in the browser that started the logout: it carries a random
`jti`, used up in the single-use store all instances share, and the hash of the browser's
binding secret (the cookie logins use; a browser without one gets it with the redirect to the
provider). A state that was used, or that comes back in another browser, is answered with the
error page and no redirect. Keycloak keeps no such state for logouts at providers.

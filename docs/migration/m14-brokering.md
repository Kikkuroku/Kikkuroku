# M14 — identity brokering (`kc-broker`)

| Keycloak | keycloak-rs |
|----------|-------------|
| `IdentityProviderModel` with a string config map | `IdentityProvider` with a typed `IdentityProviderConfig`: `Oidc(OidcProviderConfig)`, `OAuth2(OAuth2ProviderConfig)` or `Custom { provider, config }` for registered connectors |
| `OAuth2IdentityProviderConfig`, the social providers (`GitHubIdentityProvider`, `GoogleIdentityProvider`, … with their own code each) | `OAuth2ProviderConfig`: authorization, token and user endpoints, client id and authentication, scopes, `pkce`, and `UserClaims`, the claim paths into the user endpoint's answer naming the subject (a number taken as its decimal text), username, e-mail, `email_verified`, name, given and family name. `OAuth2Connector` redeems the code (shared with `OidcConnector`), reads the user endpoint with the access token and keeps its whole answer as the identity's claims, the standard ones read from the configured paths only. Well-known providers are data, `ProviderPreset`: `github` (OAuth 2.0; the user's public e-mail, unverified), and `gitlab`, `google`, `linkedin` (OpenID Connect by issuer) |
| `OIDCIdentityProviderConfig` | `OidcProviderConfig`: issuer, `ProviderEndpoints::{Discovered, Configured}`, client id, `ProviderClientAuthentication`, scopes, `pkce`, `userinfo`, `clock_skew` |
| `IdentityProviderMapperModel` with a config map | `IdentityProviderMapper` with a typed `IdpMapping` and an optional per-mapper `SyncMode` |
| `IdentityProvider` SPI, `AbstractOAuth2IdentityProvider`, `OIDCIdentityProvider` | `IdentityProviderConnector` trait (`authorization_url`, `identity`), `Connectors` registry, `OidcConnector` |
| `SimpleHttp` | `HttpClient` port (`HttpRequest::{Get, PostForm}`); `ProviderHttp` (reqwest) in `kc-server`; `NoHttp` without outbound HTTP |
| `BrokeredIdentityContext` | `BrokeredIdentity` (subject, username, e-mail, `email_verified`, names, `sid`, raw claims); `MappedUser` for what mappers make of it |
| `IdentityProviderMapper` SPI (`importNewUser`, `updateBrokeredUser`) | `IdpMapper` per built-in mapping, `CustomIdpMapper` + `IdpMappers` registry; `MapperPhase::{Import, Update}` |
| `IdentityBrokerService` (`…/broker/{alias}/endpoint`, `authenticated`, `afterFirstBrokerLogin`) | `LoginService::broker_endpoint` over `Broker::{start, identity, sign_in, link}` |
| First broker login authenticators (`idp-create-user-if-unique`, `idp-detect-existing-broker-user`, `idp-auto-link`, `idp-confirm-link`, `idp-username-password-form`) | the pure `decide` → `Decision::{SignIn, Create, Link, Reauthenticate, Refused}`, and `reauthentication_flow` |
| `IdentityBrokerState` (`random.tabId.clientId` in `state`) | `LoginState`: `{authentication session id}.{random secret}`; the session keeps only the secret's hash, with `nonce` and PKCE verifier |
| `IdentityProviderAuthenticator` (`identity-provider-redirector`, `defaultProvider`) | `IdentityProviderRedirector` returning `Outcome::Redirect(Redirect::IdentityProvider(alias))`; config key `default_provider` |
| `kc_idp_hint` client note | `AuthorizationRequest::idp_hint` |
| Login page social buttons (`social.providers`, `hideOnLogin`) and `GET …/broker/{alias}/login?client_id&tab_id&session_code` | The login and username pages list the enabled providers whose visibility is `shown` (display name, else alias) under "Or sign in with", each linking to `GET …/broker/{alias}/login?session=<authentication session>`; `LoginService::broker_login` resumes the browser's own login (another browser's link answers the expiry page) while nobody is identified yet and sends it to the provider. `hidden` providers are reached only with `kc_idp_hint`, `link_only` ones never for login. No buttons while brokering is off |
| broker session id `alias.sid` on the user session | `UserSession::broker: Option<BrokerSession>` with an optional `session_id` |
| `GET/POST /identity-provider/instances`, `GET/PUT/DELETE /identity-provider/instances/{alias}` (config as a string map, secrets masked as `**********`) | `GET/POST /identity-providers` (search, paged by alias), `GET/PUT/DELETE /identity-providers/{id}` (versioned), with `view-identity-providers`/`manage-identity-providers`; the typed config as `{"type": "oidc", "issuer", "endpoints"?, "clientId", "clientAuthentication": {"method": "client_secret_basic"\|"client_secret_post", "secret"?} \| {"method": "private_key_jwt", "algorithm"}, "scopes", "pkce", "userinfo", "clockSkewSeconds"}`, `{"type": "oauth2", "endpoints": {"authorization", "token", "user"}, "clientId", "clientAuthentication", "scopes", "pkce", "claims": {"subject", "username"?, "email"?, "emailVerified"?, "name"?, "givenName"?, "familyName"?}}`, `{"type": "preset", "preset": "github"\|"gitlab"\|"google"\|"linkedin", "clientId", "clientAuthentication"}` (written only: it answers the configuration the preset stands for) or `{"type": "custom", "provider", "config"}`. The client secret is write-only: never answered, kept when an update keeps a secret method without one, required otherwise. The issuer must be a URL, the clock skew at most 300 seconds, the flows must exist; aliases are unique (409) |
| `GET/POST /identity-provider/instances/{alias}/mappers`, `GET/PUT/DELETE …/mappers/{id}` (config map) | `GET/POST /identity-providers/{id}/mappers`, `GET/PUT/DELETE …/mappers/{mapper}` (versioned): `{"name", "mapping": {"type": "hardcoded_role" \| "hardcoded_attribute" \| "claim_to_attribute" \| "claim_to_role" \| "custom", …}, "syncMode"?}`; names are unique within a provider (409), so realm documents key mappers by name; the role a mapping grants must exist (`mapping.role`), and admin roles only their holders map (403 `error-admin-role-not-held`, as for every other way roles reach users) |
| `GET /users/{id}/federated-identity`, `POST/DELETE /users/{id}/federated-identity/{alias}` | `GET /users/{user}/federated-identities`, `PUT/DELETE /users/{user}/federated-identities/{alias}` (`{"userId", "userName"?}`), with the user's view and manage permissions; `PUT` links or replaces the linked account, an account linked to another user is a conflict (409), an unknown provider 404; `FederatedIdentity` admin events |

## Semantics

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
  else the subject — the first that is a valid username.
- First broker login:
  - an existing link signs in;
  - an account with the same e-mail is linked without asking only when the provider has
    `trust_email`, the provider marked the e-mail verified, **and** the local account's e-mail
    is verified (Keycloak's `idp-auto-link` links on any match once configured; the extra
    condition prevents pre-registration account takeover);
  - any other account with the same e-mail or username has to sign in first: the login service
    runs `reauthentication_flow` (password, then OTP when the user has one) for that account and
    links the identity afterwards;
  - otherwise a user is created: realm default groups, the mapped roles that still exist, the
    e-mail verified only when trusted and verified by the provider.
  - Refused: disabled accounts, accounts already linked to another identity of the same
    provider, identities without any valid username.
- Synchronization: on first login every mapper runs. On later logins (and when an existing
  account is linked) only mappers whose sync mode — their own, else the provider's — is `Force`
  run; with `Force` on the provider the profile (e-mail, first and last name, never the
  username) is also taken from the identity. A `Force` claim-to-role mapper takes the role away
  when the claim no longer matches. There is no `LEGACY` mode.
- The user session remembers the provider session (`BrokerSession`: alias, `sid`, subject) for
  brokered logout later on.
- Failures the provider or the browser caused (refused login, invalid answer, expired or
  foreign state) show `identityProviderAuthenticationFailedMessage` and record a failed login
  event `identity_provider_error`; storage failures fail the request.
- Server configuration `brokering` (`allow_http`, `timeout_secs`, `max_bytes`); provider calls
  never follow redirects. Without it every provider is unavailable.
- Tests use `kc_broker::testkit::FakeIdp`: an axum OpenID Provider issuing codes and RS256 ID
  tokens, reachable in process or on a real port.

## Not ported yet

Presets for Microsoft (its issuer names the directory tenant), Apple (its client secret is a JWT
the realm would sign) and Facebook (its Graph API versions); private e-mail addresses of GitHub
users (`/user/emails`); SAML (M19); provider icons and
organization-aware buttons (M15); configurable first and post broker login flows (review
profile, confirm-link page, verification by e-mail); stored brokered tokens; brokered logout in
both directions; the `idp-link` action and unlinking; hardcoded group and session note mappers,
claim-to-group, JSON claim matching and the username template mapper; `prompt` pass-through;
signed or encrypted userinfo; `client_secret_jwt`. Providers and their mappers are part of
realm documents (m9-export-import.md), and so are users' linked accounts.

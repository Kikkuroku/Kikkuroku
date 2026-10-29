# M6 — OAuth 2.1 / OpenID Connect (`kc-oidc`)

| Keycloak | keycloak-rs |
|----------|-------------|
| `ProtocolMapperModel` (`protocolMapper` id + `Map<String,String>` config) | `ProtocolMapper { mapping: Mapping, targets }` — a typed enum per built-in mapper, `Mapping::Custom` for registered extensions; keyed by a `MapperName` unique within its client or client scope instead of an id |
| `id.token.claim`, `access.token.claim`, `userinfo.token.claim`, `introspection.token.claim`, `lightweight.claim` | `TokenTarget` set on the mapper |
| Mapper priorities (`PRIORITY_*`) | two phases: role mappings (`HardcodedRole`, `RoleRename`) adjust the granted roles, then claim mappings run in a fixed order (scopes by name, then the client's own mappers) |
| `oidc-usermodel-attribute-mapper` / `oidc-usermodel-property-mapper` | `Mapping::User(UserClaim { field: UserField, .. })` |
| `jsonType.label` | `ClaimType` (`String`, `Long`, `Int`, `Boolean`, `Json`); values that do not convert are left out |
| `TokenManager.getRequestedClientScopes` | `GrantedScopes::grant` (defaults + requested optional scopes; unknown scopes are `invalid_scope`) |
| `TokenManager.getAccess` | `granted_roles` (full scope, or the intersection with the expanded scope mappings) |
| `ProtocolMapper` SPI | `ClaimMapper` / `RoleMapper` traits implemented by every built-in mapping; `CustomMapper` + `MapperRegistry` for extensions. A token's subject loads groups, organizations and the groups and roles in them only when a mapper declares it reads them (`needs`, also for custom mappers); Keycloak mappers read the models lazily |
| `OAuth2GrantType` SPI | `Grant` trait; `TokenEndpoint` is a registry of grants |
| `ClientAuthenticator` SPI | `CredentialCheck` trait, implemented for public clients, `ClientSecret` and `JwksSource` |
| `OAuthErrorException` with free-text descriptions | `OAuthError` from a typed `Reason`, which determines the error code and description |

## Tokens

- Every JWT carries an explicit `typ` header (RFC 8725): access tokens `at+jwt` (RFC 9068),
  ID tokens `JWT`, refresh tokens `refresh+jwt`. Verification checks the header, so one kind
  of token can never be used as another.
- Access tokens carry `client_id` (RFC 9068) instead of `azp` and no `typ` claim, unless the
  client's `access_token_profile` is `KeycloakCompatible` (admin API:
  `oidc.accessTokenProfile: "keycloak_compatible"`): then they also carry `azp` and
  `typ: "Bearer"`, which relying parties built against Keycloak check (the JWT header stays
  `at+jwt`);
  `session_state` is gone (`sid` remains). `sub` comes from the `basic` scope's mapper as in
  Keycloak 25+.
- Reserved claims (`iss`, `aud`, `exp`, `iat`, `jti`, `client_id`, `sid`, `scope`, ...) are
  set by the token structures; mappers writing them are ignored.
- `aud` is a string for one audience and an array otherwise.
- Refresh tokens are HS512 JWTs bound to a client session; their `scope` is the original
  grant's, narrowing applies to the access token only (RFC 6749 section 6).
- Lightweight access tokens: `OidcSettings::access_token_format = Lightweight` selects the
  mappers targeting `LightweightAccessToken`.

## Refresh token rotation

`RefreshTokenState` replaces Keycloak's per-client-session `refreshToken`/use-count notes and
its `iat`-based staleness heuristic: the session records the newest issued token and the token
presented last with its use count. Under `RefreshTokenPolicy::Rotating { max_reuse }` only the
newest token, or a retry of the last presented one within `max_reuse`, is accepted.

## Grants

- `authorization_code`: codes are single-use entries keyed by a hash of the code; PKCE is
  `S256` only, required for public clients and clients with `require_pkce`, and a
  `code_verifier` without a challenge is rejected (downgrade protection, RFC 9700). With
  `offline_access` granted (and the user holding the role) the tokens belong to an offline
  session derived from the online one.
- `refresh_token`: user and client session must be alive; both are refreshed and their expiry
  recomputed from the realm's session settings.
- `client_credentials`: confidential clients only, acting as their service account; no refresh
  token and no ID token. Keycloak's `service_account` scope claims (`clientHost`,
  `clientAddress`) are not issued.
- Not ported: password grant (removed in OAuth 2.1), implicit and hybrid flows.

## Client authentication

`client_secret_basic` (form-decoded, RFC 6749 2.3.1), `client_secret_post`, `private_key_jwt`
(RFC 7523: `iss` = `sub` = client, `aud` = issuer or endpoint, single-use `jti`) and `none`.
Using more than one method is `invalid_request`. Remote JWK Sets go through the
`JwksResolver` port; the server's `HttpJwks` fetches them over HTTPS only (`http` when
`client_jwks.allow_http`), without redirects, within a timeout and size limit, caches them and
refetches for unknown key ids at most once per `min_refresh_interval_secs`. Setting
`client_jwks` to `None` accepts inline JWK Sets only.

## Endpoints (`kc-server`)

`/.well-known/openid-configuration`, `/protocol/openid-connect/{certs,token,token/introspect,
revoke,userinfo}` below each realm. Token, introspection and userinfo responses are
`Cache-Control: no-store`. `invalid_client` and `invalid_token` answer 401 with a
`WWW-Authenticate` challenge, `insufficient_scope` 403.

- Introspection: confidential callers only; refresh tokens only for the client they were issued
  to. An access token's response is built anew, as in Keycloak since 25: the token's own
  claims (`iss`, `aud`, `exp`, `iat`, `jti`, `client_id`, `sid`, `scope`, `act`, `may_act`,
  `cnf`), `username`, what the mappers of its scopes and client target at `introspection`,
  then `sub` (the user's id) and `token_type`. Lightweight access tokens thus get their full
  claims here, and claims of mappers not targeting introspection are left out for every
  token. Mappers cannot override the token's own claims or `sub`. The scopes are the client
  session's, or for tokens without a session those the token's `scope` grants the client
  (none when a scope is gone). Keycloak's `application/jwt` introspection responses are not
  ported.
- Revocation: a refresh token ends the client session, an access token is rejected until it
  expires; invalid tokens are ignored (RFC 7009).
- Userinfo requires the `openid` scope.
- Realm key rings are parsed once per key set (`CachedKeys`), off the async workers.

## Deferred

Authorization endpoint, PAR and logout come with the login flow (M7). Device grant, CIBA, token
exchange, DPoP, mTLS and CORS for browser clients come later (M7, M17, M18); introspection of
lightweight tokens is enriched since M18.

---
title: "M6 - OAuth 2.1 / OpenID Connect (kc-oidc)"
sidebar:
  label: "M6 - OAuth 2.1 / OpenID Connect"
  order: 6
---

| Keycloak | Kikkuroku |
|----------|-------------|
| `ProtocolMapperModel` (`protocolMapper` id + `Map<String,String>` config) | `ProtocolMapper { mapping: Mapping, targets }` - a typed enum per built-in mapper, `Mapping::Custom` for registered extensions; keyed by a `MapperName` unique within its client or client scope instead of an id |
| `id.token.claim`, `access.token.claim`, `userinfo.token.claim`, `introspection.token.claim`, `lightweight.claim` | `TokenTarget` set on the mapper |
| Mapper priorities (`PRIORITY_*`) | two phases: role mappings (`HardcodedRole`, `RoleRename`) adjust the user's roles, which are then limited to the role scope, then claim mappings run in a fixed order (scopes by name, then the client's own mappers) |
| `oidc-usermodel-attribute-mapper` / `oidc-usermodel-property-mapper` | `Mapping::User(UserClaim { field: UserField, .. })` |
| `jsonType.label` | `ClaimType` (`String`, `Long`, `Int`, `Boolean`, `Json`); values that do not convert are left out |
| `TokenManager.getRequestedClientScopes` | `GrantedScopes::grant` (defaults + requested optional scopes; unknown scopes are `invalid_scope`) |
| `TokenManager.getAccess` | `granted_roles` (full scope, or the intersection with the expanded scope mappings). Full scope does not reach the roles of the `account` client, which every user holds: a token carries them, and with them `aud: account`, only within the client's role scope (m12-account-api.md) |
| `fullScopeAllowed`, `true` for new clients | `Client::full_scope_allowed`, `false` for new clients (`Client::new`, the admin API and realm documents when they leave it out): a client's tokens carry the roles of its role scope until it is given full scope (`with_full_scope`, `fullScopeAllowed: true`). `admin-cli` and the bootstrap admin client keep full scope, so administrators' tokens carry their admin roles; clients created through the Keycloak compatibility API get Keycloak's `true` when the representation leaves it out |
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
- A client session keeps one set of scopes and one `acr`, those of its latest authorization,
  but every grant keeps to its own: an authorization code records the client scopes its
  authorization granted, a refresh token names its grant's scopes in `scope` and its
  authentication's `acr` in an `acr` claim, and device and CIBA approvals take the scopes
  their request asked for. Tokens are issued for these, as far as the client session still
  holds them, so a later, wider authorization or a step-up of the same client in the same
  session (another tab, incremental authorization) widens no token of an earlier grant; a
  later, narrower one does narrow them. Keycloak reads scopes and `acr` from the client
  session on every refresh. Refresh tokens issued before this carry no `acr`, and the tokens
  refreshed from them none either, until the user signs in again; codes without recorded
  scopes (in flight during an upgrade) take their session's.
- Lightweight access tokens: `OidcSettings::access_token_format = Lightweight` selects the
  mappers targeting `LightweightAccessToken`.

## Refresh token rotation

`RefreshTokenState` replaces Keycloak's per-client-session `refreshToken`/use-count notes and
its `iat`-based staleness heuristic. It keeps the client session's refresh tokens by family
(RFC 9700 section 4.14.2): tokens a grant issues anew (a code exchange, the device or CIBA
grant, token exchange) start a family, named by the `jti` of its first token (`fam` claim), and
a refresh continues the family of the token presented. Each family records its newest token and
the token presented last with its use count; a client session keeps the 16 newest families.
Under `RefreshTokenPolicy::Rotating { max_reuse }` only a family's newest token, or a retry of
its last presented one within `max_reuse`, is accepted.

- Families keep apart what a client does in several places at once: two tabs of an SPA, each
  with its own code exchange, rotate on their own, and a new authorization in the same session
  (a silent renewal, single sign-on) keeps the families the client session had. Keycloak keeps
  one chain per client session, so a second chain makes the first stale.
- Refresh tokens of public clients that no key binds rotate whatever the realm's policy (they
  must be sender-constrained or rotated). Under the realm's `Reusable` they rotate with
  `max_reuse = 0`; DPoP- or certificate-bound ones keep the realm's policy, as do confidential
  clients'. Keycloak leaves this to the realm's `revokeRefreshToken`.
- Presenting a rotated token again ends its family, the newest token with it: the server cannot
  tell whether the owner or a thief presented the old one, so neither keeps it. Other families
  and the session stay. The answer is `invalid_grant` (stale refresh token), and the revocation
  is committed with it (`OAuthError::keeps_writes`). Keycloak only refuses the old token.
- A family is what revocation acts on, so it counts under every policy: a refresh token whose
  family the client session no longer keeps is refused (`invalid_grant`, stale refresh token)
  also under `Reusable`, where the token itself may be used any number of times. A replayed
  authorization code thus ends the refresh tokens of its first redemption for confidential
  and key-bound clients too. Two consequences: a client session keeps the 16 newest families,
  so the 17th grant of one client in one session (a code exchange, a device or CIBA approval,
  an exchange for a refresh token) ends the oldest one's reusable tokens; and whatever
  replaces a client session has to keep its families, which the offline session of a second
  `offline_access` code and a device approval in an existing session now do.
- Rotation reads the client session and writes it back. Two refreshes of one client session at
  once (tabs waking together) do not lose either family's update: the second fails to write as
  a conflict (PostgreSQL's `REPEATABLE READ`, the memory backend's snapshots) and answers `503`
  with `Retry-After: 1`; its token is still its family's newest, so the client's retry succeeds
  (`concurrency::client_sessions` test).

## Grants

- Redirect URIs match exactly, as parsed URLs; a registered loopback redirect URI of a native
  app (`http` to `localhost`, `127.0.0.1` or `[::1]`) matches on any port (RFC 8252 section
  7.3, the exception RFC 9700 section 2.1 allows), whatever port it was registered with.
  Keycloak relaxes the same hosts, but only for redirect URIs registered without a port, and
  also accepts wildcards.
- The code exchange names the redirect URI again when the authorization request named it, the
  same URL as parsed; when the request left it out and the client's only registered one stood
  in (`RedirectUriSource::Registered`), the exchange may leave it out too (RFC 6749 section
  4.1.3). Keycloak does the same, comparing the text.
- Authorization requests are bounded before anything is stored or signed (M22): all parameter
  names and values together 32 KiB, `state` 4096 bytes, `scope` 4096, `claims` 8192, `nonce`,
  `login_hint`, `acr_values` and `ui_locales` 1024 each (`kc_oidc::vocabulary::limit`). A
  request too large as a whole or with a longer `state` is shown an error page, since its
  answer would carry the `state`; the other parameters go back to the client as
  `invalid_request`. `code_challenge` and `dpop_jkt` must be SHA-256 digests in unpadded
  base64url (43 characters). The same checks apply to pushed requests and to request objects
  once unpacked. The form endpoints (`/auth`, `/token`, `/token/introspect`, `/revoke`,
  `/userinfo`, `/logout`, PAR, device authorization, CIBA) read bodies of at most 64 KiB and
  answer `413` to a longer declared one.
- `authorization_code`: codes are single-use entries keyed by a hash of the code; PKCE is
  `S256` only, required for public clients and clients with `require_pkce`, and a
  `code_verifier` without a challenge is rejected (downgrade protection, RFC 9700). A redeemed
  code leaves a single-use entry (keyed by the code's hash, for one code lifespan) naming the
  refresh token family it started: presented again by its client, the code revokes that family
  and answers `invalid_grant` (RFC 6749 section 4.1.2, RFC 9700 section 4.5); access tokens run
  out on their own. Keycloak drops the whole client session instead. With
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
`client_jwks.allow_http`), without redirects, at public addresses and in
`outbound.allowed_networks` ([m4-server.md](m4-server.md#outbound-destinations-m22)), within a timeout and size limit, caches them and
refetches for unknown key ids at most once per `min_refresh_interval_secs`. Setting
`client_jwks` to `None` accepts inline JWK Sets only.

The `jti` of a client assertion and of a DPoP proof is written in the request's transaction.
A request that fails after it authenticated (a wrong code, an invalid scope) rolls that
transaction back, so the server writes what the request used up again, in a short
transaction begun after the rollback (`settle_used` in `kc-server`, the entries returned by
`client_auth::authenticated` and `dpop::proven`): the assertion and proof of a failed request
cannot be presented again. The second transaction is never held next to the first, so a
request holds one pool connection at a time. When that write fails, the request answers `503`
with `Retry-After` in place of its own error, and the client retries with a fresh assertion
and proof. This holds on every instance at once, as the entries are in the shared storage.
The same holds for the DPoP proof presented with an access token to userinfo and the stored
provider tokens endpoint: the server verifies it first (`endpoint::proven_presentation`),
hands the endpoint the key it proved (`Presented::Proven`) and keeps the proof used up when
the request is refused afterwards, for instance for a token without the `openid` scope.
Keycloak keeps used `jti` values in its single-use cache, outside the
request's transaction.

A client's keys are needed before anything of a request is verified (a client assertion's
`sub`, the `client_id` of an authorization request with a request object), so anonymous
requests reach the fetch. Per instance, one URL is therefore fetched by one request at a time:
requests asking meanwhile wait for its outcome instead of sending their own. A failed fetch
(unreachable, timed out, an error status, too large, not a JWK Set, a URL outside the allowed
destinations) is remembered for `min_refresh_interval_secs` and answered
(`RemoteKeysUnavailable`) without a request, and the refetch for an unknown key id is limited to
once per interval whether the last attempt succeeded or not. Keys in use survive a failed
refetch until `cache_ttl_secs` after they were fetched. A client whose key host recovers is thus
refused for at most one interval longer. Each instance keeps its own cache: with N instances a
failing URL is asked at most N times per interval.

A client assertion's times are checked as Keycloak checks them, with its defaults:
- it needs `exp`, and `exp` and `nbf` count with 15 seconds of clock skew;
- with `iat`, it is usable for a minute after `iat`, and an `iat` in the future is refused;
- without `iat`, its `exp` may lie at most a minute ahead.

Its `jti` is kept until then, so the entries the replay check stores are short-lived.

Keycloak lets each client widen the minute (`token.endpoint.auth.signing.max.exp`); here it
is fixed. Before this, assertions had no upper bound on `exp` and `nbf` was not read.

## Endpoints (`kc-server`)

`/.well-known/openid-configuration`, `/protocol/openid-connect/{certs,token,token/introspect,
revoke,userinfo}` below each realm. Token, introspection and userinfo responses are
`Cache-Control: no-store`. `invalid_client` and `invalid_token` answer 401 with a
`WWW-Authenticate` challenge, `insufficient_scope` 403.

- Introspection: confidential callers only; refresh tokens only for the client they were issued
  to. A refresh token is active exactly when the refresh grant would take it (the two share
  `grant::refreshable`): its session lives and is its user's, the user is enabled, nothing
  revoked tokens of its age (`revoked_before` of realm, client or user), and under rotation it
  is the token its family accepts. Asking about a rotated-out token only answers
  `active: false`; it ends no family, as the caller may be checking a token it keeps for
  another instance. An access token's response is built anew, as in Keycloak since 25: the token's own
  claims (`iss`, `aud`, `exp`, `iat`, `jti`, `client_id`, `sid`, `scope`, `act`, `may_act`,
  `cnf`), `username`, what the mappers of its scopes and client target at `introspection`,
  then `sub` (the user's id) and `token_type`. Lightweight access tokens thus get their full
  claims here, and claims of mappers not targeting introspection are left out for every
  token. Mappers cannot override the token's own claims or `sub`. The scopes are those of the
  client session that the token itself carries (see userinfo below), or for tokens without a
  session those the token's `scope` grants the client (none when a scope is gone). Keycloak's
  `application/jwt` introspection responses are not ported.
- Revocation: a refresh token ends the client session, an access token is rejected until it
  expires; invalid tokens are ignored (RFC 7009).
- Userinfo requires the `openid` scope.
- Userinfo and introspection answer for the presented token, not for its session: of the
  client session's scopes only those named in the token's `scope` claim count
  (`GrantedScopes::carried_by`), so a token narrowed with `scope=` on the refresh grant gets
  the claims, and the roles reaching it through scope mappings, of its own scopes only. A
  scope that is never shown in `scope` (`include_in_token_scope` off: the built-in `basic`,
  `roles`, `web-origins` and `acr`) cannot be read from the claim and cannot be asked for by
  a party reading it, so it belongs to every token of its client session: narrowing on the
  refresh grant keeps it too (`GrantedScopes::narrow` keeps what `carried_by` reads back),
  and userinfo and introspection say about a token exactly what it was issued with. A
  narrowed token therefore still names its subject and roles; to keep roles out of narrowed
  tokens, show the scope carrying them in `scope`. Keycloak keeps every default scope when a
  refresh narrows.
- Realm key rings are parsed once per key set (`CachedKeys`), off the async workers.

## Encryption for clients (M22)

| Keycloak | Kikkuroku |
|----------|-------------|
| client attributes `id.token.encrypted.response.alg`, `.enc` | `OidcSettings::encryption.id_token` (`oidc.encryption.idToken {keyManagement, content}`) |
| `user.info.encrypted.response.alg`, `.enc` | `encryption.userinfo` |
| `use.jwks.url`, `jwks.url`, `use.jwks.string`, `jwks.string` shared with client authentication | `encryption.keys` (`jwksUri` or `jwks`); without them, the keys of `private_key_jwt` or `self_signed_tls_client_auth` |
| no key: a runtime exception (500) | `server_error` naming the missing key; the request's changes are rolled back, so an authorization code stays unused |

- **ID tokens** are signed, then encrypted (`cty: JWT`, OpenID Connect Core 10.2) at the token
  endpoint, also an ID token token exchange issues as `access_token`. Access and refresh tokens
  stay signed only.
- **User info** of an encrypting client is the JWE of its JSON claims, `application/jwt`; user
  info signing is not done yet.
- **Keys:** the first RSA key with `use: enc` that the algorithm may use, else the set's only key
  when it names no use; a remote set is fetched again when it has none. `content` defaults to
  OpenID Connect's `A128CBC-HS256`.
- **JWK Sets** leave out keys they do not understand (RFC 7517 section 5), so a client set
  holding `RSA-OAEP` or unknown keys still works for client authentication, which takes signing
  keys only.
- **Discovery:** `id_token_encryption_alg_values_supported`, `..._enc_values_supported`,
  `userinfo_encryption_alg_values_supported` and `..._enc_values_supported`.
- **Dynamic client registration** takes and returns these metadata
  (m17-registration-policies.md).
- **Compatibility API:** the Keycloak client attributes map to these settings
  (m23-keycloak-compat.md).

## Deferred

Authorization endpoint, PAR and logout come with the login flow (M7). Device grant, CIBA, token
exchange, DPoP, mTLS and CORS for browser clients come later (M7, M17, M18); introspection of
lightweight tokens is enriched since M18.

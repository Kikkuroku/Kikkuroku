# M18 — additional grants

## Token exchange (RFC 8693)

| Keycloak | keycloak-rs |
|----------|-------------|
| Standard token exchange (v2, 26.2+) | `TokenExchangeGrant` in the `TokenEndpoint` registry |
| Legacy token exchange (v1, fine-grained permissions) | not ported |

- **Subject token:** only internal exchange. The subject token is an access token of the same
  realm (`subject_token_type=urn:ietf:params:oauth:token-type:access_token`).
- **Requesting client:** it must be confidential, have the token exchange grant, and be in the
  subject token's `aud`, as in Keycloak's standard token exchange.
- **Delegated subject tokens:** subject tokens carrying `act` (impersonation) or `may_act`
  answer `invalid_request` (`DelegatedSubjectToken`), as Keycloak's standard exchange does.
  Delegation with `actor_token` is a separate item.

### Requested token type

| `requested_token_type` | Response |
|------------------------|----------|
| absent or `…:access_token` | an access token |
| `…:refresh_token` | access, refresh and (with `openid`) ID tokens bound to the client's session in the subject token's session |
| `…:id_token` | the ID token in `access_token`, `token_type: N_A` (RFC 8693 section 2.2.1), no refresh token |
| anything else | `invalid_request` (unsupported token type) |

- **Refresh tokens** need the client setting `exchanged_refresh_tokens: same_session` (Keycloak:
  `standard.token.exchange.enableRefreshRequestedTokenType=SAME_SESSION`) and the refresh token
  grant. Otherwise they are refused as unsupported.
- **Their session:** the subject token's session has to be an online one, and `offline_access`
  cannot be exchanged.
- **The client's session:** it is created in that session, or takes the exchange's scopes
  when it exists.
- **`issued_token_type`** names the requested type, as in Keycloak.

### Audience

- **Repetition:** `audience` may be repeated (RFC 8693 section 2.1). It is the only repeatable
  parameter.
- **Each value** names an enabled client of the realm; unknown or disabled clients answer
  `invalid_target`.
- **Available audiences only:** a requested audience has to be one the client's access token
  would have anyway, from its mappers and scopes. Others answer `invalid_target`, "requested
  audience not available: …" (`AudienceNotAvailable`; Keycloak answers `invalid_request`).
  Before, any enabled client could be added.
- **Restriction:** the token keeps only the requested audiences, and `resource_access` only
  their entries, as in Keycloak's `restrictRequestedAudience`. Refresh tokens remember the
  requested audiences (`requested_audience`), and refreshed access tokens keep to them.
- **Not ported:** Keycloak also drops client scopes whose role mappings only concern clients
  outside the requested audiences.

### Scopes and consent

- **Scopes:** the requesting client's default scopes plus requested optional ones. A scope the
  subject token does not carry is `invalid_scope` (narrowing only).
- **Consent:** a client that asks for consent needs the user's consent to every exchanged
  scope shown on consent screens. Otherwise the exchange answers `invalid_scope`, as Keycloak's
  `validateConsents` does.
- **Session:** access tokens keep the user session (`sid`) and never outlive it.

## JWT bearer grant (RFC 7523)

A confidential client presents a JWT that a trusted identity provider issued about one of its
users (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, `assertion`) and gets tokens
for the user linked to that subject.

| Keycloak | keycloak-rs |
|----------|-------------|
| `JWTAuthorizationGrantType`, feature `jwt-authorization-grant` | `JwtBearerGrant` in the `TokenEndpoint` registry, advertised in `grant_types_supported` |
| client attribute `oauth2.jwt.authorization.grant.enabled` | the grant type in `OidcSettings::grant_types`; confidential clients only |
| client attribute `oauth2.jwt.authorization.grant.idp` | `OidcSettings::assertion_providers` (admin: `oidc.assertionProviders`), provider aliases |
| provider config `jwtAuthorizationGrantEnabled` | `OidcProviderConfig::assertion_grants`: `AssertionGrants::Refused` (default) or `Accepted(AssertionGrantSettings)`; admin and documents: `config.assertionGrants`, `{"mode": "refused"}` or `{"mode": "accepted", …}` |
| `jwtAuthorizationGrantMaxAllowedAssertionExpiration` (300) | `max_lifetime` (`maxLifetimeSeconds`): 300 seconds by default, 1 to 3600 |
| `jwtAuthorizationGrantAssertionReuseAllowed` | `replay`: `refused` (default) or `allowed` |
| `jwtAuthorizationGrantAssertionSignatureAlg` | `signature_algorithm` (`signatureAlgorithm`); any asymmetric algorithm without it |
| `jwtAuthorizationGrantLimitAccessTokenExp` | `token_expiry`: `lifespan` (default) or `not_after_assertion` |
| `allowedClockSkew` of the OpenID Connect provider | the provider's `clock_skew` (`clockSkewSeconds`) |
| event `JWT_AUTHORIZATION_GRANT` | `EventKind::JwtAuthorizationGrant` (`jwt_authorization_grant`), counted per token request like the other grants |

### Checks

In this order; every failure answers `invalid_grant` with a description, like Keycloak, except
where noted.

- **Client:** public clients get `unauthorized_client`, and so do clients without the grant type.
- **Provider:** the one enabled OpenID Connect provider that accepts assertions and whose issuer
  is the assertion's `iss` (read before the signature is checked, only to find the keys). Like
  Keycloak, issuers are unique among enabled providers accepting assertions: the admin API
  refuses another one on `config.issuer` (`exists`). Should an import bring two, the grant
  refuses their assertions. The providers are listed per request; there is no issuer index.
- **Client and provider:** the client's `assertion_providers` name the provider.
- **Signature:** an asymmetric algorithm, the provider's `signature_algorithm` when set, and a
  key of the provider's JWK Set: the configured JWK Set URL or the discovered one. The keys come
  through the `ProviderKeys` port, which the broker's `OidcConnector` implements with its
  discovery cache and the server's JWK Set cache; a missing `kid` is fetched again once. Without
  brokering configured the server uses `NoProviderKeys`, and every assertion is refused.
- **Claims:** `iss`, a non-blank `sub`, `aud` and `exp` are required.
- **Audience:** exactly one value, the realm's issuer or its token endpoint. Keycloak accepts
  the same two values and refuses several audiences as well.
- **Times**, each with the provider's clock skew: `exp` not passed, `nbf` reached, `iat` not in
  the future and at most `max_lifetime` ago. Without `iat`, `exp` may be at most `max_lifetime`
  away.
- **Replay:** unless the provider allows replays, `jti` is required and exchanged once. The
  single-use entry `grant-assertion:{provider id}:{jti}` lasts until the assertion stops being
  accepted; a refused request rolls it back with its transaction.
- **User:** linked to `sub` at the provider (federated identity), enabled (`user disabled or
  deleted` otherwise) and without pending required actions.
- **Scopes and consent:** the client's default scopes and the requested optional ones. A client
  that asks for consent needs the user's consent to every granted scope shown on consent
  screens, like Keycloak's `verifyConsentStillAvailable`; otherwise `invalid_scope`.
- **Client policies:** the grant passes the token event of client policies, so grant type
  conditions apply. Keycloak's grant-specific contexts and their executors
  (`JWTClaimEnforcerExecutor`, `DownscopeAssertionGrantEnforcerExecutor`) are not ported.

### Tokens and session

- **Tokens:** an access token, and an ID token when `openid` is granted. No refresh token, like
  Keycloak.
- **Session:** Keycloak issues the tokens in a transient user session that is never stored.
  Here, tokens without a session stand for the client's service account at introspection,
  userinfo and the admin API. The grant therefore stores an online user session of its own,
  with the client's session in it: no browser binding, the provider and subject as its broker
  session, and it expires with the access token. The token's expiry is the client's or realm's
  access token lifespan, bounded by the realm's session limits and, with `not_after_assertion`,
  by the assertion's `exp`. The tokens carry its `sid`: introspection, userinfo, revocation and
  logout treat them like other user tokens, and the provider's back-channel logout of the
  subject ends them. The session shows among the user's sessions until it expires.

### Not ported

- The dedicated provider type `jwt-authorization-grant` (issuer and keys, no client): an
  OpenID Connect provider takes its place, hidden from the login page when it only vouches for
  assertions.
- Validating public keys configured on the provider (`publicKeySignatureVerifier`,
  `useJwksUrl=false`).
- Per-client audiences per provider (`oauth2.jwt.authorization.grant.audience`) and
  `allowClientIdAsAudience`.
- Identity assertion JWTs (`typ` `oauth-id-jag+jwt`, feature `identity-assertion-jwt`).
- The provider settings in the compatibility profile, which has no identity provider routes; its
  clients map `oauth2.jwt.authorization.grant.enabled` and `oauth2.jwt.authorization.grant.idp`.

## Device authorization grant (RFC 8628)

| Keycloak | keycloak-rs |
|----------|-------------|
| `/protocol/openid-connect/auth/device` | same path; public or confidential clients with the device grant |
| device verification page `/device` | `…/device`: asks for the user code, then runs the realm's browser flow for the device's client |
| `OAuth2DeviceCodeModel` in the single-use store | `PendingDevice` in single-use entries (device code stored hashed) |

- User codes have 8 characters from an alphabet without vowels and ambiguous characters,
  shown as `XXXX-XXXX`; case, spaces and the separator are ignored when typed.
- Approving a device is always confirmed on a consent page, even for clients without consent and
  with a single sign-on session, so a link carrying a user code cannot approve on its own
  (RFC 8628 section 5.4).
- The login approves the device instead of issuing a code: the device client gets its part of
  the user session, and the next poll returns access, refresh and (with `openid`) ID tokens once.
- Polling before approval answers `authorization_pending`; a denied device `access_denied`;
  an unknown, used or expired code `expired_token`. A pending device polling again within the
  realm's interval gets `slow_down`. Token requests roll back on errors, except
  `authorization_pending` and `slow_down`, which keep the recorded poll time.

## Impersonation

Keycloak's impersonation (admin endpoint `/users/{id}/impersonation` and token exchange with
`requested_subject`) is only the token exchange here:

- The client must allow it (`OidcSettings::impersonation: Enabled`, off by default) and be
  confidential; the subject token must be for the client and belong to a user session.
- The token's user needs `realm-management: impersonation` (part of `realm-admin`).
- `requested_subject` is a user id or username of an enabled user that is not a service account.
  Unknown, disabled and forbidden subjects all get `access_denied`, so the exchange tells nothing
  about which accounts exist; a client without the setting gets `unauthorized_client`.
- The exchange creates a session of the subject (`UserSession::impersonated_by` names the actor and
  their session) that expires with the actor's session; tokens of that session carry
  `act: {"sub": <actor id>}` (RFC 8693 section 4.1). An impersonation token cannot start another
  impersonation.
- A new impersonation ends the actor's previous one (`UserSession::impersonating`), and requesting
  oneself ends it and returns a token of the actor's own session.
- Only an access token is issued: impersonation refuses other requested token types.
- Tokens of an impersonation session are only valid while the actor's session exists and still
  names it (`impersonating`), so the actor's logout, a new impersonation or its end invalidate
  them at once, on every endpoint that checks tokens (userinfo, introspection, exchange, admin
  API).


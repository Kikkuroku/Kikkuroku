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

- **Repetition:** `audience` may be repeated (RFC 8693 section 2.1), like `resource` (see
  [Resource indicators](#resource-indicators-rfc-8707)).
- **With `resource`:** the exchanged token's `aud` is the requested audiences it would have
  plus the requested resources, which have to be allowed for the exchanging client.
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

## Resource indicators (RFC 8707)

| Keycloak 26.8 | keycloak-rs |
|---------------|-------------|
| Experimental feature `resource-indicators`, off by default; without it `resource` is ignored | always on; `resource` names resources the client is allowed to ask for, others answer `invalid_target` |
| One `resource` value: a repeated one is refused as a duplicated parameter, except in token exchange | `resource` may be repeated at the authorization, pushed authorization, device authorization and token endpoints, and be a JSON array in request objects |
| Valid: absolute URI without fragment and without query, with a path; URNs checked against RFC 8141 | absolute URI without fragment (RFC 8707 section 2), queries allowed, visible ASCII, at most 2048 characters (`ResourceIndicator`) |
| Allowed resources implicit: `urn:client:<client id>` picks that client among the token's audiences, else an equal audience (e.g. a custom audience of an audience mapper), else an audience client whose `resource_url` attribute is the resource | allowed resources explicit per client: `OidcSettings::allowed_resources` (admin API `oidc.allowedResources`), compared exactly as written; empty by default |
| `aud` becomes the one matched value (the client id for `urn:client:`) | `aud` is the requested resources as written, whatever the mappers give |
| `resource_access` and other claims unchanged | `resource_access` keeps only the clients named in `aud`, as for token exchange audiences: a resource keeps a client's roles only when it is that client's id |
| Checked at the authorization endpoint for its format only | refused at the authorization endpoint (redirected `invalid_target`) unless well-formed and allowed |

### Grants

- **Authorization code:** the code stores the authorization request's resources. The token
  request may name a subset of them for the access token; resources outside answer
  `invalid_target` ("resource outside the original grant", `ResourcesOutsideGrant`). Keycloak
  requires the token request's resource to equal the authorization request's.
- **Grants without resources** (no `resource` at the authorization) do not restrict the token
  requests: these may name any allowed resources. Keycloak refuses a `resource` at the token
  endpoint after an authorization without one.
- **Refresh tokens** remember the grant's resources (the `resources` claim, next to
  `requested_audience` of token exchange) and keep them across refreshes, so a refresh may
  narrow to other resources of the same grant (RFC 8707 section 2.2). Keycloak's refresh token
  carries the one resource, and a refresh has to repeat it.
- **Client credentials:** the requested resources, each allowed for the client.
- **Token exchange:** `resource` restricts the exchanged token together with `audience`;
  refresh tokens of exchanges remember both. Keycloak accepts a repeated `resource` in an
  exchange and ignores it.
- **Device authorization grant:** the device authorization request may name resources, which
  the device code keeps; the token request may narrow them as for codes. Keycloak only reads
  the token request's `resource`.
- **Withdrawn resources:** every token request checks the resources its access token keeps to
  against the client's current allowed resources, so a refresh token for a withdrawn resource
  answers `invalid_target` until a refresh names only allowed ones.
- **Malformed values** answer `invalid_target` ("resource must be an absolute URI without a
  fragment", `InvalidResource`); disallowed ones list the resources ("resource not allowed for
  the client: …", `ResourcesNotAllowed`). Keycloak describes both as "The requested resource is
  invalid, missing, unknown, or malformed."

### Requests

- **Pushed requests** are stored as a JSON record of their parameters, a repeatable parameter
  as an array, so every `resource` survives; so does the login restart cookie.
- **Request objects** may give `resource` as a string or an array of strings.
- **Discovery** advertises nothing: RFC 8707 defines no metadata.
- **Compatibility profile:** maps no attribute. Keycloak's `resource_url` names a resource
  server's own URL, not the resources another client may ask for.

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


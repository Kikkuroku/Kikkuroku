---
title: "M18 - additional grants"
sidebar:
  label: "M18 - Additional grants"
  order: 18
---

## Token exchange (RFC 8693)

| Keycloak | Kikkuroku |
|----------|-------------|
| Standard token exchange (v2, 26.2+) | `TokenExchangeGrant` in the `TokenEndpoint` registry |
| Legacy token exchange (v1, fine-grained permissions) | not ported |

- **Subject token:** only internal exchange. The subject token is an access token of the same
  realm (`subject_token_type=urn:ietf:params:oauth:token-type:access_token`).
- **Requesting client:** it must be confidential, have the token exchange grant, and be in the
  subject token's `aud`, as in Keycloak's standard token exchange.
- **Delegated subject tokens:** subject tokens carrying `act` (impersonation) or `may_act`
  answer `invalid_request` (`DelegatedSubjectToken`) without an `actor_token`, as Keycloak's
  standard exchange does. With one, the exchange is a delegation (below).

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
  subject token does not carry is `invalid_scope` (narrowing only). For a scope that is never
  written to `scope` claims (`include_in_token_scope` off) the claim says nothing, so an
  optional one has to be among the client scopes the subject token's client session holds
  (for a token without a session: the default scopes of its client); asked for otherwise, it
  is `invalid_scope` too. Default scopes of the requesting client of that kind come with
  every exchange, as its own tokens always carry them. The `uma-ticket` grant bounds the
  scopes of a requesting party token the same way.
- **Consent:** a client that asks for consent needs the user's consent to every exchanged
  scope shown on consent screens. Otherwise the exchange answers `invalid_scope`, as Keycloak's
  `validateConsents` does.
- **Session:** access tokens keep the user session (`sid`) and never outlive it.
- **Organizations:** exchanged tokens keep to the organizations the login behind the subject
  token chose (`docs/migration/m15-organizations.md`), also for the user an impersonation
  acts as. Keycloak has no such selection to carry.

## JWT bearer grant (RFC 7523)

A confidential client presents a JWT that a trusted identity provider issued about one of its
users (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, `assertion`) and gets tokens
for the user linked to that subject.

| Keycloak | Kikkuroku |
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
## Resource indicators (RFC 8707)

| Keycloak 26.8 | Kikkuroku |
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
- **Client credentials and JWT bearer grant:** the requested resources, each allowed for the
  client.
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
  as an array, so every `resource` survives. The login restart cookie is signed, not
  encrypted, so it carries the parameters the browser sent (a request object stays the
  object it was) and a login from a pushed request gets none: its `request_uri` works once,
  and what the client pushed never reaches the browser. Such a login whose session expired
  ends on the expiry page instead of starting over.
- **Request objects** may give `resource` as a string or an array of strings.
- **Discovery** advertises nothing: RFC 8707 defines no metadata.
- **Compatibility profile:** maps no attribute. Keycloak's `resource_url` names a resource
  server's own URL, not the resources another client may ask for.

## Device authorization grant (RFC 8628)

| Keycloak | Kikkuroku |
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

## Client-initiated backchannel authentication (CIBA), poll and ping modes

| Keycloak | Kikkuroku |
|----------|-------------|
| `BackchannelAuthenticationEndpoint`, `POST …/protocol/openid-connect/ext/ciba/auth` | same path; `ciba::start_authentication` (`kc-oidc`) |
| `BackchannelAuthenticationCallbackEndpoint`, `POST …/ext/ciba/auth/callback` | same path; `ciba::decide_authentication` |
| `AuthenticationChannelProvider` SPI | `AuthenticationChannel` port (`kc-oidc`); `NoAuthenticationChannel` by default |
| `HttpAuthenticationChannelProvider` (`httpAuthenticationChannelUri`) | `HttpAuthenticationChannel` (`kc-server`), configured by `[authentication_channel]` |
| `CIBALoginUserResolver` (default: `login_hint` as username or e-mail) | `login_hint` only, as username or e-mail |
| - | A user with required actions pending is not authenticated over the backchannel, which cannot run them: the request is refused like one for an unknown user, and an approval arriving after an action became pending starts no session. Actions the realm only triggers (`verify-email`, `verify-profile`) are not checked here. Impersonation by token exchange does not look at the target's pending actions |
| `CibaGrantType` (`urn:openid:params:grant-type:ciba`) | `CibaGrant` in `TokenEndpoint::standard()` |
| `CibaConfig` (realm attributes `cibaExpiresIn`, `cibaInterval`, `cibaBackchannelTokenDeliveryMode`) | `CibaPolicy` (`realm.oauth.ciba`, admin settings group `oauth`) |
| client attributes `ciba.backchannel.token.delivery.mode`, `ciba.backchannel.client.notification.endpoint` | `OidcSettings::ciba` (`ClientCiba`: `delivery_mode`, `notification_endpoint`; admin `oidc.ciba`) |
| `BackchannelAuthenticationCallbackEndpoint.sendClientNotificationRequest` | `ClientNotifier` port (`kc-oidc`), implemented by `HttpBackchannelNotifier` (`kc-server`) |
| `OAuth2DeviceCodeModel` and `OAuth2DeviceUserCodeModel` in the single-use store; `auth_req_id` an encrypted, signed JWT | `PendingAuthentication` in single-use entries under the hash of a random `auth_req_id`, and a link to it under the hash of the callback token |

### Backchannel authentication request

- **Client:** authenticated as at the token endpoint; client assertions may name the issuer,
  the token endpoint or this endpoint. It must be confidential and have the CIBA grant
  (`unauthorized_client` otherwise). Public clients cannot be given the CIBA grant at all, as
  Keycloak's grant is confidential-only.
- **Delivery mode:** the client's `ciba.delivery_mode`, else the realm's (as Keycloak's
  `CibaConfig.getBackchannelTokenDeliveryMode(client)`). In the ping mode the request must carry
  a `client_notification_token` and the client must have a notification endpoint; in the poll
  mode it must not carry one. Each breach is `invalid_request`. Keycloak finds a missing
  endpoint only when it tries to ping, after the user decided; here the request is refused up
  front. A client set to `ping` without an endpoint is refused by validation.
- **`client_notification_token`:** an RFC 6750 bearer token (`b64token` characters) of at most
  1024 characters, otherwise `invalid_request`. Keycloak checks only the length.
- **Scope:** required and must contain `openid` (`invalid_request`); scopes are granted as at
  the token endpoint (`invalid_scope` for unknown ones). Keycloak adds the client's scopes shown
  on consent screens to the scope it passes on; here the channel gets the granted scopes.
- **User:** `login_hint` names an enabled user, not a service account, by username, then by
  e-mail where the realm allows logging in with it. Anyone else is `unknown_user_id` (CIBA
  section 13; Keycloak: `invalid_request` "invalid_user"). Users locked by brute-force
  detection are not refused here (Keycloak refuses them).
- **One request per client and user:** while a request of the client waits for the user's
  decision, another one for the same user is refused with `access_denied` (CIBA section 13)
  and the authentication device is not called. The wait ends when the device reports a
  decision, when the request expires, or when it is withdrawn because the device could not
  be told. It is a single-use entry `ciba-pending:<client>:<user>` stored with the request,
  so it holds across instances. Keycloak sends every request on. Requests of other clients
  for the same user are not counted together.
- **Other hints:** `id_token_hint` and `login_hint_token` answer `invalid_request`; Keycloak's
  default resolver finds no user for them either.
- **`user_code`:** refused with `invalid_request`, as in Keycloak.
- **`binding_message`:** up to 50 ASCII letters, digits, spaces and `-._+/!?#`, not blank;
  otherwise `invalid_binding_message`. Keycloak allows no spaces.
- **`requested_expiry`:** positive seconds; it shortens the request below the realm's
  `expires_in`, never lengthens it, and `expires_in` in the response says so. Keycloak only
  writes it into the encrypted `auth_req_id` and answers the realm's `expires_in`.
- **`acr_values`:** passed on to the channel; tokens carry no `acr` from it, as for the
  device grant.
- **Not ported:** signed authentication requests (`request`), Keycloak's CIBA client policy
  executors, and passing unknown parameters on to the channel. Client policies apply to the
  token requests.
- **Response:** `auth_req_id` (256 random bits), `expires_in` and `interval` from the realm's
  `CibaPolicy`; `interval` is always present (Keycloak leaves out zero).
- **Order:** the request is committed first, then the channel is told, so a device answering at
  once finds it. A channel that refuses the request or cannot be reached gets it withdrawn, and
  the client gets 503 `temporarily_unavailable` (Keycloak: 503 `server_error`). Without
  `[authentication_channel]` every request ends so.

### Authentication channel

- **Port:** `AuthenticationChannel::request_authentication(&ChannelRequest) -> ChannelDelivery`
  (`Delivered`, `Refused`, `Unreachable`). The request names the callback URI, the callback
  token, the user (`login_hint`, the username, as Keycloak's resolver sends it), the client, the
  granted scope, whether the client asks for consent (`Consent`), the binding message, the
  requested ACR values and the time left.
- **Callback token:** Keycloak signs a JWT naming the request (`jti`, `azp`, `aud` = issuer,
  `exp`) and verifies it on the callback. Here it is an opaque random token (256 bits) whose
  hash names the request: usable once, until the request expires. It carries no issuer, so the
  channel is told the callback URI.
- **HTTP adapter:** `POST` of a JSON object with `login_hint`, `client_id`, `scope`,
  `is_consent_required`, `binding_message`, `acr_values`, `expires_in` and `callback_uri` (the
  first members as in Keycloak's `AuthenticationChannelRequest`), `Authorization: Bearer
  <callback token>`. Any 2xx answer delivers (Keycloak: only 201). No redirects are followed;
  only `https` URLs unless `allow_http` is set (development); tokens never reach the logs.
- **Configuration** (`[authentication_channel]`, `KC_AUTHENTICATION_CHANNEL__*`): `url`
  (required), `allow_http = false`, `timeout_secs = 5`. `OidcServices::for_config` builds the
  HTTP channel when the section is present; `OidcServices::default()` reaches no device.

### Callback

- `POST …/ext/ciba/auth/callback` with `Authorization: Bearer <callback token>` and a JSON body
  `{"status": "SUCCEED" | "UNAUTHORIZED" | "CANCELLED"}`. Other members are ignored (Keycloak
  keeps them as client session notes).
- A missing, unknown or used token, and one of an expired request or of a disabled client, is
  401 `invalid_token` (Keycloak: 403). An unknown status is 400 `invalid_request`.
- **Approval** starts an online user session of the user (bound to no browser, so it gives no
  single sign-on) with the client's part in it, holding the requested scopes. When the client
  asks for consent, the scopes shown on consent screens join the user's consent, as Keycloak
  grants consent for CIBA. Keycloak creates the session at the first token request after the
  approval; here it is created on approval, as for the device grant.
- **Refusal** (`UNAUTHORIZED`, `CANCELLED`) denies the request.
- **Events:** an approval records `login` with the client, the user and the new session; a
  refusal a failed `login` with `consent_denied` (`UNAUTHORIZED`) or `not_allowed`
  (`CANCELLED`), the errors Keycloak records.
- The answer is 200 without a body.

### Ping mode

- Once the decision is committed, a client in the ping mode is told (CIBA section 10.2):
  `POST` of `{"auth_req_id": …}` to its notification endpoint with `Authorization: Bearer
  <client_notification_token>`. The client then fetches the tokens (or the refusal) at the
  token endpoint as in the poll mode; polling stays allowed.
- **Port:** `ClientNotifier::ping(&Ping) -> BackchannelOutcome`; `NoClientNotifier` by
  default. The ping target (endpoint, token, `auth_req_id`) is stored with the request, as
  Keycloak keeps the `auth_req_id` only for ping mode requests.
- **HTTP adapter:** `HttpBackchannelNotifier`, shared with back-channel logout and configured
  by `[backchannel_logout]`: only `https` unless `allow_http`, only public addresses and
  `outbound.allowed_networks` ([m4-server.md](m4-server.md#outbound-destinations-m22)), no redirects, a timeout per
  attempt, retries with exponential backoff for unreachable clients and 5xx answers; 200 and
  204 deliver. Keycloak sends once.
- **Failures:** a ping that is not delivered is logged; the device's answer stays 200 (Keycloak
  answers the device `invalid_request` after the decision was already stored).

### Token requests

- `grant_type=urn:openid:params:grant-type:ciba` with `auth_req_id`.
- Pending: `authorization_pending`; polling again within the realm's CIBA interval:
  `slow_down`; refused: `access_denied`; unknown, used or expired: `expired_token` (Keycloak
  answers `invalid_grant` for unknown ones); another client's request: `invalid_grant`.
- Approved: access, refresh and ID tokens of the new session, once. As for the device grant,
  errors roll back except `authorization_pending` and `slow_down`, which keep the poll time, and
  token requests are counted, not stored as events (Keycloak: `AUTHREQID_TO_TOKEN`).

### Discovery

- `backchannel_authentication_endpoint`, `backchannel_token_delivery_modes_supported:
  ["poll", "ping"]`, `backchannel_user_code_parameter_supported: false`, and the CIBA grant
  type in `grant_types_supported`. Keycloak also lists the request signing algorithms.

### Client metadata

- **Admin API:** `oidc.ciba` with `deliveryMode` (`poll`, `ping`; absent: the realm's) and
  `notificationEndpoint`.
- **Dynamic registration:** `backchannel_token_delivery_mode` and
  `backchannel_client_notification_endpoint` (CIBA section 4); other modes are
  `invalid_client_metadata`.
- **Compatibility profile:** `oidc.ciba.grant.enabled` ↔ the CIBA grant,
  `ciba.backchannel.token.delivery.mode` and `ciba.backchannel.client.notification.endpoint` ↔
  `oidc.ciba` (an empty value clears it).

## Delegation

Keycloak 26.8's token exchange delegation (preview features `token-exchange-delegation` and
`parameterized-scopes`): a user consents at login to a delegate, and the delegate's token then
exchanges the user's token for one naming the delegate in `act` (RFC 8693 sections 4.1 and 4.4).

| Keycloak | Kikkuroku |
|----------|-------------|
| client scopes `delegation:user` (`user-delegation`) and `delegation:client` (`client-delegation`), optional realm defaults | the same names, `ScopeParameter::UserDelegation` / `ClientDelegation`, optional realm defaults |
| `DelegationScopeType.validateParameterWithUser`, `ClientDelegationScopeType` | `DelegateRequest::of` and `DelegateRequest::resolve` (`kc_oidc::delegation`), asked by the login's `DelegationChoice` question |
| FGAP v2 `delegate` / `delegate-members` | `UserAccess::Delegate`, `GroupAccess::DelegateMembers`, decided by `kc_core::may_delegate` |
| mappers `may_act sub`, `client may_act sub`, `client may_act client_id`, client delegation audience | the `may_act` claim and the delegate client's audience, set by the issuer from the client session |
| `TokenExchangeDelegationProvider` | `TokenExchangeGrant` with `actor_token` |

### Login

- **Asking:** `delegation:user:<username>` or `delegation:client:<client id>`, exactly one
  delegate per login. A scope's argument is everything after its name and `:`, so client ids
  may contain `:`. No delegate, several, or both scopes: `invalid_scope` (`InvalidDelegation`).
- **Client:** it must ask for consent (Keycloak's always-consent scopes); otherwise
  `invalid_scope` (`DelegationWithoutConsent`).
- **Delegate:** an enabled user other than the signing-in one that is no service account, or
  the enabled service account of an enabled client. The realm's admin permissions must grant
  the delegate `delegate` on the user (directly or through `delegate_members` on a group); for
  a service account the policies see its client. Anything else ends the login with
  `invalid_scope` (`DelegateRefused`), without saying why.
- **Consent:** the consent page lists the delegation scope with the delegate's name ("Let
  another user act for you: bob") at every login, and the consent is not stored, so a later
  login asks again. `prompt=none` with a delegation scope is `consent_required`.
- **Pinned:** the delegate is kept in the client session (notes `delegate`, `delegate-client`),
  so refreshed tokens name the same one.

### Tokens

- Access tokens issued while the delegation scope is granted carry `may_act: {"sub": <delegate
  id>}`, for a client delegate also `"client_id"`, and the client delegate's client joins `aud`
  so it can exchange the token. ID tokens and userinfo do not carry `may_act` (Keycloak's
  mappers put it there too).
- `may_act` and `act` are reserved claims: mappers cannot set them.

### Exchange

- `actor_token` with `actor_token_type=urn:ietf:params:oauth:token-type:access_token` (other
  types: `invalid_request`). The actor token must be active (`invalid_request`,
  `InvalidActorToken`) and issued to the requesting client or name it as audience
  (`access_denied`, `ActorTokenNotForClient`); a sender-constrained actor token must be the
  client's and come with its DPoP proof.
- The requesting client may also be the subject token's holder (its `client_id`), as in
  Keycloak; the standard exchange still needs it in `aud`.
- The subject token's `may_act` must name the actor token's user, and its `client_id`, if
  present, both the actor token's client and the requesting client; the actor is never the
  subject. Otherwise `invalid_request` (`ActorNotAllowed`).
- Only access tokens (`invalid_request` for other requested types), and not together with
  `requested_subject` (`DelegationWithImpersonation`).
- The token is the subject's, in the subject token's session (`sid`), with `act: {"sub":
  <delegate id>, "client_id"?}` as `may_act` said, and the actor token's own `act` nested in
  it. Keycloak issues it in a transient session.
- **Not ported:** Keycloak's `may_act.iss`, which it checks against the realm when present (no
  token here carries it), and the `reject-may-act` client policy executor.

## Impersonation

Keycloak impersonates through the admin endpoint `/users/{id}/impersonation`, which sets cookies
for the admin console, and through token exchange with `requested_subject`. Here an admin asks for
a link ([Impersonation links](#impersonation-links)), and applications use the token exchange:

- The client must allow it (`OidcSettings::impersonation: Enabled`, off by default) and be
  confidential; the subject token must be for the client and belong to a user session.
- The token's user needs `realm-management: impersonation` (part of `realm-admin`).
- `requested_subject` is a user id or username of an enabled user that is not a service account.
- The actor has to supervise every role the target holds (role supervision, m8-admin-api.md:
  direct mappings and those of the target's groups and their ancestors, without the default
  role), so impersonating never reaches roles the actor could not hand out. Keycloak lets any
  holder of `impersonation` act as anyone, administrators included; here a realm that wants that
  lets a role supervise the others.
- Unknown, disabled, unsupervised and forbidden subjects all get `access_denied`, so the exchange
  tells nothing about which accounts exist; a client without the setting gets
  `unauthorized_client`.
- The exchange creates a session of the subject (`UserSession::impersonated_by` names the actor and
  their session) that expires with the actor's session; tokens of that session carry
  `act: {"sub": <actor id>}` (RFC 8693 section 4.1). An impersonation token cannot start another
  impersonation.
- A new impersonation ends the actor's previous one (`UserSession::impersonating`), and requesting
  oneself ends it and returns a token of the actor's own session. Ending needs neither the
  `impersonation` role nor a supervised target, so an actor who lost the role can still stop.
- Only an access token is issued: impersonation refuses other requested token types.
- Tokens of an impersonation session are only valid while the actor's session exists and still
  names it (`impersonating`), so the actor's logout, a new impersonation or its end invalidate
  them at once, on every endpoint that checks tokens (userinfo, introspection, exchange, admin
  API).
- Session notes for session note mappers (`kc_oidc::vocabulary::impersonation_note`):
  - The impersonation session keeps Keycloak's `IMPERSONATOR_ID` and `IMPERSONATOR_USERNAME`.
  - While the actor impersonates, their session reads `impersonation.target`, the target's id.
    That note is never stored: it is derived when tokens are mapped, from the impersonation
    session the actor's session names, and only while that session lasts. A note stored at the
    start would outlive an impersonation session that expired or was deleted on its own; the
    impersonation session does not move with the actor's refreshes.

### Impersonation links

`POST /admin/v1/realms/{realm}/users/{user}/impersonation` (role `impersonation`) with
`{"client", "redirectUri"?}` answers `{"url", "expiresAt"}`: a single-use link of the realm that
works for a minute (`kc_oidc::impersonation::ImpersonationToken`, signed with the realm's HS512
key, opened at `login-actions/action-token`). Opened, it starts a browser session of the user the
caller acts in, and redirects to `redirectUri`, one of the client's redirect URIs, or to the
client's home URL. The client then signs in as usual and finds that session. Keycloak's endpoint
answers cookies instead, so it works only for a console on the server's own origin.

Who may ask:

- The client has to allow impersonation (`oidc.impersonation`), as for the token exchange, but
  need not be confidential: it exchanges nothing. The target is enabled and not a service account.
- The caller needs a session they signed in to themselves: service accounts and impersonators are
  refused. They may come from the realm, the tenant's admin realm or the system tenant's.
- A caller of the realm itself has to supervise every role the target holds, realm admins
  included. Roles are supervised within a realm, so a caller of another realm acts only as users
  who hold no role, unless they hold `realm-admin`, which hands out every role of the realm anyway.
  Whatever the target administers without a role (an organization, fine-grained permissions) the
  caller has to administer too.
- Refusals are 403 problems with a code: `error-unsupervised`, `error-superior`,
  `error-not-impersonable`, `error-impersonation-disabled`, `error-no-home-url`,
  `error-no-own-session`. The caller may know the user exists, unlike at the token endpoint.

What the session is:

- It ends the session the browser had in the realm, with its clients told, unless that is the
  session the caller acts from: ending it would end the impersonation. The browser then stops
  using it, but it goes on.
- It ends with the caller's session as it was when they asked for the link, and is never
  prolonged. It gets no offline access.
- It signs in only to clients that allow impersonation. What only the user may do asks for their
  own login: required actions, actions a client asks for (`kc_action`), consent, `max_age`,
  approving a device, joining an organization. A login of the user in that browser starts a
  session of its own.
- It is no login (`SessionOrigin::Grant`), so it never passes a step-up nor the account API's
  recent authentication.
- Tokens carry `act` with `sub` and `iss`, as the caller may have signed in to another realm.
  Those of the token exchange, always within one realm, carry `sub` alone.
- The caller acts as one user at a time: asking for a link ends the impersonation before it, by
  link or by exchange, even when the new link is never opened. Their session names the one they
  act in (`UserSession::impersonating`, `impersonating_in` when it is in another realm).

The impersonation goes on only while the caller's session lives and names it, and their account is
enabled. Within a tenant every use of the session checks that. A session of another tenant (an
operator's) is out of the transaction's reach, so only the token endpoint checks it, in a
transaction of its own (`AccountStatus::acts`): after an operator logs out no code or refresh
token works any more, and an access token lasts until it expires.

The admin API records an `action` on `users/{id}/impersonation` with the client, opening the link
the login event `impersonate` with `impersonator`, `impersonator_username`, `impersonator_tenant`
and `impersonator_realm`. Sessions in the admin API name who acts in them (`impersonatedBy`), and
ending them there ends the impersonation.

### Impersonation endpoint

With `impersonation.endpoint = true` (`KC_IMPERSONATION__ENDPOINT=true`, off by default) the
server also answers `POST /realms/{realm}/protocol/openid-connect/impersonate`. This is a token
exchange in another shape: `subject_token` (the actor's access token) and `target` (a user id or
username), plus whatever else the token endpoint takes (client authentication, `scope`,
`audience`, `resource`, a DPoP proof). `target` becomes `requested_subject`, `grant_type` and
`subject_token_type` are set, and the request is answered exactly like the token endpoint, with
the same checks, errors and events. Client assertions may name this endpoint, the token
endpoint or the issuer, and DPoP proofs this endpoint's URL. A request without `target` gets
`invalid_request`. Instances only serve it when configured, so all instances behind one
address should share the setting.

## Introspection of lightweight access tokens

Introspection responses of access tokens are rebuilt from the mappers targeting
`introspection`, so lightweight access tokens are complete there; see the introspection notes
in `m6-oidc.md`.


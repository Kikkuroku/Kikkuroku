# M18 — additional grants

## Token exchange (RFC 8693)

| Keycloak | keycloak-rs |
|----------|-------------|
| Standard token exchange (v2, 26.2+) | `TokenExchangeGrant` in the `TokenEndpoint` registry |
| Legacy token exchange (v1, fine-grained permissions) | not ported |

- Only internal exchange: the subject token is an access token of the same realm
  (`subject_token_type=urn:ietf:params:oauth:token-type:access_token`); the result is an
  access token (`issued_token_type` in the response). Refresh tokens and ID tokens are not
  issued by exchange yet.
- The requesting client must be confidential, have the token exchange grant, and be in the
  subject token's `aud` — as in Keycloak's standard token exchange.
- `audience` names one enabled client of the realm and is added to the new token's `aud`;
  unknown or disabled clients answer `invalid_target`. Repeated `audience` parameters are
  refused like every repeated parameter.
- Scopes are the requesting client's default scopes plus requested optional ones; a scope the
  subject token does not carry is `invalid_scope` (narrowing only).
- The new token keeps the user session (`sid`) and never outlives it.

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
- Only an access token is issued (no refresh token), as for every exchange.
- Tokens of an impersonation session are only valid while the actor's session exists and still
  names it (`impersonating`), so the actor's logout, a new impersonation or its end invalidate
  them at once, on every endpoint that checks tokens (userinfo, introspection, exchange, admin
  API).


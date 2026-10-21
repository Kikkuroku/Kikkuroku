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

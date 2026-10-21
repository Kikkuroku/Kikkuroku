# M7 — browser login (`kc-authn`, `kc-login`, `kc-theme`)

| Keycloak | keycloak-rs |
|----------|-------------|
| `RootAuthenticationSessionModel` + tabs | one `AuthenticationSession` per authorization request, bound to the browser by a cookie secret whose hash it stores |
| `AuthenticationProcessor`, `DefaultAuthenticationFlow` | `FlowEngine`: interprets the step tree with Keycloak's requirement semantics over an immutable session value |
| `Authenticator` / `ConditionalAuthenticator` SPI | `Authenticator` and `Condition` traits; `Registry` of providers by id; unknown ids are an error |
| `AuthenticationExecutionModel` statuses | `FlowProgress { statuses, current }` with `StepStatus` |
| `RequiredActionProvider` | `RequiredActionProvider` trait + `RequiredActions` registry, run between flow success and code issuance |
| `PasswordPolicy` providers | `kc_core::password_violations`: one pure check returning every violation |
| FreeMarker login theme | `PageRenderer` port; built-in minijinja theme with HTML auto-escaping and JSON message bundles (en, pl), overridden by the realm's `LocalizedTexts` |
| `KEYCLOAK_IDENTITY` cookie | `KC_IDENTITY`: an HS512 token (`typ` `identity+jwt`) naming the user session |
| `AUTH_SESSION_ID` cookie | `KC_BINDING`: a random secret; only its hash is stored |
| `LoginActionsService` | `POST …/login-actions/authenticate?session=…` |
| `AuthorizationEndpoint` | `GET/POST …/protocol/openid-connect/auth`, validated by a pure `kc_oidc::authorize::validate` |
| PAR endpoint | `POST …/protocol/openid-connect/ext/par/request`; `request_uri` is single-use and stored hashed |

## Semantics

- A level of a flow whose required steps were all skipped (e.g. a conditional sub-flow whose
  condition did not match) is not successful, as in Keycloak.
- A required step the user is not set up for (e.g. OTP without an OTP credential) adds the
  step's setup action (`configure-totp`) instead of failing.
- Unknown users and wrong passwords get the same page; unknown users still pay for one Argon2
  verification. A temporarily locked user sees the invalid-credentials message, not the lockout.
- Errors that concern the client or its redirect URI are shown to the user and never
  redirected; every other error goes back to the client with `iss` (RFC 9207).
- Only `response_type=code`; PKCE only `S256`; `plain` is refused; public clients and clients
  with `require_pkce` must send a challenge.
- `acr` is `1` when the user authenticated in the request and `0` when the single sign-on
  session was reused.
- Consent: clients with `consent_required` ask for every granted scope that is shown on consent
  screens and not consented to before (all of them with `prompt=consent`); denial answers
  `access_denied`, `prompt=none` answers `consent_required`.
- CSRF: cookies are `SameSite=Lax`, answers must come from the realm's origin, and answers are
  accepted only from the browser whose binding secret the session stores.
- CORS on token, userinfo and revocation is granted only to the client's web origins, never
  with wildcards.
- Login events (`Login`, failed logins with typed error codes) are stored with the request's
  transaction and sent to listeners after commit.

## Not ported

Implicit and hybrid flows, `response_type` other than `code`, `plain` PKCE, request objects
(`request` parameter), the scripts and Kerberos authenticators, cookie-based "remember me"
across browsers.

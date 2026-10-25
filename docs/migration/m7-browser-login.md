# M7 — browser login (`kc-authn`, `kc-login`, `kc-theme`)

| Keycloak | keycloak-rs |
|----------|-------------|
| `RootAuthenticationSessionModel` + tabs | one `AuthenticationSession` per authorization request, bound to the browser by a cookie secret whose hash it stores |
| `AuthenticationProcessor`, `DefaultAuthenticationFlow` | `FlowEngine`: interprets the step tree with Keycloak's requirement semantics over an immutable session value |
| `Authenticator` / `ConditionalAuthenticator` SPI | `Authenticator` and `Condition` traits; `Registry` of providers by id; unknown ids are an error |
| `AuthenticationExecutionModel` statuses | `FlowProgress { statuses, current }` with `StepStatus` |
| `RequiredActionProvider` | `RequiredActionProvider` trait + `RequiredActions` registry, run between flow success and code issuance |
| Application-initiated actions: `kc_action=ALIAS[:param]`, `initiatedActionSupport()`, `maxAuthAge` (5 minutes), `cancel-aia`, `kc_action_status` | `kc_action=alias[:parameter]` with our kebab-case aliases (`update-password`, `configure-totp`, …) in `AuthorizationRequest::action`; refused (`invalid_request`) when malformed or with `prompt=none`. The signed-in user goes through the action among the pending ones, if its provider says `initiated_by_applications` (every built-in one does) and the realm enables it, else the status is `error`. A single sign-on session authenticated more than five minutes ago (`ACTION_MAX_AUTH_AGE`) signs in again first. The action's pages offer to cancel (`cancel-aia`); a user who has the same action pending goes through it anyway. The code response carries `kc_action` and `kc_action_status` (`success`, `cancelled`, `error`), and the provider gets the parameter (`ActionContext::parameter`). Per-action `maxAuthAge` configuration is not ported |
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
- `acr` is the value of the level the login reached; in flows without levels it is `1` when
  the user authenticated in the request and `0` when the single sign-on session was reused
  (see [m7-step-up.md](m7-step-up.md)).
- Consent: clients with `consent_required` ask for every granted scope that is shown on consent
  screens and not consented to before (all of them with `prompt=consent`); denial answers
  `access_denied`, `prompt=none` answers `consent_required`.
- CSRF: cookies are `SameSite=Lax`, answers must come from the realm's origin, and answers are
  accepted only from the browser whose binding secret the session stores. An opaque `Origin`
  (`null`) is accepted only with `Sec-Fetch-Site: same-origin`.
- The default `Referrer-Policy` is `same-origin` (Keycloak: `no-referrer`): with `no-referrer`
  browsers send `Origin: null` on the login forms, and the realm's pages never leak a referrer to
  other sites either way.
- CORS on token, userinfo and revocation is granted only to the client's web origins, never
  with wildcards.
- Login events (`Login`, failed logins with typed error codes) are stored with the request's
  transaction and sent to listeners after commit.

## Headless login (not in Keycloak)

First-party apps can sign users in without a browser through a JSON API over the same login
service — same flows, brute-force protection, required actions and consent:

1. `POST …/protocol/openid-connect/headless/start` with the authorization request as a JSON
   object (`client_id`, `response_type=code`, `redirect_uri`, `scope`, PKCE `S256` mandatory).
   The answer carries a `session_token` and the first challenge.
2. `POST …/headless/continue` with `session`, `session_token` and the challenge's `fields`
   (e.g. `{"username": …, "password": …}`), until the status is `authorized` with a `code`.
3. Exchange the code at the token endpoint with the PKCE verifier, as in the browser flow.

Challenges are typed (`credentials`, `username`, `password`, `otp`, `update_password`,
`configure_totp`, `consent`, `terms`); steps that need a browser answer `browser_required`.
Clients opt in with `OidcSettings::headless_login` (off by default): the app sees the user's
credentials, so only first-party clients should enable it. The `session_token` replaces the
browser binding cookie; no single sign-on cookie is set.

## Not ported

Implicit and hybrid flows, `response_type` other than `code`, `plain` PKCE, request objects
(`request` parameter), the scripts and Kerberos authenticators, cookie-based "remember me"
across browsers.

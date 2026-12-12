---
title: "M7 - Authenticators and conditions (kc-authn)"
sidebar:
  label: "M7 - Authenticators and conditions"
  order: 7
---

How the built-in flow step providers relate to Keycloak's authenticators.

## Step configuration

| Keycloak | Kikkuroku |
|----------|-------------|
| `AuthenticatorConfigModel` (alias + `Map<String,String>`), read with `config.get(...)` wherever needed | the step's `StringMap`, parsed by the provider into a typed config (`StepConfig::parse`) at the start of every call |
| Missing or malformed values silently fall back (`Boolean.parseBoolean`, `null` checks, logged warnings) | a missing required entry or a malformed value is a `ConfigError` (`Missing`/`Invalid`, naming the key); the run fails with `AuthErrorKind::InvalidConfig` - a misconfigured step never fails open |

- Flags are exactly `true` or `false`; an unset flag takes the provider's default.
- Blank values count as unset.
- `conditional-credential` requires `credentials`; unknown credential kinds are invalid
  instead of being ignored. It looks at the credentials verified earlier in the flow, as
  Keycloak does (see [M13](m13-webauthn.md)); `none` is not a kind.
- Flows are checked before they are stored: besides unknown and misplaced providers,
  `Registry::check` reports `StepProblem::InvalidConfig` from each provider's `check_config`,
  the same `StepConfig::parse` the step runs with. The admin API refuses such a flow at
  `steps[…].config.<key>` (`required` for a missing entry, `malformed` for an unreadable one).
  Disabled steps are not checked. Keycloak stores any configuration and falls back at runtime.
- Steps still parse their configuration on every run: parsing is pure and cheap, and a stored
  flow cannot hold a configuration its steps fail on. Built-in flows pass the same check.

## OTP form

| Keycloak | Kikkuroku |
|----------|-------------|
| `auth-otp-form` (`OTPFormAuthenticator`): with several OTP credentials the page lists them by label, `selectedCredentialId` picks one, the default credential otherwise; only that credential is checked | `OtpForm`: `Page::Otp { credentials, selected, .. }` lists the user's OTP credentials (oldest first) when they have several; `selected_credential` names the one whose code is checked, else the oldest. A credential the user does not have is a wrong code. Credentials without a label are numbered by the theme. The headless `otp` challenge lists them too and adds `selected_credential` to its fields |

The code is checked against one credential only, never against each of them, so several
authenticators do not multiply the chance of a guessed code.

One-time codes are limited apart from the realm's brute-force protection (Keycloak has no
such limit and relies on the realm setting, off by default there and here): a user may give
5 wrong codes within 15 minutes (`MAX_WRONG_CODES`, `WRONG_CODE_WINDOW` in `kc-authn`), OTP
and recovery codes counted together. Each wrong code is an entry of the tenant's single-use
store that expires after the window, so the count is shared by every instance and is not
reset by a new login or by a right password. Over the limit the step refuses without checking
the code and shows what a wrong code shows; a right code does not clear the count. Steps
that realms install as components (e-mail codes and other short codes a user types) share the
count: a wrong answer of a known user takes one of the five, and over the limit the answer
does not reach the component and the login ends as a failed authentication.

Under the realm's brute-force protection a right password no longer clears a record that
holds second-factor failures: its failure count, temporary lockouts and wait stay until a
second factor succeeds or the policy's reset time passes (Keycloak clears them on every
successful first factor, which gave whoever knows the password a fresh set of guesses after
each lockout). New policies tolerate 5 second-factor failures
(`max_second_factor_failures`) before the user is locked for good, where Keycloak's default
is not to count them; policies already stored keep their value.

## Try another way

| Keycloak | Kikkuroku |
|----------|-------------|
| `tryAnotherWay` form parameter, `AUTHENTICATION_SELECTOR_SCREEN_DISPLAYED`, `select-authenticator.ftl`, `authenticationExecution` | a page whose step is an alternative, or lies in an alternative sub-flow, offers the other alternatives of the outermost such level (`Run::another_way`, a "Try another way" button posting `try_another_way`). The answer lists them (`Page::SelectAuthenticator`, session note `choosing-alternative`); answering with `authenticator={step}` records the choice in `FlowProgress::chosen`, and the chosen alternative runs first, from the start, before the others of its level |
| `AuthenticationSelectionResolver`: credential-backed executions and the rest, per highest useful flow | an alternative is offered by its own step, or by the first labelled step of its sub-flow, when the step's authenticator has a label (`Authenticator::label`: password, OTP, recovery code, security key, passkey) and the user can use it (`configured_for`). Steps without a label (cookie, identity provider redirector, access checks) are never offered |
| Choosing an execution that is not on the list → `AuthenticationFlowException` | the list shows again |

## Identity-first login

| Keycloak | Kikkuroku |
|----------|-------------|
| `auth-username-form` (`UsernameForm`) | `UsernameForm`: `Page::Username`, pre-filled with `login_hint`; skipped when an earlier step identified the user |
| `auth-password-form` (`PasswordForm`) | `PasswordForm`: `Page::Password`, showing the name the user gave |
| Unknown username → `invalidUsernameMessage` on the username page | the flow goes on to the password page: `Outcome::Identified { username, user: None }` records the name without a user, and the password form rejects every password for it after verifying a decoy hash, with the message a wrong password gets |
| `ATTEMPTED_USERNAME` authentication note | `attempted-username` session note, set by the engine for `Outcome::Identified` |
| Disabled user → `accountDisabledMessage` as soon as the username is known | reported only after the right password, by both password forms; locked-out users get the invalid-credentials message after the same Argon2 work, as do users without a password |
| Required `auth-password-form` for a user without a password → `CREDENTIAL_SETUP_REQUIRED` | the page is shown and every password is rejected, so users without a password cannot be told apart; `configured_for` still reports the missing password to `conditional-user-configured` |

Not ported: the username form's re-authentication through linked identity providers (brokering
is M14), passkey conditional UI on both forms (M13), `USERNAME_HIDDEN` and
`USER_SET_BEFORE_USERNAME_PASSWORD_AUTH` (the engine knows whether a user is identified),
remember-me (HTTP layer).

## Conditions

| Keycloak | Kikkuroku |
|----------|-------------|
| `conditional-user-configured` | `UserConfigured`: the user is set up for every other required authenticator of the sub-flow, else, when none is required, for one of its alternatives; a sub-flow with neither matches. Conditions and sub-flows do not count, as in Keycloak |
| `conditional-user-role` (`condUserRole`, `negate`) | `UserRole`: `role`, `negate`. `name` is a realm role; a name with dots is tried as `client.role` at each dot from the left, and the first existing client decides (as `KeycloakModelUtils.getRoleFromString`), else it is the realm role. The user's effective roles count: direct, through groups, composites and the realm's default role |
| `conditional-user-attribute` (`attribute_name`, `attribute_expected_value`, `regex`, `not`, `include_group_attributes`) | `UserAttribute`: `attribute`, `expected_value`, `regex`, `negate`. `username`, `email`, `firstName` and `lastName` are read from the user's fields. With `regex` the whole value has to match; a pattern that does not compile is an invalid configuration |
| - | `OrganizationAttribute` (`conditional-organization-attribute`): the same configuration on an organization's attributes. Before the user is known it looks at the organization the login is for (the one identity-first login found, else the one the request names). Once the user is known it looks at the user's organizations, narrowed to the one the login is for only when the user is a member of it: the name a browser typed never replaces the organizations of the user who then signs in. It matches when one of them holds the value (with `negate`, when one does not). Only enabled organizations count; nothing matches while the realm has organizations off |
| `conditional-client-scope` (`client_scope`, `negate`) | `ClientScopeRequested`: `client_scope`, `negate`. Requested means one of the client's default scopes, or an optional one named in the request's `scope` |
| `conditional-sub-flow-executed` (`flow_to_check` alias, `check_result`) | `SubFlowExecuted`: `sub_flow` names a sub-flow anywhere in the running flow, `check_result` is `executed` (default) or `not-executed`; executed means the sub-flow succeeded in this session |
| A role or client scope that does not exist → logged, `false` even with `negate` | it is a role nobody has, a scope nobody requests; `negate` applies, so a typo in a "deny unless" sub-flow denies |
| No user: `UNKNOWN_USER` error (attribute), `false` (role) | `false` for every user-based condition, `negate` included |

`conditional-level-of-authentication` (`LevelOfAuthentication`) is described with step-up
authentication in [m7-step-up.md](m7-step-up.md).

Not ported yet: `include_group_attributes` (attributes inherited from groups).

## Allow and deny access

| Keycloak | Kikkuroku |
|----------|-------------|
| `allow-access-authenticator` | `AllowAccess`: always succeeds without identifying anyone |
| `deny-access-authenticator` (`denyErrorMessage`: a message key or literal text, default `access-denied`) | `DenyAccess`: fails the flow with `Failure::AccessDenied`; `error_message` is a `MessageKey` (realm localization texts give it a text), `Failure::message_key` yields it or `access-denied` |
| `ACCESS_DENIED` flow error with a 401 error page | `FlowResult::Failed(Failure::AccessDenied(_))`; the HTTP layer renders the error page |

Keycloak limits both to `REQUIRED`/`DISABLED`; the engine does not restrict requirements (flow
validation belongs to the admin API, M8).

## User session limits

| Keycloak | Kikkuroku |
|----------|-------------|
| `user-session-limits` (`userRealmLimit`, `userClientLimit`, `behavior`: `Deny new session` / `Terminate oldest session`, `errorMessage`) | `UserSessionLimits` (`user-session-limits`): `user_realm_limit`, `user_client_limit` (none or `0`: no limit), `behavior` `deny-new-session` (default) or `terminate-oldest-session`, `error_message` (a message key, default `sessionLimitExceeded`) |
| Counts the user's sessions, and those the client takes part in, from the session cache | `UserSessionRepository::count` with a `SessionQuery` (user, client, online); live online sessions only. The step first guards the user's sessions (`GuardKey::UserSessions`), so concurrent logins of the user count in turn: the second fails with a retryable conflict (503, `Retry-After`) and its retry sees the first's session. That holds for a login that ends in the request that counted; one that shows a required action or consent page first opens its session later |
| A login that reuses the browser's session opens none; one already in the client's session opens no client session | The same: the realm limit applies when the browser has no session of the user, the client limit when that session lacks the client |
| Denied logins fail with the message | `Failure::AccessDenied(Some(key))`, the error page shows its text |
| Terminating logs out the oldest sessions with back-channel logouts; for the realm limit it ends the client's oldest sessions first | `Outcome::Ending`: the oldest sessions the exceeded limit counts end (for the realm limit, whichever client they had), so that the new one fits; the login ends them with `log_out_session` and the server sends their clients' logout tokens after the commit (`Login::logged_out`) |

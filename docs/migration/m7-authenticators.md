# M7 — Authenticators and conditions (`kc-authn`)

How the built-in flow step providers relate to Keycloak's authenticators.

## Step configuration

| Keycloak | keycloak-rs |
|----------|-------------|
| `AuthenticatorConfigModel` (alias + `Map<String,String>`), read with `config.get(...)` wherever needed | the step's `StringMap`, parsed by the provider into a typed config (`StepConfig::parse`) at the start of every call |
| Missing or malformed values silently fall back (`Boolean.parseBoolean`, `null` checks, logged warnings) | a missing required entry or a malformed value is a `ConfigError` (`Missing`/`Invalid`, naming the key); the run fails with `AuthErrorKind::InvalidConfig` — a misconfigured step never fails open |

- Flags are exactly `true` or `false`; an unset flag takes the provider's default.
- Blank values count as unset.
- `conditional-credential` requires `credentials`; unknown credential kinds are invalid
  instead of being ignored.
- Validating configurations when a flow is saved is left to the admin API (M8), which can call
  the same `parse` functions.

## Identity-first login

| Keycloak | keycloak-rs |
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

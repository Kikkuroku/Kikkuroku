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

# M1 — realm bootstrap (`kc-core`)

Keycloak's `RealmManager.createRealm` mutates a fresh realm step by step (default roles,
clients, client scopes, flows, required actions, keys). Here `RealmBlueprint::new(realm)` is a
pure function returning every built-in entity with ids derived from the realm id;
`create_realm(tx, blueprint)` persists it and `provision_tenant` creates a tenant with its
first realm (compensating by deleting the tenant if the realm cannot be created).

## Contents

| Kind | Built-ins |
|------|-----------|
| Roles | `offline_access`, `default-roles-<realm>` (composite of `offline_access`) |
| Default client scopes | `basic`, `profile`, `email`, `roles`, `web-origins`, `acr` |
| Optional client scopes | `address`, `phone`, `offline_access` (maps the role), `organization` |
| Flows | `browser`, `registration`, `reset-credentials`, `clients` |
| Required actions | `terms-and-conditions` (off), `update-profile`, `verify-email`, `configure-totp`, `update-password`, `delete-account` (off), `update-email` (off), `webauthn-register`, `webauthn-register-passwordless`, `verify-profile`, `delete-credential`, `idp-link`, `configure-recovery-codes`, `update-locale` |

## Differences to Keycloak

- No built-in clients (`account`, `account-console`, `admin-cli`, `broker`, `realm-management`,
  `security-admin-console`): consoles are out of scope, `admin-cli` relied on the password
  grant, `broker` and `realm-management` come back with brokering (M10) and admin authorization
  (M8).
- No `direct grant`, `docker auth` or `first broker login` flows (the latter returns in M10).
- Browser flow without Kerberos; the 2FA sub-flow skips second factors after a passkey login
  (`conditional-credential`), as in Keycloak with passkeys enabled.
- `clients` flow: `client-secret` and `client-jwt` only.
- Required action aliases are kebab-case (`verify-email`, not `VERIFY_EMAIL`).
- Keys are not created yet (M3).

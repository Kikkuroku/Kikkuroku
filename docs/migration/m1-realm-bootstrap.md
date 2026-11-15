---
title: "M1 - realm bootstrap (kc-core)"
sidebar:
  label: "M1 - Realm bootstrap"
  order: 1
---

Keycloak's `RealmManager.createRealm` mutates a fresh realm step by step (default roles,
clients, client scopes, flows, required actions, keys). Here `RealmBlueprint::new(realm)` is a
pure function returning every built-in entity with ids derived from the realm id
(`RealmBlueprint::administering(realm, administration)` for admin realms, which add the
roles of the realms or tenants they administer); `create_realm(tx, blueprint)` persists it and
`provision` creates a tenant with its first realm and optionally its first administrator
(compensating by deleting the tenant if the realm cannot be created; `provision_tenant` is the
short form for a plain first realm).

## Contents

| Kind | Built-ins |
|------|-----------|
| Roles | `offline_access`, `default-roles-<realm>` (composite of `offline_access` and the `account` client's `view-profile` and `manage-account`) |
| Clients | `account` (no grant types; holds `view-profile` and `manage-account`, which every user gets through the default roles, and `delete-account`, see [m12-account-api.md](m12-account-api.md)), `admin-cli` (public, device grant only, with the `admin-api` scope) and `realm-management` (no grant types; holds the admin roles `view-realm`, `manage-realm`, `view-clients`, `manage-clients`, `view-users`, `manage-users`, `view-events`, `manage-events`, `impersonation`, `query-users`, `query-groups`, `query-clients`, `query-realms`, in admin realms `view-realms`/`manage-realms` and in the system tenant's also `view-tenants`/`manage-tenants`, and the composite `realm-admin`, see [m8-admin-api.md](m8-admin-api.md)) |
| Default client scopes | `basic`, `profile`, `email`, `roles`, `web-origins`, `acr` |
| Optional client scopes | `address`, `phone`, `offline_access` (maps the role), `organization` |
| Other client scopes | `admin-api` (the admin API's audience; only clients bound to it get it) |
| Flows | `browser`, `registration`, `reset-credentials`, `clients` |
| Required actions | `terms-and-conditions` (off), `update-profile`, `verify-email`, `configure-totp`, `update-password`, `delete-account` (off), `update-email` (off), `webauthn-register`, `webauthn-register-passwordless`, `verify-profile`, `delete-credential`, `idp-link`, `configure-recovery-codes`, `update-locale` |

## Differences to Keycloak

- `realm-management` is a pure role container: it has no grant types, so it cannot obtain tokens
  (Keycloak: bearer-only).
- `admin-cli` is public and has only the device grant (Keycloak: password grant): administrators
  sign in from a terminal through their browser.
- No `account`, `account-console`, `broker` or `security-admin-console`: consoles are out of
  scope, `broker` comes back with brokering (M14).
- No `direct grant` or `docker auth` flows; `first broker login` came back with brokering (M14,
  m14-brokering.md).
- Browser flow without Kerberos; the 2FA sub-flow skips second factors after a passkey login
  (`conditional-credential`), as in Keycloak with passkeys enabled.
- `clients` flow: `client-secret` and `client-jwt` only.
- Required action aliases are kebab-case (`verify-email`, not `VERIFY_EMAIL`).
- Keys are not created yet (M3).

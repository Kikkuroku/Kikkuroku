---
title: "Migration notes"
slug: migration
sidebar:
  label: Overview
  order: 0
---

How keycloak-rs relates to Keycloak (reference: `26.8.2`, commit `e514445f`), stage by stage.
Code stays free of these explanations; this is where they live.

| Stage | Document |
|-------|----------|
| M1 — domain model | [m1-domain-model.md](m1-domain-model.md) |
| M1 — storage contract | [m1-storage.md](m1-storage.md) |
| M1 — realm bootstrap | [m1-realm-bootstrap.md](m1-realm-bootstrap.md) |
| M2 — PostgreSQL | [m2-postgres.md](m2-postgres.md) |
| M2 — cache | [m2-cache.md](m2-cache.md) |
| M3 — crypto & keys | [m3-crypto.md](m3-crypto.md) |
| M4 — server | [m4-server.md](m4-server.md) |
| M5 — sessions, state & events | [m5-sessions-events.md](m5-sessions-events.md) |
| M6 — OAuth 2.1 / OpenID Connect | [m6-oidc.md](m6-oidc.md) |
| M7 — browser login | [m7-browser-login.md](m7-browser-login.md) |
| M7 — authenticators and conditions | [m7-authenticators.md](m7-authenticators.md) |
| M7 — logout | [m7-logout.md](m7-logout.md) |
| M7 — user profile validation | [m7-user-profile.md](m7-user-profile.md) |
| M7 — step-up and levels of authentication | [m7-step-up.md](m7-step-up.md) |
| M8 — admin API | [m8-admin-api.md](m8-admin-api.md) |
| M9 — export and import | [m9-export-import.md](m9-export-import.md) |
| M10 — observability & operations | [m10-observability.md](m10-observability.md) |
| M11 — e-mail, action tokens, verification, credential reset, registration | [m11-email.md](m11-email.md) |
| M12 — account API | [m12-account-api.md](m12-account-api.md) |
| M13 — WebAuthn, passkeys and recovery codes | [m13-webauthn.md](m13-webauthn.md) |
| M14 — identity brokering | [m14-brokering.md](m14-brokering.md) |
| M15 — organizations | [m15-organizations.md](m15-organizations.md) |
| M16 — user profile & LDAP federation | [m16-user-profile-ldap.md](m16-user-profile-ldap.md) |
| M17 — client registration, client policies & FAPI 2.0 | [m17-registration-policies.md](m17-registration-policies.md) |
| M18 — additional grants | [m18-grants.md](m18-grants.md) |
| M19 — SAML 2.0 | [m19-saml.md](m19-saml.md) |
| M20 — Authorization Services | [m20-authorization.md](m20-authorization.md) |
| M23 — Keycloak compatibility profile | [m23-keycloak-compat.md](m23-keycloak-compat.md) |
| M24 — extensions as WebAssembly components | [m24-wasm-extensions.md](m24-wasm-extensions.md) |

Ground rules for every stage:

- **No backward compatibility.** We keep Keycloak's concepts (realm, client, scope, role, group,
  user, flow, ...) and their behaviour, not its wire formats, string ids or legacy features.
- **Tenant first.** Every entity carries `tenant_id`; storage access is bound to one tenant.
- **Types over flags.** Enums replace interdependent booleans, `Option` replaces `0`/`""`
  sentinels, validated newtypes replace raw strings.
- **Values, not adapters.** Entities are immutable-by-convention values; changes produce new
  values (`with_*`, struct update syntax) that are saved through a repository.

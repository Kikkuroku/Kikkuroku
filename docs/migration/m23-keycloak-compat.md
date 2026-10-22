# M23 — Keycloak compatibility profile (`kc-admin-compat`)

Opt-in pieces that let applications built against Keycloak run unchanged. The core and the
native APIs stay as they are; everything here sits at the edges.

## Admin REST API

The `keycloak-compat` feature of `kc-server` (off by default) serves Keycloak's admin paths
(`/admin/realms/{realm}/…`, below the tenant prefix in path mode) next to the native API. Each
route translates the request into calls of the native admin API in the same process, with the
caller's `Authorization` and `Host` headers, and translates the answers back. Authorization,
validation, admin events and transactions are therefore the native ones.

Keycloak semantics reproduced:

- Representations in Keycloak's shape; unknown members (e.g. `access`) are ignored.
- `POST` answers `201 Created` with a `Location` header and no body.
- Listings are bare arrays; `first`/`max` are applied on top of native paging, so
  `max=2147483647` returns everything. Without `max`, user queries return 100 rows, as in Keycloak.
- `PUT` is a partial update: members left out keep their values, an empty string clears a text
  member, `attributes` replaces every attribute.
- Field errors answer `{"error": key, "error_description": key}` with the message key
  (`invalidPasswordMinLengthMessage`, …); other errors `{"errorMessage": detail}`; statuses are
  the native ones.

| Keycloak | Native calls |
|----------|--------------|
| `GET /users` (`search`, `username`, `email`, `firstName`, `lastName`, `exact`, `enabled`, `emailVerified`, `q`, `first`, `max`) | `GET /users`, page by page |
| `GET /users/count` | `GET /users/count`; answers a bare number |
| `GET/PUT/DELETE /users/{id}` | `GET/PUT/DELETE /users/{id}`; `PUT` merges onto a `GET` |
| `POST /users` with `credentials` and `groups` (paths) | `POST /users`, `PUT /users/{id}/password`, `GET /group-by-path/…`, `PUT /users/{id}/groups/{id}`; the user is deleted again when a later step fails |
| `PUT /users/{id}/reset-password` | `PUT /users/{id}/password` |
| `GET /users/{id}/credentials` | `GET /users/{id}/credentials` (types `password`, `otp`, `webauthn`, `webauthn-passwordless`, `recovery-authn-codes`) |
| `GET /users/{id}/groups`, `PUT/DELETE /users/{id}/groups/{group}` | same native paths |
| `GET/POST /groups`, `GET/DELETE /groups/{id}`, `GET/POST /groups/{id}/children`, `GET /groups/{id}/members`, `GET /group-by-path/{path}` | native groups; `subGroupCount` on single groups |
| `/roles/{name}…` and `/clients/{id}/roles/{name}…`: list, create, read, partial `PUT`, delete, `composites` (`GET`, `POST`/`DELETE` with a list), `composites/realm`, `composites/clients/{id}`, `users` | roles are found by name (native `search`), then addressed by id; composites change one native call per role |
| `GET /users/{id}/role-mappings` (`realmMappings`, `clientMappings` by `clientId`), `…/realm`, `…/clients/{id}`, `…/composite`, `POST`/`DELETE` with a list | native direct and effective mappings; roles in bodies by `id`, else by `name` (and `containerId`) |

Not supported: credentials given only as hashes (`secretData`/`credentialData`) in `POST /users`
answer 400; use the import with `keycloak_pbkdf2_hash` instead. `serviceAccountClientId` is not
filled in.

Realm roles report the realm name as `containerId`. Clients, admin events and the user profile
follow in the next step of the roadmap item.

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
| `POST /users` with `credentials` and `groups` (paths) | `POST /users`, `PUT /users/{id}/password` (a `value`) or `PUT /users/{id}/password-hash` (`secretData`/`credentialData` as Keycloak exports them), `GET /group-by-path/…`, `PUT /users/{id}/groups/{id}`; the user is deleted again when a later step fails |
| `PUT /users/{id}/reset-password` | `PUT /users/{id}/password`, or `…/password-hash` for an exported credential |
| `GET /users/{id}/credentials` | `GET /users/{id}/credentials` (types `password`, `otp`, `webauthn`, `webauthn-passwordless`, `recovery-authn-codes`) |
| `GET /users/{id}/groups`, `PUT/DELETE /users/{id}/groups/{group}` | same native paths |
| `GET/POST /groups`, `GET/DELETE /groups/{id}`, `GET/POST /groups/{id}/children`, `GET /groups/{id}/members`, `GET /group-by-path/{path}` | native groups; `subGroupCount` on single groups |
| `/roles/{name}…` and `/clients/{id}/roles/{name}…`: list, create, read, partial `PUT`, delete, `composites` (`GET`, `POST`/`DELETE` with a list), `composites/realm`, `composites/clients/{id}`, `users` | roles are found by name (native `search`), then addressed by id; composites change one native call per role |
| `GET /users/{id}/role-mappings` (`realmMappings`, `clientMappings` by `clientId`), `…/realm`, `…/clients/{id}`, `…/composite`, `POST`/`DELETE` with a list | native direct and effective mappings; roles in bodies by `id`, else by `name` (and `containerId`) |

Exported password credentials move in as hashes: `pbkdf2-sha256`, `pbkdf2-sha512` and `argon2`
(every variant and version; `hashLength` follows from the value) become PHC strings through
`kc_crypto::KeycloakPassword`; anything else (plain `pbkdf2`, unknown parameters) answers 400
and creates no user. `serviceAccountClientId` is not filled in.

| `GET/POST /clients` (`clientId` exact), `GET/PUT/DELETE /clients/{id}` | native clients as JSON: `publicClient` ↔ `authentication`, a written `secret` ↔ `authentication.secret` (at least 32 characters, never read back), `standardFlowEnabled`/`serviceAccountsEnabled` and the `oauth2.device.authorization.grant.enabled`/`standard.token.exchange.enabled` attributes ↔ grant types, `access.token.lifespan` and `post.logout.redirect.uris` (`+`, `##`-separated) ↔ OIDC settings, client scopes by name ↔ bindings by id; `PUT` merges onto a `GET` |
| `POST /clients/{id}/client-secret` | `POST /clients/{id}/secret`: a fresh secret, `{"type": "secret", "value"}` |
| `GET /clients/{id}/service-account-user` | same |
| `GET /admin/realms/{realm}` | `GET` of the realm: `id`, `realm`, `displayName`, `enabled` |
| `GET /admin/realms`, `DELETE /admin/realms/{realm}` | the tenant's `GET /realms` and `DELETE /realms/{realm}` |
| `POST /admin/realms` (a realm export) | the import below |
| `GET/PUT /users/profile` (`UPConfig`) | `GET/PUT /settings/user-profile`: validators as Keycloak's name→config map ↔ typed native validations (unknown validators become `custom`), `selector.scopes` ↔ `selector`, `unmanagedAttributePolicy` (absent: disabled), annotations as strings |
| `GET /users/{id}?userProfileMetadata=true` | `GET /users/{id}/profile`: `userProfileMetadata.attributes` with `required` and `readOnly` |
| `GET /admin-events` (`operationTypes`, `resourceTypes`, `authUser`, `dateFrom`, `dateTo` as `yyyy-MM-dd` or epoch milliseconds, `first`, `max`) | `GET /admin-events`; types upper case, `time` in milliseconds, `authDetails` from the actor |

Realm roles report the realm name as `containerId`. `GET /clients/{id}/client-secret` answers
`501`: secrets are stored hashed, so only a regenerated one can be read (once). The password grant
(`directAccessGrantsEnabled`) is not supported: it is accepted and reported as `false`. Only the
first of several `operationTypes`/`resourceTypes` filters is applied. `userProfileMetadata` lists
no groups and no validators.

## Realm import

`POST /admin/realms` takes a Keycloak realm export (`RealmRepresentation`) and replays it as
native calls, in this order:

1. The realm: `realm`, `displayName`, `enabled`, `sslRequired` (`all`, anything else is
   `external`), `organizationsEnabled`.
2. Client scopes the realm lacks, OpenID Connect only (`include.in.token.scope`,
   `display.on.consent.screen`, `consent.screen.text`).
3. Realm roles the realm lacks (description, attributes).
4. Clients the realm lacks, as `POST /clients` takes them, written secrets included. `account`,
   `account-console`, `broker` and `security-admin-console` have no counterpart and are left
   out with their roles; references to their roles are dropped.
5. Client roles of the imported clients, then the composites of realm and client roles.
6. Groups with their subgroups, attributes and role mappings.
7. Users as `POST /users` creates them (exported password hashes included), then their role
   mappings; a user with `serviceAccountClientId` stands for that client's service account and
   only gets its role mappings.

Roles a reference names must exist after these steps, else the import answers with the error of
the failing call. When any step fails, the realm is deleted again, so an import either completes
or leaves nothing behind.

Not imported yet: realm settings (token lifespans, sessions, login switches, password policy,
brute force, events), protocol mappers of clients and client scopes, scope mappings, identity
providers, user federation, flows, the user profile component, organizations, and the
`realm-management` roles Keycloak has but keycloak-rs does not (`create-client`,
`view-identity-providers`, `manage-identity-providers`, `view-authorization`,
`manage-authorization`): mappings to them fail the import.


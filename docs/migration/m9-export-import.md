# M9 — Export / import (`kc_admin_api::transfer`)

Keycloak moves realms as its `RealmRepresentation` JSON (`kc.sh export|import`, the admin
console's partial import, `POST /admin/realms`), whose entities refer to each other by internal
ids and by names mixed. keycloak-rs uses its own versioned *realm document* built on the admin
API's representations, in which entities refer to each other by natural keys only.

| Keycloak | keycloak-rs |
|----------|-------------|
| `RealmRepresentation` with ids, `clientRoles`/`realmRoles` lists, `composites`, `protocolMappers` with string `config` | `RealmDocument` (`version: 1`): `realm`, `clientScopes`, `roles`, `clients` (with their `roles`, `protocolMappers`, `scopeMappings`, `serviceAccountRoles`), `groups` (with `subGroups`), `users` |
| References by id (`id`, `containerId`) or by name, depending on the member | references by natural key only: scope names, `clientId`s, role names (`{"realm": [...], "clients": {"<clientId>": [...]}}`, or `{"client"?, "name"}` in mappers), group paths, usernames |
| Service accounts as users with `serviceAccountClientId` | `clients[].serviceAccountRoles`; the account itself follows from the client credentials grant |
| `POST /admin/realms` with a full representation | `POST /admin/v1/realm-imports` (`ManageRealms` on the tenant), see below |
| `POST /admin/realms/{realm}/partialImport` with `ifResourceExists: FAIL / SKIP / OVERWRITE` | `?strategy=fail` (default) or `skip`; overwriting is not done yet |
| Imported ids kept from the export | ids derived from the realm and the natural key (UUID v5), so an import is repeatable |

## Importing a realm

`POST /admin/v1/realm-imports` creates the realm from the blueprint with fresh keys and fills it
with the document in the same transaction, so a failing import leaves nothing behind.
`?dryRun=true` plans everything against the new realm and keeps nothing. The answer lists what
was (or would be) created and skipped: `{"realm", "dryRun", "created": [...], "skipped":
[...]}` with entries such as `{"kind": "role", "client": "web", "name": "editor"}`.

1. `Snapshot::load` reads what the document can refer to or collide with: client scopes, clients,
   roles, group paths, the users it names and the enabled required actions.
2. `plan(document, snapshot, strategy, now)` is pure. It selects the new entities, derives their
   ids, resolves every reference against the realm's and the new entities, and builds each
   entity through the admin API representation's `apply`, so imports validate like the admin
   API does (user profile, required actions, client settings, claim paths). Every error is
   reported at once on its path in the document, e.g. `clients[1].roles[0].composites` with the
   unknown role in `parameters`.
3. `apply` performs the steps in dependency order: client scopes, realm roles, clients and their
   roles, service accounts, then composites and scope mappings once every role exists, then
   groups (parents first) and users with passwords, role mappings and memberships.

Rules:
- `fail` refuses a document entity whose key the realm holds; `skip` keeps the realm's entity and
  leaves out what the document nests below it (a client's roles, a group's subgroups). Keys must
  not repeat within the document. A new realm already holds the blueprint's clients
  (`realm-management`, `admin-cli`), roles and scopes, so documents naming them need `skip`.
- A client authenticating with a secret must carry it (`{"method": "client_secret", "secret"}`,
  at least 32 characters); imports never generate secrets nobody would see. Unlike the admin
  API's representation, a document keeps the secret when it is written.
- Passwords move as `{"hash"}`, a PHC hash a built-in verifier takes, or as `{"value"}` in plain
  text, which the realm's password policy checks while planning and the server hashes with its
  configured parameters while applying; `temporary` adds `update-password`. Imported users get
  neither the realm's default required actions nor its default groups: the document says what
  they hold.
- Users are matched by `username`; in realms using e-mails as usernames a clash shows up as a
  conflict when the import is applied.

## Not done yet

YAML documents and their JSON Schema, export (and with it secret hashes for clients), importing
into an existing realm (partial import with an authorization of its own), updates and
`overwrite`/prune, users in batches, realm settings beyond `RealmRepresentation`, identity
providers, flows, organizations, the startup import directory and `kc-server export|import`,
tenant export.

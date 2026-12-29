---
title: "M9 - Export / import (kc_admin_api::transfer)"
sidebar:
  label: "M9 - Export / import"
  order: 9
---

Keycloak moves realms as its `RealmRepresentation` JSON (`kc.sh export|import`, the admin
console's partial import, `POST /admin/realms`), whose entities refer to each other by internal
ids and by names mixed. Kikkuroku uses its own versioned *realm document* built on the admin
API's representations, in which entities refer to each other by natural keys only.

| Keycloak | Kikkuroku |
|----------|-------------|
| `RealmRepresentation` with ids, `clientRoles`/`realmRoles` lists, `composites`, `protocolMappers` with string `config`; FGAP v2 permissions only through the hidden `admin-permissions` client's authorization settings; `identityProviders` and `identityProviderMappers` as separate lists with string `config`; texts only through `localizationTexts` | `RealmDocument` (`version: 1`): `realm`, `settings`, `localization`, `clientScopes`, `roles` (with `composites` and `supervises`), `clients` (with their `roles`, `protocolMappers`, `scopeMappings`, `serviceAccountRoles`), `groups` (with `subGroups`), `users`, `identityProviders` (with their `mappers`), `organizations` (with their `groups`), `policies`, `permissions` |
| References by id (`id`, `containerId`) or by name, depending on the member | references by natural key only: scope names, `clientId`s, role names (`{"realm": [...], "clients": {"<clientId>": [...]}}`, or `{"client"?, "name"}` in mappers), group paths, usernames, flow aliases |
| Service accounts as users with `serviceAccountClientId` | `clients[].serviceAccountRoles`; the account itself follows from the client credentials grant |
| `organizations` with `members` (username, membership type, organization group ids), `identityProviders` as full provider representations carrying the organization link, and `groups`; left out of partial exports | `organizations` with `domains`, the linked `identityProviders` by alias (link settings only) and `groups` by path; memberships are part of the users (`users[].organizations`), so users import in batches after their organizations |
| `POST /admin/realms` with a full representation | `POST /admin/v1/realm-imports` (`ManageRealms` on the tenant), see below |
| `POST /admin/realms/{realm}/partialImport` with `ifResourceExists: FAIL / SKIP / OVERWRITE` | `POST /admin/v1/realms/{realm}/imports` with `?strategy=fail` (default), `skip` or `overwrite`, plus `prune` and `dryRun`; it needs `realm-admin` (it can hand out any role, membership and composite at once, see m8-admin-api.md, escalation guards) |
| `POST /admin/realms/{realm}/partial-export` (`exportClients`, `exportGroupsAndRoles`; secrets masked, no users) and `kc.sh export` (everything, with every built-in entity) | `GET /admin/v1/realms/{realm}/document` with `?users=true` and `?secrets=true`, same authorization as imports; built-in entities only once changed |
| Partial import results: `added`, `overwritten`, `skipped` counts and one admin event per resource | `created`, `updated`, `unchanged`, `skipped`, `deleted` lists by natural key; one `ACTION` admin event on the realm (`imports`) with the report |
| No way to remove what a file no longer holds | `prune=true` deletes what earlier imports created and the document leaves out |
| Imported ids kept from the export | ids derived from the realm and the natural key (UUID v5), so an import is repeatable and imported entities are recognised later |

## Format

Documents are objects with `"version": 1`, in JSON or YAML; unknown members are refused, so a
typo never goes unnoticed. YAML is read and written with `serde-saphyr` (safe Rust; its budgets
bound aliases, anchors and nesting, and repeated keys are errors), so a YAML document means
exactly what its JSON does. The admin endpoints take documents as `application/json` or
`application/yaml` (also `application/x-yaml` and `text/yaml`) by `Content-Type` and answer
exports in YAML when `Accept` prefers `application/yaml`; import reports stay JSON. Errors name
their field in either format (`clients[0].enabled`). The command line and the startup import
directory read and write `.yaml` and `.yml` files as YAML and everything else as JSON;
`kc-server export --format yaml` chooses for standard output. Their JSON Schema (2020-12) is generated from the document types with
`schemars`: `kc-server schema` prints it, and the server serves it at
`GET /admin/v1/realm-document.schema.json` next to the OpenAPI document (`admin.openapi`).
Like the OpenAPI document it is not committed; releases attach it. A document may name it in
`"$schema"` for editors; imports ignore that member and exports leave it out. Keycloak has no
schema for its `RealmRepresentation` files.

## Exporting a realm

`GET /admin/v1/realms/{realm}/document` answers the realm's document: the realm's settings and
texts, client scopes, realm roles, clients with their roles, mappers, scope mappings, client
scopes by name, service account roles and their authorization as resource server
(m20-authorization.md), the group tree, identity providers with their mappers,
organizations with their domains, linked identity providers and groups, policies and
permissions. `?users=true` adds the local users (no service accounts, no users of user storage)
with their direct roles, groups, required actions, linked accounts (`federatedIdentities`),
consents and organization memberships; `?secrets=true` adds the
hashes of client secrets (`{"secret": {"hash"}}`) and, with users, of passwords, and the secrets
the realm authenticates to identity providers with, in plain text, as the server needs them to
call the provider. Every list is sorted by natural key, so documents diff well in git.

Users are read from storage in pages of 500. `GET …/document?users=true` answers only while the
realm holds at most 500 users besides service accounts (`USERS_PER_EXPORT`, what one import
takes); above that it is refused with `too many` at `users` after reading 501 of them, because
the whole document is built in memory within one transaction. The command line exports realms
of any size. For realms too large for one answer,
`GET /admin/v1/realms/{realm}/document/users?max=&cursor=` (`?secrets=true` for password hashes,
realm admins only)
answers one page of the local users as the realm's document would show them, by username, with
a cursor continuing after the last user read; a page may hold fewer users than `max`, as users
of user storage are left out. A page reads only what user documents name (client scopes,
clients, roles, groups, organizations and their groups; `Contents::naming_users`), not the
realm's policies, providers, texts, components and their modules, and reads each relation of its
users (roles, groups, links, consents, organizations, credentials) once for the whole page, not
once per user. Together with `GET …/document` (without `users`) it yields the
whole document page by page.

The blueprint's entities appear only once they differ from what a new realm gets: a changed
`profile` scope, the default role with more composites, `realm-management` with a role added
(and then only its changed or added roles). Such a document imports into a new realm with
`strategy=overwrite`; one without changed built-ins imports with the default `fail`. Importing
an export into a new realm and exporting that again yields the same document.

`Contents::load` reads the realm; `export(contents, options)` is pure: it resolves every id to
its natural key and compares built-in entities with `RealmBlueprint::new(realm)`. A protocol
mapper or identity provider mapper naming a role or client that no longer exists, or an
organization naming a provider that no longer exists, makes the export fail with `409` naming
it (`clients/web/protocolMappers/audience`, `identityProviders/corp/mappers/readers`,
`organizations/acme/domains/acme.example`), since its document could not be imported.

## Importing a realm

`POST /admin/v1/realm-imports` creates the realm from the blueprint with fresh keys and fills it
with the document in the same transaction, so a failing import leaves nothing behind.
`POST /admin/v1/realms/{realm}/imports` writes a document into an existing realm, also in one
transaction. `?dryRun=true` plans everything and keeps nothing. The answer lists what was (or
would be) done: `{"realm", "dryRun", "created", "updated", "unchanged", "skipped", "deleted"}`
with entries such as `{"kind": "role", "client": "web", "name": "editor"}` (the realm's settings
are `{"kind": "realm", "name"}`). An import that changes nothing records no admin event.

1. `Snapshot::load` reads what the document can refer to, collide with or leave out: client
   scopes, clients, roles and realm groups as they are stored, the users the document names,
   the service accounts of the clients it names with their roles, the enabled required
   actions, organizations (with the groups of those the document names), policies and
   permissions, flows, identity providers with their mappers, and the realm's texts.
2. `plan(document, snapshot, policy, now)` is pure. It selects the entities the import writes,
   derives the ids of new ones, resolves every reference against the realm's entities that stay
   and the imported ones, and builds each entity through the admin API representation's
   `apply`, so imports validate like the admin API does (user profile, required actions, client
   settings, claim paths). Every error is reported at once on its path in the document, e.g.
   `clients[1].roles[0].composites` with the unknown role in `parameters`. Each written entity
   knows the realm's entity it replaces, so an overwrite equal to what is stored is reported as
   `unchanged` and takes no step.
3. `apply` performs the steps in dependency order: the realm's settings and texts, new client
   scopes, realm roles, clients and their roles, then composites, supervised roles, scope
   mappings and overwritten entities once every role exists, then the clients' service accounts
   with their roles, groups (parents first), identity providers with their mappers,
   organizations with their groups, users with passwords, role mappings, organization and group
   memberships, linked accounts and consents, policies and permissions, and the deletions last.

Rules:
- `fail` refuses a document entity whose key the realm holds; `skip` keeps the realm's entity and
  leaves out what the document nests below it (a client's roles, a group's subgroups);
  `overwrite` replaces it with the document's, keeping its id. Keys must not repeat within the
  document. A new realm already holds the blueprint's clients (`realm-management`, `admin-cli`),
  roles and scopes, so documents naming them need `skip` or `overwrite`.
- Overwriting converges an entity to the document: its settings, protocol mappers, scope
  mappings, composites, supervised roles and group role mappings become the document's, an overwritten client's
  roles are overwritten or created, and its service account gains and loses roles until it holds
  the document's `serviceAccountRoles`. What a document cannot say stays: a client's browser flow
  override and revocation time, its client scopes when the document leaves `clientScopes` out
  (a new client gets the realm's defaults), and a service account when the client stops using the
  client credentials grant (as in the admin API). The realm's settings (`displayName`, `enabled`,
  `tlsRequired`, `organizationsEnabled`, and the groups in `settings`) are overwritten only with
  `overwrite`; with `fail` and `skip` the `realm` member only has to name the realm, if it names
  one at all, and `settings` is left as it is.
- `settings` holds the realm's setting groups, each as its endpoint below `settings/` shows and
  takes it: `login`, `sessions`, `tokens`, `bruteForce`, `passwordPolicy`, `otpPolicy`,
  `webauthn`, `events`, `acrLevels`, `account`, `locales`, `securityHeaders`, `oauth`,
  `clientPolicies`, `theme`, `userProfile`. A group the document leaves out keeps the realm's (a new realm's
  defaults); an export shows only the groups that differ from a new realm's, so a realm on its
  defaults exports without `settings`, and defaults that change in a later release reach the
  groups a document leaves out. Each group is checked like a `PUT` of it, every refusal at once on
  `settings.<group>.<field>`.
  - `tokens.revokedBefore` never moves back: the later of the document's and the realm's
    instant stays, so that importing an older document does not make revoked tokens valid again
    (the realm's keys may have moved with it).
  - `theme` carries the layout and the colour; the logo and the panel's picture are not part of
    documents and stay the realm's.
  - `userProfile`: custom validators are checked against the components they name like the
    providers of mappers (the document's own components included), on
    `settings.userProfile.attributes[i].validations[j]`, when the realm is to hold the profile:
    a new realm, or `overwrite`.
  - `email` (its SMTP secrets), `defaultClientScopes`, `defaultGroups` and `clientRegistration`
    (references to the document's entities) are not part of `settings` yet.
- Users are never overwritten: with `overwrite`, users the realm holds are skipped. Their
  passwords, roles and memberships change at runtime and belong to the admin API.
- `localization` holds the realm's texts by locale and message key
  (`{"de": {"login-title": "Anmelden"}}`), checked like `PUT …/localization/{locale}`. A locale
  is one entity: `fail` refuses a locale the realm has texts for (at `localization.de`), `skip`
  keeps the realm's texts, `overwrite` replaces them with the document's. Texts are never
  pruned, as nothing tells a locale an import set from one set through the admin API.
- `identityProviders` are matched by `alias` and name their flows by alias (flows are not part
  of documents, so the realm must hold them) and the roles their mappers grant as role
  references (`{"type": "hardcoded_role", "role": {"name": "reader"}}`). `mappers` are keyed by
  name, which is unique within a provider. A provider authenticating with a secret carries it in
  plain text (`{"method": "client_secret_basic", "secret": "..."}`); without one, a provider the
  realm holds keeps its secret and a new one is refused. Overwriting a provider converges its
  mappers to the document's: mappers of the same name are overwritten keeping their ids, the
  others are deleted, and the document's new ones created. A provider's `config` is that of
  the admin API: OpenID
  Connect, OAuth 2.0, custom, or a `preset` (exports always show the configuration a preset
  stood for).
- `organizations` are matched by `alias` and checked like `PUT …/organizations/{id}`. They name
  the identity providers they link, and the provider of each domain, by alias; the document's
  or the realm's. A domain another organization has once the import is done, the realm's or
  one earlier in the document, is refused at `organizations[i].domains.<domain>`. A new
  organization needs the realm to have organizations on (`organizationsEnabled`, overwritten
  only with `overwrite`), else it is refused at `organizations[i]`. Overwriting replaces the
  settings, domains and linked providers; the organization's `groups` are created or
  overwritten by path like realm groups, and its other groups stay. Organization groups get ids
  derived from the organization, so `/staff` of an organization is not the realm's `/staff`.
- Users carry their memberships: `"organizations": {"acme": {"membershipType": "managed",
  "admin": "manage", "groups": ["/buyers/leads"]}}`, the groups by path within the
  organization. The organization may come from the same document or the realm. Like everything
  else about users, memberships are only written for new users.
- `prune=true` deletes client scopes, realm roles, clients (with their roles and service
  account), roles of overwritten clients, groups, identity providers, policies, permissions and
  WebAssembly components that the document leaves out, but only those an import created: an entity whose id is the one
  derived from its natural key. The blueprint's entities, everything created through the admin
  API, and entities renamed since their import always stay, and so does what the document nests
  below an entity it skips. A group is deleted only with all of its subgroups, so a group
  holding a subgroup created otherwise stays. An identity provider is deleted with its mappers
  and the accounts linked with it, as `DELETE …/identity-providers/{id}` does. Users are never
  deleted, and neither are organizations or their groups: deleting an organization deletes its
  managed members. A document referring to an entity the import deletes is refused like one naming an
  unknown entity. Imported permissions are deleted before imported policies, and aggregates
  before the policies they combine.
- `policies` and `permissions` are those of fine-grained admin permissions (m8-admin-api.md),
  by name, with what they name by natural key: users by `username`, clients by `clientId`, roles
  as role references (a roles rule as `{"required": {…}, "optional": {…}}`), groups by path
  (`{"groups": {"/staff": "subtree"}}`, grants `{"only"|"subtrees": ["/staff"]}`), organizations
  by alias and policies by name, the document's or the realm's. They are created last, aggregates first without their
  members and linked once every policy exists; an aggregate containing itself is refused at
  `policies`. Exports leave out the ids of entities deleted since, which policies and grants
  ignore anyway; a grant left naming nothing is refused when imported.
- A client authenticating with a secret carries it in plain text (`{"method": "client_secret",
  "secret": "..."}`, at least 32 characters) or hashed as exported (`"secret": {"hash"}`, a
  `$sha256$` hash). Without one, a client the realm holds keeps its secret, and a new client is
  refused: imports never generate secrets nobody would see. Unlike the admin API's
  representation, a document keeps the secret when it is written.
- Passwords move as `{"hash"}`, a PHC hash a built-in verifier takes (within the cost bounds
  of [m8-admin-api.md](m8-admin-api.md)), or as `{"value"}` in plain
  text, which the realm's password policy checks while planning and the server hashes with its
  configured parameters while applying; `temporary` adds `update-password`. Imported users get
  neither the realm's default required actions nor its default groups: the document says what
  they hold.
- Users are matched by `username`; in realms using e-mails as usernames a clash shows up as a
  conflict when the import is applied.
- A user's `federatedIdentities` link it to its accounts at identity providers, by provider
  alias (the document's or the realm's): `{"corp": {"userId": "<subject>", "userName"?}}`, as
  `PUT …/users/{user}/federated-identities/{alias}` takes them. An account linked to another
  user shows up as a conflict when the import is applied. Stored brokered tokens are not part of
  documents.
- A user's `consents` name the client scopes granted to each client, by `clientId` and scope
  name (`{"web": ["billing"]}`); they are granted at the time of the import. Like roles and
  memberships, links and consents come only with users the import creates.
- Which identity provider owns a role grant or membership (m14-brokering.md) is not part of
  documents: imported grants are explicit ones, which synchronizing logins do not take away.

## WebAssembly components

Keycloak's realm files carry no providers: a provider is a JAR the operator deploys on every
node. The components realms install (m24-wasm-extensions.md) are part of their realm's
document instead, so a realm or tenant moves with them:

- `extensions` holds the installations as `GET …/extensions` answers them (name, module hash,
  `enabled`, settings, `secretSettings`); `?secrets=true` adds the secret settings in plain
  text among the settings, as the component needs them. `extensionModules`, last in the
  document, holds the modules the installations run: `{"hash", "module"}`, the bytes in base64.
  Modules uploaded but not installed are not exported.
- An import writes the components before anything else in its transaction, so that the realm's
  profile validators among them check the document's users. Every module's hash is computed
  again from its bytes, and a module larger than `components.realms.module_max_bytes` is
  refused (`extensionModules[i].hash`, `extensionModules[i].module`). An installation names a
  module of the document or one the realm holds; its module is compiled and asked to describe
  itself, the name must not be a provider the server has, and the settings are checked against
  the component's schema, as `POST …/extensions` does (`extensions[i].module`,
  `extensions[i].name`, `extensions[i].settings`).
- The protocol mappers of the client scopes and clients an import writes, and the mappers of its
  identity providers, that name one of the realm's installations (the document's included) are
  checked as the admin API checks them: the component must implement the mapper's point and
  take its settings, else the import is refused at
  `clients[i].protocolMappers.{name}.mapping.provider` or `….mapping.config`
  (`clientScopes[i]…`, `identityProviders[i].mappers.{name}.mapping…`), with the planner's other
  errors. Entities a `skip` import keeps are not checked; documents carry no user profile, so
  custom validations are checked only through the admin API.
- `strategy` decides over installations the realm holds under the same name; overwriting keeps
  the secret settings the document leaves out, so a document exported without secrets
  imports back into its realm. A new installation needs its secrets: without them its settings
  are refused. Imported installations get ids derived from their name, and `prune=true` deletes
  those the document leaves out, never installations made through the admin API.
- Imports count against the tenant's `extensions` and `extensionModuleBytes` quotas, dry runs
  too: the installations an import creates, less those its pruning removes in the same
  transaction, and the bytes of the modules it adds. A server running no components of realms
  refuses documents with installations.
- The admin endpoints take documents of at most `admin.document_max_bytes`
  (`KC_ADMIN__DOCUMENT_MAX_BYTES`, 16 MiB: the largest default module in base64 and the
  realm) and parse them off the runtime's threads. The command line and the startup import read
  files of any size.
- HA: the import stores modules and installations in the store; every instance compiles a
  module from the stored bytes when it first runs it, and the cache hears of the installations
  through the invalidation bus, as after `POST …/extensions`.

## Tenants

Keycloak has no tenants; moving an installation means exporting every realm (`kc.sh export
--dir`). Here a *tenant document* holds a tenant with all of its realms, for moving tenants
between installations: `{"version": 1, "tenant": {"name", "displayName", "enabled",
"domains"}, "realms": [<realm document>, …]}`, each realm a realm document of its own (sorted by
name when exported).

- `GET /admin/v1/tenants/{name}/document` (`?users=true`, `?secrets=true`) exports one, and
  `POST /admin/v1/tenant-imports` (`?strategy=fail|skip|overwrite`) imports one, both for
  operators with `manage-tenants`, through the system tenant. An import records one `CREATE`
  admin event for the tenant and answers `{"tenant", "realms": [<import report>, …]}`.
- An import creates the tenant as `POST /admin/v1/tenants` does (a name the installation holds is
  a conflict, domains the server answers itself are refused), with its admin realm from the
  blueprint with the settings of the document naming it, then fills the realms in one
  transaction: the admin realm with its document, every other realm as a new realm. `strategy`
  decides what happens to the blueprint's entities the documents name, as for
  `realm-imports`. Field errors are reported below the realm they belong to
  (`realms[1].roles[0].composites`); unnamed and repeated realm names are refused before
  anything is written.
- Provisioning commits the tenant before its realms are filled; when filling fails, the tenant
  is deleted again, so a failed import leaves no tenant behind. Tenant imports have no dry run.
- `kc-server export --tenant T` without `--realm` writes the tenant document;
  `kc-server import --file F` without `--tenant` reads one: it creates the tenant as above with
  the realms' configuration, then imports their users in batches (below); when the tenant
  exists, it imports each realm into it as a realm document import does (`--strategy`,
  `--prune`, `--dry-run`; existing realms are imported into, others created).

## Command line and startup import

Keycloak has `kc.sh export --realm … --users …` and `kc.sh import --file …` (a stopped server),
and `start --import-realm` for the files in `data/import`, skipping realms that exist. Here:

- `kc-server export --tenant T --realm R [--users] [--secrets] [--file F]` writes the realm's
  document (standard output without `--file`), as `GET …/document` does; `kc-server schema`
  prints the documents' JSON Schema. The file is always created new, readable and writable by
  its owner only (mode 0600 whatever the umask), since a document may carry secrets and
  personal data. A file already at the path is refused; `--force` removes it first and creates
  the document in its place, so a link at the path is replaced itself and nothing is written
  through it. Keycloak's export overwrites its target with the process's default permissions.
- `kc-server import --tenant T --file F [--strategy fail|skip|overwrite] [--prune] [--dry-run]`
  creates the realm the document names from the blueprint, or imports into it when it exists,
  as the admin endpoints do, and prints the report. Both run against the configured storage,
  next to running servers, in one transaction per document, except for many users (below).
- At startup, before serving, `import.directory` is read as one directory per tenant, named like
  the tenant, holding documents (`*.json`, `*.yaml` and `*.yml`, by name; entries starting with
  `.`, such as those of mounted volumes, are ignored; links are followed). New realms take the
  documents' entities over the blueprint's (`overwrite`). Realms that exist are skipped by default, so restarts change
  nothing; with `import.existing = "converge"` they are converged to their documents on every
  start: overwritten and pruned. The tenants must exist; the first failure stops the start.
  Instances starting together import one after the other (the `startup` lease,
  m21-ha.md). `deploy/import/system/example.yaml` is a document to start from, imported and
  converged by a test.
- The `kc_admin_api::transfer` functions `import_into`, `import_new` and `export_realm` perform
  imports and exports for the endpoints and the command line alike. Command line and startup
  imports record no admin events, as no admin acts.

## Large documents

The admin endpoints that import a realm document (`imports`, `realm-imports`) take at most
10 000 entities besides users in one request (`ENTITIES_PER_IMPORT`): roles, client scopes,
clients with their roles and authorization, groups at every depth, identity providers,
organizations with their groups, policies, permissions, extensions and modules. A larger document
is refused with `too many` at its largest list before anything is read from storage, on dry runs
too, because planning runs on the request's task and its cost grows with the lists. Such a
document is split, or imported with the command line, which has no such limit. Localization texts
and tenant documents (operators only) are not counted.

## Many users

One import takes at most 500 users (`USERS_PER_IMPORT`): plain passwords are hashed while
applying, and one transaction should stay short. Those hashes are bulk work, which takes at most
half of the server's hashing permits (`docs/migration/m3-crypto.md`); an import that finds no
turn within five seconds fails with `503` and writes nothing. Through the admin endpoints one
import carries plain-text passwords for at most 50 users (`PLAIN_PASSWORDS_PER_IMPORT`): each
costs a password hash within the request, while the request counts once against the tenant's
rate. A document with more is refused with `too many` at the password of the first user beyond
the limit (`users[i].password`), before anything is read or hashed; passwords given as hashes
do not count, and the command line has no such limit. A tenant document counts the plain-text
passwords of all its realms together and is refused at `realms[i].users[j].password`. The three import endpoints (`imports`, `realm-imports`, the tenant document) hold no
transaction while they read, check and prepare the document: the caller is authenticated and
authorized in a short transaction that is closed again, the limits above are checked, the
plain-text passwords are hashed (not on a dry run), and only then the writing transaction is
opened, which authenticates and authorizes the caller once more and plans the import against
what the realm holds at that moment. The realm's policy still reads each plain password while
planning; a password it refuses was hashed for nothing, at most 50 per request. The command
line hashes while it writes, as before. The admin endpoints refuse larger documents at
`users` (`realms[i].users` for tenant documents); clients import the document without users, then
its users in documents of their own, `{"version": 1, "realm": {"name"}, "users": […]}`, with
`fail` or `skip`. The command line and the startup import directory do that themselves: a
document with more users is imported as its configuration in one transaction, then its users in
batches of 500, each in its own transaction (users the realm holds are skipped where the import
overwrites, as always). A failing batch stops the import and keeps the configuration and the
batches before it; importing the document again with `skip` (or at the next start) goes on where
it stopped. A dry run plans the whole document in one transaction.

## Not done yet

Users' second factors, the setting groups `settings` leaves out (`email`, `defaultClientScopes`,
`defaultGroups`, `clientRegistration`), flows, organizations in the compatibility profile's realm import, and the
compatibility profile's `partialImport` and `partial-export` on top of `imports` and `document`.

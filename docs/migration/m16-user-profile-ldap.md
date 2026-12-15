---
title: "M16 - user profile & LDAP federation"
sidebar:
  label: "M16 - User profile & LDAP federation"
  order: 16
---

The user profile parts of M16 (requested scopes and `verify-profile`, groups and input hints,
configuration checks and unmanaged attributes) are described with the rest of the user profile
in [m7-user-profile.md](m7-user-profile.md). This document covers user federation
(`kc-federation`) and LDAP (`kc-federation-ldap`).

## Directory connection

`kc_model::LdapConnection` says where and how the realm reaches a directory;
`kc_federation_ldap::LdapDirectory` is its adapter on `ldap3` (tokio, rustls with `aws-lc-rs`)
behind the `Directory` port (search, password check, connection check).

| Keycloak (`LDAPConfig`, component config) | Kikkuroku |
|----------|-------------|
| `connectionUrl`, several URLs separated by spaces | `urls: Vec<LdapUrl>` (`ldap://host[:port]`, `ldaps://host[:port]`), tried in order until one connects; each at a public address or in `outbound.allowed_networks` ([m4-server.md](m4-server.md#outbound-destinations-m22)), the first of its allowed addresses that answers, the certificate verified for the URL's host |
| `startTls` | `transport: LdapTransport::{Plain, StartTls}`; StartTLS with an `ldaps://` URL is refused |
| `useTruststoreSpi` (`always`, `ldapsOnly`, `never`) and the server's truststore | `trusted_certificates`: the certificates TLS trusts, the public web's roots (`webpki-roots`) when empty |
| `authType` (`none`, `simple`), `bindDn`, `bindCredential` | `bind: LdapBind::{Anonymous, Simple { name, password }}` with a `Secret`; the `LdapBindName` is a distinguished name or an Active Directory account (`DOMAIN\user`, `user@domain`), which `bindDn` takes too though named a DN; a simple bind without a password is refused |
| `connectionTimeout`, `readTimeout` (JNDI defaults: none) | `connect_timeout` (10 s), `read_timeout` per operation (30 s); zero is refused |
| `pagination`, `batchSizeForSync` | `page_size: Option<NonZeroU32>`: searches ask for pages of that size (RFC 2696) |
| `connectionPooling` and the JNDI pool's system properties | `pool_size` connections per directory (4) |
| `connectionTrace`, `referral` | not ported: no BER trace, referrals are not followed; searches pass over the references they meet |
| Kerberos and GSSAPI binds (`allowKerberosAuthentication`) | not ported |

- **Pool:** searches share the directory's pooled connections, bound as the realm, taken in
  turn, each made when first needed and made again once the server closed it. A slot is not
  locked while its connection is made. An operation whose connection broke (I/O, a closed
  channel, TLS) is tried once more on a new connection in the same slot, unless another
  operation already put one there; timeouts, refusals and filters that do not parse are not
  retried.
- **Password checks** bind as the user on a connection of their own, as Keycloak does to keep
  passwords out of the pool. An empty password binds nobody: LDAP takes it as an
  unauthenticated bind, which succeeds, so it is refused before any request. A refused bind
  answers `Bind::Refused` with the reason Active Directory gives in its diagnostic message
  (`AcceptSecurityContext error, data …`): `532` an expired password, `773` one reset to be
  changed, `533` a disabled account, `775` a locked-out one; any other refusal, and every
  refusal of other directories, is `BindRefusal::Credentials`. Other result codes are errors.
- **Writes** (for writable providers) go through the same pool with the realm's bind: `add`,
  `modify` (`Change::{Replace, Add, Remove}`, all of an entry's changes or none) and `delete`.
  Passwords are set by the Password Modify extended operation (RFC 3062), the server hashing
  them, or for Active Directory as `unicodePwd` (quoted UTF-16LE, which Active Directory takes
  over TLS only) (`PasswordWrite`); Keycloak's `usePasswordModifyExtendedOp` writes
  `userPassword` without it, which is not ported. An empty password is refused before any
  request.
- **Filters** are typed (`Filter::{Equals, EqualsBytes, AtLeast, Extensible, Present, And, Or,
  Not, Raw}`) and escape assertion values as RFC 4515 asks (`*`, `(`, `)`, `\`, NUL; every byte
  of binary values), so user input cannot change a filter's structure; `Raw` is for filters
  administrators configure, written as given.
- **Distinguished names** (`LdapDn`) are `type=value` pairs whose escapes RFC 4514 allows: `\`
  before a special character or two hex digits; entries, password checks and writes take them
  typed, so an empty name never reaches a bind.
- **Entries** keep attribute names lowercased (LDAP compares them without case) and values that
  are not UTF-8, such as Active Directory's `objectGUID`, apart as bytes.
- **Errors** are `LdapError`s by kind: `Unavailable` (no server answered, TLS failed, a
  timeout), `Credentials` (the realm's bind was refused), `Refused` (the directory answered an
  operation with an error, or with something unreadable), `Configuration` (a trusted
  certificate that does not parse, settings that do not validate, a filter `ldap3` cannot
  parse).
- **Tests** run against an `osixia/openldap:1.5.0` container per test, with StartTLS and LDAPS on
  a certificate of a test CA (`kc-federation-ldap/tests/integration`).

## Provider configuration

An LDAP provider is a component whose typed config is `ComponentConfig::LdapFederation`
(provider type `user-federation`, provider `ldap`). Components of extensions keep their
settings as a map (`ComponentConfig::Custom`); listings still filter by provider type, which
storage derives from the config.

| Keycloak (`LDAPStorageProviderFactory` config) | Kikkuroku (`LdapFederation`) |
|----------|-------------|
| `enabled`, `priority` | `enabled`, `priority` (ascending) |
| connection keys (see above) | `connection: LdapConnection` |
| `usersDn`, `searchScope` (`1` one level, `2` subtree; subtree when unset) | `users.dn`, `users.scope: LdapScope::{OneLevel, Subtree}`, subtree by default |
| `userObjectClasses` (comma-separated) | `users.object_classes: Vec<LdapAttribute>`, at least one |
| `customUserSearchFilter` | `users.filter`, a filter as written |
| `usernameLDAPAttribute`, `rdnLDAPAttribute`, `uuidLDAPAttribute` | `users.username_attribute`, `users.rdn_attribute`, `users.uuid_attribute` (`LdapAttribute`: a descriptor or a numeric OID) |
| `editMode` (`READ_ONLY`, `WRITABLE`, `UNSYNCED`) | `edit_mode: FederationEditMode::{ReadOnly, Writable, Unsynced}` |
| `syncRegistrations` | `new_users: NewUsers::{Realm, Provider}` (default realm): whether users created in the realm get an entry of this provider (see Edit modes) |
| `validatePasswordPolicy` (default off) | always: the realm's password policy checks a password before a writable provider gets it |
| `vendor` (`ad`, `rhds`, `tivoli`, `edirectory`, `other`) | `vendor: LdapVendor::{ActiveDirectory, Other}`: the others only differ by their UUID attribute, which is configured |
| `trustEmail` | `trust_email` |
| (none) | `admin_roles: AdminRoleMapping::{Refused, Allowed}` (default refused): whether mappers may grant admin roles (see Mappers) |
| `importEnabled` (no-import mode) | not ported: users are always imported (decision 14) |
| `cachePolicy`, `evictionDay`, ... | not ported: imported users are refreshed from the directory instead |
| `fullSyncPeriod`, `changedSyncPeriod` (seconds, `-1` off), `lastSync` | `sync: FederationSync { full_every, changed_every }` (seconds, absent off); no `lastSync` (see Sync) |

## Imported users

A user the realm imported from a provider has `UserOrigin::Federated(FederationLink)`: the
provider's component and the user's stable id there (an LDAP entry's UUID attribute). Keycloak
keeps the same as the user's federation link and the `LDAP_ID` attribute, with the entry's DN
in `LDAP_ENTRY_DN`; the DN is not kept here, entries are found again by their UUID.

- **Storage contract:** a link names one user at most (`Duplicate` otherwise), and
  `UserRepository::get_federated` finds the user of a link. Deleting the provider deletes its
  users. PostgreSQL keeps the id in `users.federation_external_id` next to
  `federation_component_id`, both set or both empty (migration `0025_federation_links`).
- **Admin API:** a user's `origin` is `{"type": "federated", "component", "externalId"}`, and
  user queries and listings tell local and federated users apart by `origin` (`UserQuery::origin`
  in storage: `Local`, `Federated` or `FederatedBy` one provider).


## Import mode

`kc-federation` holds the `UserFederation` port and `Federations`, the kinds of provider the
server knows by provider id. The port reads a provider's settings and users (find one by
username or e-mail, get one by their external id, list them for syncs), checks passwords and the
connection, and for writable providers writes profiles, passwords and grants and creates and
deletes users. The server registers `kc_federation_ldap::LdapUserFederation` as `ldap`; logins
reach the registry through the flow context (`LoginService::with_federations`).

| Keycloak | Kikkuroku |
|----------|-------------|
| `UserStorageProvider`, `UserLookupProvider`, `CredentialInputValidator` | `UserFederation` (`settings`, `find`, `get`, `authenticate`, `check`, `managed`) |
| `ImportSynchronization` | `UserFederation::users` (see Sync) |
| `UserRegistrationProvider`, `CredentialInputUpdater`, the writable user model | `UserFederation::create`, `delete`, `set_password`, `update` with `written`, `write_grant` (see Edit modes) |
| `UserStorageManager` asking providers by priority | `Federations::import`, enabled providers in ascending priority |
| `importValidation` / `LDAPStorageProvider.validate` on each lookup | `Federations::refresh` at each login |
| `LDAPIdentityStore` per component, rebuilt on update | one pooled `LdapDirectory` per provider, made again when its connection settings change |

- **Lookup at login:** the username form, identity-first, organization identification and
  reset credentials look a name up locally first. A name the realm does not know is looked up
  at its enabled providers by priority, by username and then by e-mail where the realm allows
  logging in with it; the first match is imported, with `UserOrigin::Federated`, or the copy
  already linked to that entry is refreshed.
- **Refresh:** an imported user found locally is read from their provider again: username,
  e-mail and names follow the entry. A user whose entry is gone is deleted, as Keycloak does.
  Users of a disabled provider stay as they are.
- **Passwords** of imported users are checked by their provider (LDAP: a bind as the entry,
  found again by its UUID), which answers a `PasswordCheck`. Failures count towards
  brute-force protection like local ones; rehashing is the directory's. Users of a disabled or
  deleted provider have no valid password, so they get the invalid-credentials answer where
  Keycloak reports a disabled account. Users of an unsynced provider who have a local password
  are checked against it alone; Keycloak tries the provider first, then the local credential.
- **Expired passwords** (Active Directory `532` and `773`) sign the user of a writable provider
  in with `update-password` among their required actions, the new password going to the
  directory; for other providers they are invalid, the user having to change them at the
  directory. Keycloak reads the same codes in its account control mapper; here they are read
  whatever the mappers. A disabled account (`533`) gets the disabled-account message, a
  locked-out one (`775`) the invalid-credentials answer.
- **Unreachable providers** are passed over with a warning: lookups go on at the next provider,
  an imported user keeps their copy, and their password is refused as invalid without counting
  as a failure. A provider's user whose username or e-mail clashes with another user of the
  realm is passed over the same way. Keycloak fails the login with an error page in both cases.
- **Profile:** the provider's mappers set the user's attributes (see Mappers); `email`,
  `firstName` and `lastName` go to the e-mail and names. The e-mail counts as verified when it
  is the address the user had verified, else with `trust_email`, except that a writable
  provider's address the user has unverified stays unverified: the realm wrote it there when
  the user chose it, so reading it back proves nothing. Keycloak trusts it, letting users of a
  writable directory verify any address by setting it. Attributes no mapper sets stay as they
  are.
- **Searches** join the user object classes, the configured filter and the condition with
  AND; several matching entries refuse the lookup, as Keycloak's `getFirstResult` does.
- **Active Directory:** with the `ActiveDirectory` vendor and `objectGUID` as the UUID
  attribute, the GUID is read as bytes and written the way Keycloak and Windows write it (the
  first three groups byte-reversed); entries are found again by those bytes, escaped in the
  filter.
- **Other lookups** (admin user searches, CIBA login hints, token exchange subjects, X.509 user
  mapping) see users already imported; Keycloak also asks the providers there. Sync jobs fill
  the realm ahead of logins.
- **Tests:** `Federations` against the in-memory store with `kc_federation::testkit`'s
  `FakeFederation` (`kc-federation/tests/integration`); logins of federated users in
  `kc-authn/tests/integration/federation.rs`; `LdapUserFederation` against the OpenLDAP
  container.

## Mappers

Mappers are components below their LDAP provider (provider type `ldap-mapper`), read at each
import and refresh. Built-in ones have typed settings (`ComponentConfig::LdapMapper`), as
`LdapMapper`:

| Keycloak (`*-ldap-mapper` provider id, config) | Kikkuroku (`LdapMapper`, provider id) |
|----------|-------------|
| `user-attribute-ldap-mapper` (`user.model.attribute`, `ldap.attribute`) | `Attribute { attribute, ldap_attribute }`, `user-attribute`: every value of the LDAP attribute, an absent one clearing the user attribute. Not for `username`, which the provider's `username_attribute` reads (Keycloak keeps a username mapper beside it) |
| `full-name-ldap-mapper` (`ldap.full.name.attribute`) | `FullName { ldap_attribute }`, `full-name`: split at the last space; a value without one is the last name |
| `hardcoded-attribute-mapper` (`user.model.attribute`, `attribute.value`) | `HardcodedAttribute { attribute, value }`, `hardcoded-attribute` |
| `hardcoded-ldap-role-mapper` (`role` as `name` or `clientId.name`) | `HardcodedRole { role }` by `RoleId`, `hardcoded-role` |
| `hardcoded-ldap-group-mapper` (`group` as a path) | `HardcodedGroup { group }` by `GroupId`, `hardcoded-group` |
| `group-ldap-mapper`, `role-ldap-mapper` (LDAP groups imported as groups or roles of the same name; `mode` `READ_ONLY`, `IMPORT` or `LDAP_ONLY`) | `Membership(LdapMembership)`, `membership`: the names of the user's groups translated into existing roles, groups or attribute values, and with `edits: directory` the realm's grants written back (see below); groups and roles are not created from the directory |
| `msad-user-account-control-mapper` (`always.read.enabled.value.from.ldap`) | `AccountControl`, `ad-account-control`: a user whose `userAccountControl` has `ACCOUNTDISABLE` is disabled, enabled again once it is cleared; the directory wins over local changes at each login, as with Keycloak's default `always.read.enabled.value.from.ldap`. Unreadable flags leave the user as they are. Bind errors (532, 773, 533, 775) are read with every password check (see Imported users). For writable providers `pwdLastSet` follows `update-password` both ways (see Edit modes); `ldap.password.policy.hints.enabled` is not ported |
| `read.only` (user attribute mapper) | not ported: attribute and full name mappers write their attribute back whenever the provider is writable |
| `is.mandatory.in.ldap`, `attribute.default.value` | not ported: attributes new entries need come from mappers writing them, a hardcoded LDAP attribute mapper for fixed values |
| `always.read.value.from.ldap`, `write.only`, `is.binary.attribute` | not ported: the first two concern no-import providers (decision 14); binary attributes are not mapped |
| `hardcoded-ldap-attribute-mapper` (`ldap.attribute.name`, `ldap.attribute.value`) | `HardcodedLdapAttribute`, `hardcoded-ldap-attribute`: writes the value to new entries and to entries of writable providers holding none in the attribute, where Keycloak writes it when it registers a user; a value the directory has is kept. `${RANDOM}` is not ported |
| `certificate-ldap-mapper`, `kerberos-principal-attribute-mapper` | not ported yet: X.509 and Kerberos lookups |

- **Defaults:** `LdapMapper::defaults(vendor)` lists the mappers a new provider starts with: the
  e-mail from `mail`, the first name from `givenName` and the last name from `sn`, and account
  controls for Active Directory. Keycloak's defaults read the first name from `cn` unless `cn`
  names the entries, and add creation and modification dates.
- **Disabled users:** a user a mapper disables (`FederatedUser::enabled`) is refused at login
  with the disabled-account message once their password is right; a wrong password is an
  invalid one, as Active Directory refuses binds of disabled accounts.
- **E-mail lookups** search the LDAP attribute the mapper of `email` reads; without one, users
  are found by username only.
- **Grants:** the roles and groups mappers give a user are owned by the provider
  (`GrantOwner::Federation`). Each import and refresh replaces them
  (`UserRepository::replace_owned_roles`, `replace_owned_groups`): what the mappers no longer
  give is taken away, grants made otherwise stay, and roles or groups that no longer exist are
  passed over with a warning. Keycloak's hardcoded mappers add their role or group to the user
  as read, without storing it. Deleting the provider leaves its grants without an owner, as for
  identity providers (m14).
- **Admin roles** (not in Keycloak): unless the provider's `admin_roles` is `Allowed`, its
  mappers do not grant roles of `realm-management` or composites including one, nor groups
  whose roles or ancestors' roles include one; they are dropped with a warning and the rest
  applies. Translated names are only known at login, so a directory group cannot make anyone an
  administrator unless the provider says so. Identity providers apply the same rule, through
  the same `kc_core::admin_roles_among` and `admin_groups_among`.
- **Order:** mappers apply in the order of their names; a later one setting the same attribute
  wins.
- **Extensions:** a kind of mapper is a `MapperKind` (`kc_federation_ldap`), making an
  `EntryMapper` from its component: the attributes it reads, the LDAP attribute behind a user
  attribute for lookups, and a pure `map` from the entry to the user's attributes, roles and
  groups. `LdapMappers` registers the kinds by provider id, the built-in ones the same way; an
  extension adds one with `Extensions::with_ldap_mapper`, its components being
  `ComponentConfig::Custom` with provider type `ldap-mapper`. A mapper whose kind is not
  installed fails the lookup as misconfigured, so no grants are taken away unseen. Kinds of
  federation provider come from extensions the same way (`Extensions::with_user_federation`),
  each reading its providers' settings (`UserFederation::settings`).

### Membership translation

`LdapMembership` takes the names of the groups a user is in from its `source`:

- `UserAttribute { attribute, name_attribute, groups_dn, groups_scope }`: an attribute of the
  user's entry listing the groups' distinguished names (`memberOf`). Only the groups below
  `groups_dn` count, at any depth (`subtree`, the default) or directly below it (`one_level`);
  such a group is named by `name_attribute` of its first relative name (escapes resolved).
  Keycloak's `GET_GROUPS_FROM_USER_MEMBEROF_ATTRIBUTE`, which takes the first relative name of
  any listed group, wherever it lies.
  - **Why a base:** a common name is unique only within its container. Without the base,
    whoever may create a group anywhere in the directory (a delegated container, a sandbox,
    another domain of the forest) and name it like a group a rule translates got that rule's
    role or group.
  - **Comparison:** the listed name's relative names after the group's own must be those of
    `groups_dn`: attribute types and values compare without case, escapes resolved, spaces
    around and runs of spaces inside values aside, the values of a multi-valued relative name
    in any order (`below::name_below`).
  - **Bare names:** a value that is no distinguished name lies below no base and names no
    group (it used to be taken as the name itself).
  - **Mappers stored without `groups_dn`:** the admin API refuses to save one (`groupsDn`). A
    mapper stored before the base existed still loads, names no group, so its users lose what
    it granted at their next refresh, and logs a warning until an admin gives it a base.
- `GroupEntries { dn, scope, object_classes, member_attribute, member, name_attribute,
  nesting }`: a search below `dn` for the group entries whose `member_attribute` names the user,
  by distinguished name (`member`, `uniqueMember`) or by an attribute of the user's entry
  (`memberUid` with `uid`), each named by its `name_attribute`. Keycloak's
  `LOAD_GROUPS_BY_MEMBER_ATTRIBUTE`. With `nesting: Transitive` the search uses Active
  Directory's `LDAP_MATCHING_RULE_IN_CHAIN`, which also finds the groups containing those
  groups (Keycloak's `LOAD_GROUPS_BY_MEMBER_ATTRIBUTE_RECURSIVELY` walks them instead); it needs
  members by distinguished name.

Each name is translated by the first of its `rules` that
matches:

- `Exact { name, target }`: the group called exactly `name`;
- `Pattern { pattern, template }`: a name the whole pattern matches (it is anchored at both
  ends), translated to `template` with `$1`, `${1}`, `$name` or `${name}` filled from the
  captures (`$$` is a `$`; write `${1}` when letters, digits or `_` follow, since `$1_x` names
  the capture `1_x`). A capture that matched nothing fills in empty, and an empty translation
  is none. Patterns use the `regex` crate, which runs in linear time.

The `target` says what the translations name: `RealmRole` and `ClientRole { client }` by role
name, `Group` by path (`/parent/child`), or `Attribute { attribute }` values. With the
`selection` `All` the user gets every translation; with `First` only that of the earliest
rule matching one of their groups (among the names that rule matches, the first by name).
Roles and groups that do not exist are passed over with a warning; the grants are the
provider's, so a user leaving a directory group loses what it gave them at their next login.

Keycloak's group and role mappers import directory groups under their own names (creating them),
and translating names takes one provider per group with a filter and hardcoded mappers each,
the provider's priority deciding between them. Here one provider does it: its filter admits the
members of the groups the realm knows (`(|(memberOf=…)(memberOf=…))`), one membership mapper
grants the translated roles (`All`), others put the user in the group and set the attribute of
the earliest rule (`First`, the rules' order standing in for the providers' priority).

- **Ranges:** Active Directory sends large multi-valued attributes in ranges
  (`memberOf;range=0-1499`); the mapper reads the first range and warns. Values outside the
  groups base, or whose first relative name lacks `name_attribute`, are passed over.
- **Edits** (`edits`, Keycloak's group and role mapper `mode`): with `Realm` (the default,
  Keycloak's `IMPORT` and `READ_ONLY`) the realm's own grants of a translated role or group
  stay in the realm, and the directory's come back at the next refresh. With `Directory`
  (Keycloak's `LDAP_ONLY`), for a writable provider and a `GroupEntries` source, granting a
  role or group an `Exact` rule translates to adds the user to the directory group of the first
  such rule, and revoking it removes them from the groups of every such rule
  (`Federations::write_grant`, `EntryMapper::grant_writes`); the realm keeps such a grant as
  the provider's, so refreshes keep it while the directory does. The admin API's role mappings
  and group memberships of users do this. The searches leave out groups that are already as
  the change wants them (`(!(member=…))` when adding), so a repeated change writes nothing.
  Translations by `Pattern` cannot be reversed and stay in the realm, and so do the edits of
  mappers reading `memberOf`, which the directory maintains itself; `Directory` with such a
  source, or with an `Attribute` target, is refused.
- **Not ported:** creating groups or roles from the directory, nested groups outside Active
  Directory.
- **Extensions:** a mapper reads entries besides the user's through `EntryMapper::related`
  (a `RelatedSearch` the federation runs) and `map_related`, as the group entries source does.

## Admin API

| Keycloak | Kikkuroku |
|----------|-------------|
| `GET/POST /components?type=org.keycloak.storage.UserStorageProvider` with string config lists | `GET/POST /user-federation`: typed `UserFederationRepresentation` (`connection`, `users`, `editMode`, `newUsers`, `vendor`, `trustEmail`, `adminRoles`, `sync` with `fullEverySeconds` and `changedEverySeconds`) |
| `GET/PUT/DELETE /components/{id}` | `GET/PUT/DELETE /user-federation/{federationProvider}`, versioned (`ETag`/`If-Match`); deleting removes the mappers and the users imported from the provider |
| `GET /components?parent={id}&type=…LDAPStorageMapper`, `POST /components` | `GET/POST /user-federation/{federationProvider}/mappers`: `LdapMapperRepresentation` with a typed `mapper` (`attribute`, `full_name`, `hardcoded_attribute`, `hardcoded_role`, `hardcoded_group`, `hardcoded_ldap_attribute`, `membership` with `edits`, `account_control`, `custom` for extensions' kinds) |
| `GET/PUT/DELETE /components/{id}` (mappers) | `GET/PUT/DELETE /user-federation/{federationProvider}/mappers/{federationMapper}` |
| `POST /user-storage/{id}/sync?action=triggerFullSync\|triggerChangedUsersSync` | `POST /user-federation/{federationProvider}/syncs` with `{"mode": "full"}` or `{"mode": "changed", "since"?}` (by default the last day); answers `{"added", "refreshed", "removed", "failed"}`, 502 when the directory cannot be reached, 400 for a disabled provider |
| `POST /user-storage/{id}/remove-imported-users` | `DELETE /user-federation/{federationProvider}/users`: `{"count"}` deleted |
| `POST /user-storage/{id}/unlink-users` | `POST /user-federation/{federationProvider}/unlinks`: the imported users become local users, keeping profile, grants (still owned by the provider) and local credentials; `{"count"}` |
| `POST /testLDAPConnection` (`testConnection`, `testAuthentication`), with unsaved settings and `componentId` for the stored bind credential | `POST /user-federation/checks` with a provider's settings not saved yet (as for `POST /user-federation`; with the `id` of a provider, its bind password stays while the bind name does), or `POST /user-federation/{federationProvider}/checks` on the saved provider: connects and binds as the realm, on a connection of the check's own; `{"outcome": "reachable" \| "unavailable" \| "misconfigured" \| "refused", "message"?}`. One check covers both of Keycloak's actions |

- **Permissions:** `view-realm` reads, `manage-realm` writes and checks, as in Keycloak. Writes to
  a provider whose `adminRoles` is (or becomes) `allowed`, and to its mappers, take a realm
  admin, since they decide who gets admin roles; so do deleting one of its mappers and syncing
  it, which take the roles the mapper granted away at once, deleting it, which deletes the
  admins it imported, and removing or unlinking its users. Every handler that changes a provider
  reads it through one guarded lookup (`find_to_change`). Hardcoded role and group mappers need roles and
  groups the acting admin may hand out, as identity provider mappers do.
- **Pointing a provider elsewhere** (not guarded in Keycloak) takes a realm admin whatever
  `adminRoles` says: other URLs, another transport, other trusted certificates, another vendor,
  or anything of `users` (base, scope, object classes, filter, username, RDN and UUID
  attributes). The directory decides the passwords of the users already imported from it, so
  whoever chooses the directory, or the entry a stored id finds there, signs in as them
  (`LdapFederation::same_source`, as `IdentityProviderConfig::same_source` for identity
  providers). `manage-realm` still creates providers and changes everything else: the bind,
  timeouts, paging, pool, priority, edit mode and sync periods.
- **Secrets:** the bind password is write-only; an update or a check without one keeps the
  stored password only while the bind name, the URLs, the transport and the trusted
  certificates stay the same, and needs a new one otherwise, so a stored password goes to no
  other server.
- **Defaults:** a new provider gets the default mappers of its vendor (see Mappers).
- **Validation:** field errors at `name`, `users.objectClasses`, `connection` (no URL, StartTLS
  with `ldaps://`, a simple bind without a password, a zero timeout), `connection.bind.password`,
  `mapper` (a mapper setting the username, empty rules or translations, `edits: directory` for a
  `memberOf` source or an attribute target, a hardcoded LDAP attribute without a value) and
  `mapper.role` / `mapper.group` (unknown); patterns that do not compile are refused with the
  body.
- **Users' grants:** granting a role or a group to a writable provider's user, or revoking it,
  goes to the directory first where a membership mapper translates it back (see Membership
  translation); a refusal is a 400, an unreachable directory a 502.
- **Directory failures** on the user routes (profile, password, deletion, grants) are answered
  with fixed texts ("the user's directory refused the change", "the user's directory cannot be
  reached"); what the directory or the adapter said, which names the servers, the bind and
  entries, goes to the log as a warning. Those routes need user rights only, not the
  `view-realm` that reads a provider's settings. Checks and syncs, which take `manage-realm`,
  still answer the provider's text.
- **Events:** admin events record providers and mappers as `COMPONENT` resources under
  `user-federation/{id}` and `user-federation/{id}/mappers/{id}`, and syncs, removals and
  unlinks as `ACTION`s at `user-federation/{id}/syncs`, `/users` and `/unlinks`. The action is
  recorded with the request's own transaction, before the work, so a run that fails half way
  is on record too.
- **Removing and unlinking** go a page of users per transaction after the request's own one
  closed. They take a realm admin for every provider (Keycloak: `manage-realm`), and so does
  deleting a provider that has imported users: these delete or detach users in bulk without
  `manage-users` and without the per-user check that no admin manages users holding admin roles
  they lack, and an imported user may hold any role granted in the realm. A provider nobody
  was imported from is still deleted with `manage-realm`. A full sync stays with
  `manage-realm` (for providers that grant no admin roles): it deletes only the copies of
  users the directory no longer lists, which the scheduled sync an admin with `manage-realm`
  may configure does as well, and which users it lists is fixed by settings only realm admins
  change.

## New users in a writable directory

With `new_users: provider` the users a realm creates (self-registration, a first login
through an identity provider, the admin API) get an entry at the first writable provider
(`Federations::adopt`). Keycloak adds the entry when the user is added and leaves it when the
rest fails. Here:

- **The realm first.** The quota, the profile, and the realm's own insert with its unique
  names run before anything is written to the directory. The entry is added last and the
  stored user is then linked to it (`Adoption::adopted`).
- **The directory is asked for the name first.** `LdapUserFederation::create` searches the
  users for the username before it adds anything, and answers a conflict when an entry has it,
  under any entry name: the DN alone being free is not enough where the username attribute is
  not the naming attribute or users sit in sub-containers. When a step after the add fails
  (the entry cannot be read back, a mapper's change is refused, the entry has no id), the entry
  is deleted again.
- **Removed when the realm does not keep the user.** A login step registers the removal as a
  compensation (below); the admin API, which commits itself, withdraws the entry when storing
  the link or the commit fails.
- **A removal that fails** is logged as an error with the entry's distinguished name (and by
  the caller with the provider and the entry's id), for an operator to delete; until then a
  sync imports the entry as a user.
- **A commit whose outcome is unknown** (the connection lost while committing) counts as
  failed: the entry is removed, and if the user was stored after all, their next login finds no
  entry and deletes the copy.

### Compensations of login steps

A step that does something outside the request's transaction registers how to undo it:
`StepContext::compensate(Box<dyn Compensation>)` (`kc_authn::Compensation`, one method,
`undo`). The hook is generic; the directory entry above is its first user.

- The compensations of a request are one `Compensations` value that the request's
  `LoginRequest`, the login service's `Browser` and the server's `Site` share.
- **Nothing runs on commit:** whoever commits the transaction discards them (`Site::commit`).
- **They run, last registered first, when the transaction does not commit:** when the login
  fails after the step (`LoginService::proceed`), when the response cannot be prepared, and when
  the commit fails (`respond`, the headless endpoints).
- A compensation cannot fail the request; it logs what it could not undo.
- Fail-safe by construction: a path that neither runs nor discards them leaves the effect in
  place, as before, and never undoes the work of a committed request.

## Directory status

`Federations::status` is the one question the realm asks a directory about a user it already
imported: `DirectoryStatus::Active`, `Disabled` (the directory has them disabled or locked,
by every signal the provider's mappers read, such as Active Directory's account controls) or
`Gone` (no entry has their id any more). It reads only. Local users, and the users of deleted
or disabled providers, are not asked about.

- **Unsynced providers and realm passwords** (Keycloak: the realm's own password is checked
  and the directory is not asked). A user of an `Unsynced` provider who set a password in the
  realm has it checked by the realm, yet the directory is still asked at every password
  login: disabled, locked or gone there, the login is refused with the answer a wrong password
  gets, and counts as a failure for brute-force protection. An unreachable directory refuses
  the login too, as it does for users whose password the directory checks.
- **What the directory can say:** a lock the provider's mappers do not read (for example an
  OpenLDAP `pwdAccountLockedTime` without a mapper for it) is not seen; only the missing entry
  is.

### Re-checks while sessions are used

Keycloak loads an imported user through its provider and so validates them against the
directory whenever they are used. Here the imported copy is the user, so the directory is asked
again explicitly (`Federations::recheck`) where a user goes on with what they already hold:

- every grant that gives a user tokens for a login or a session: the authorization code, the
  refresh token (of an online or an offline session) and the others built on the same step
  (`kc_oidc::grant::AccountStatus`, a port the server implements over the federations);
- single sign-on with the browser session (the cookie authenticator).

The provider's settings bound it (admin API: `statusRecheckSeconds`, `statusGraceSeconds`;
stored as `status.recheck_secs`, `status.grace_secs`):

| Setting | Default | Meaning |
|---|---|---|
| `status_recheck_secs` | 300 | The directory is asked about a user at most once in this time. `0` asks every time |
| `status_grace_secs` | 900 | While the directory cannot be reached, its last confirmation of the user stands this long; after it refreshes and single sign-on are refused, with a warning in the log, until the directory answers again |

- **Shared between instances:** when the directory was last asked and when it last confirmed
  the user is a single-use entry of the realm (`federation-status:<user>`), so every instance
  sees the same re-check and none asks again within the period. Two requests re-checking the
  same user at once conflict on the entry; the one that loses leaves the decision to the other.
- **A user the directory disabled, locked or no longer has** loses every session, offline ones
  included, is disabled with `revoked_before` set to the time of the re-check (which refuses
  the tokens issued before), or deleted when the entry is gone, as a login's refresh does. This
  is written in a transaction of its own, so it stays when the grant that found it is refused.
- **A user never confirmed** (a session from before this existed, or one begun without a
  password), or not confirmed within the grace period, is asked about at their next grant;
  when the directory cannot be reached then, the grant is refused until it answers. Nothing is
  revoked for unreachability: the session works again once the directory confirms the user.
- **Not covered:** access tokens already issued live until they expire, as for any revoked
  session; userinfo and introspection do not ask the directory.

## Sync

`Federations::sync` reads a provider's users ahead of their logins, through
`UserFederation::users`: every user (`SyncMode::Full`), or those changed since a time
(`SyncMode::Changed`; LDAP: `modifyTimestamp>=…`, `whenChanged` for Active Directory). Each user
is imported or refreshed as at login (profile, grants), a hundred per transaction; users clashing
with another user of the realm count as failed and the sync goes on. A full sync then deletes
the copies of the provider's users it no longer has, users created locally untouched. Disabled
providers are not synced.

- **Schedule:** the server's `FederationSyncJob` looks every `jobs.federation_sync_interval_secs`
  (60) for providers with a `sync` period. A due sync is claimed by a single-use entry
  (`federation-sync:<provider>:<full|changed>`) expiring after the period: the instance that
  stores it runs the sync, the others pass, and the sync is due again once the entry expired.
  Every tenant has a lane that runs its due syncs one after another; four syncs run at once
  on an instance, so each of another tenant, and the lanes get their turns in the order they
  asked. A sync is claimed only when its turn has come (one waiting stays free for another
  instance), and runs for its period at most and never longer than
  `jobs.federation_sync_max_run_secs` (1800): a directory that stalls (a slow or hostile
  server answering one entry at a time) fails its own sync and delays the syncs of its own
  tenant by that long, no other tenant's. A round waits for no sync; it leaves out the tenants
  whose lane still runs. A full sync of a directory too large for 30 minutes needs a larger
  `federation_sync_max_run_secs`; a sync cut short is due again in its next period.
  Keycloak's timer tasks and cluster-wide locks do the same, and record `lastSync` in the
  provider's config; here nothing is recorded. A changed-users sync reads the changes of the
  last two periods, so a late or missed round loses none.
- **Cancelling:** stopping the server stops a sync between its transactions; the transaction in
  progress rolls back, and the next sync redoes its users.
- **Group memberships:** Active Directory changes the group, not the user, when a user joins or
  leaves it, so changed-users syncs do not see membership changes; full syncs and logins do.
- **Directory size:** the users of one sync are read into memory at once (paged by the
  directory when `page_size` is set).

## Edit modes

`Federations::locked` says what the realm leaves to a user's provider (`Locked`): the username,
the user attributes the provider's mappers set (`UserFederation::managed`, LDAP mappers'
`EntryMapper::sets`) and the password.

| Keycloak `editMode` | Kikkuroku |
|----------|-------------|
| `READ_ONLY`: the user model is read-only where mappers map it; password updates fail | `ReadOnly`: the locked attributes are read-only wherever the user profile applies (admin API, account API, `update-profile`, `verify-profile`, `update-email` and its link), whatever the profile's permissions say; the password is not changed |
| `WRITABLE`: changes go to the directory | `Writable`: the attributes the mappers write back (`EntryMapper::writes`: user attribute and full name mappers) are edited in the realm and written to the entry before the realm stores them (`Federations::write_profile`); the username and the attributes no mapper writes back (hardcoded, membership) stay locked. Passwords go to the directory (`Federations::write_password`): Password Modify, or `unicodePwd` for Active Directory, after the realm's policy accepted them; the realm keeps no hash. Role and group memberships go to group entries where a membership mapper's `edits` say so (see Membership translation); users are created and deleted there (below) |
| `UNSYNCED`: changes stay local | `Unsynced`: nothing is locked; the realm keeps its own copy after the import: refreshes leave the profile alone, grants and the enabled state still follow the directory, and a local password is checked instead of the directory's |

- **Profile:** `UserProfile::with_locked` makes attributes read-only (`ReadOnly` access, a
  `readOnly` field error when an admin or account request submits other values, ignored in
  login forms). Profile metadata (admin `GET /users/{id}/profile`, account `GET /account`)
  shows them read-only. An empty locked attribute the profile requires does not block
  `verify-profile`.
- **Writes:** a mapper writes back only what changed (`EntryMapper::written`), the account
  controls mapper the disabled flag; all changes of one save go in one modify. A write the
  directory refuses is a 400 in the admin and account APIs and the policy message on the
  password page; an unreachable directory is a 502 or an error page, and nothing is stored.
  `write_profile` runs on every save of a writable provider's user: admin and account profile
  updates, `update-profile`, `verify-profile` and `update-email`.
- **New users:** a user created in the realm (registration, admin `POST /users`, a broker's
  first login) gets an entry in the first enabled writable provider with `newUsers: provider`,
  by priority (`Federations::adopt`), and is stored as that provider's user; without one they
  stay local, as Keycloak does when no provider has `syncRegistrations`. The entry is named by
  its RDN
  attribute (value escaped as RFC 4514 asks) under the users' DN, with the user object classes,
  the username and what the mappers write; object classes that need more attributes
  (`inetOrgPerson` needs `cn` and `sn`) need mappers writing them, such as a full name mapper.
  With Active Directory, which adds accounts disabled, the account controls mapper enables the
  new account right after the add. Registration then writes the password to the provider.
  A brokered user's entry has no password, the user signing in at their identity provider, as
  with Keycloak's `addUser` from a first broker login.
- **Deleted users:** deleting a writable provider's user (admin `DELETE /users/{id}`, account
  deletion) deletes the entry first (`Federations::delete_user`); an entry already gone is no
  error. For read-only and unsynced providers only the realm's copy is deleted, as in Keycloak,
  and the next login or sync imports the user again.
- **Passwords to change** (Active Directory, with the account controls mapper): a `pwdLastSet`
  of `0` or an expired password puts `update-password` among the required actions of a
  writable provider's user at each refresh, and takes it away once the directory no longer
  asks; other providers' users are left alone. The other way, saving a user with
  `update-password` writes `pwdLastSet` `0`, and saving one without it writes `-1` (now), unless
  the account may have no password (`PASSWD_NOTREQD`), as for an account the realm created and
  has not set a password for yet. A new password clears `PASSWD_NOTREQD` and `PASSWORD_EXPIRED`
  and sets `pwdLastSet` to now (`EntryMapper::password_set`), as Keycloak's `passwordUpdated`
  does. `Federations::write_password` takes the user as the realm stores them afterwards: a
  temporary password set by an admin keeps `update-password` and so writes `pwdLastSet` `0`;
  the `update-password` action drops it first.
- **Read-only passwords** (read-only providers): the admin API refuses
  `PUT /users/{id}/password` with 409 (`error-federated-password`), and `password-hash` for every
  federated user whose password the realm does not keep; `update-password` shows
  `readOnlyPasswordMessage` and stays pending, also at the end of a reset-credentials flow, so
  an e-mailed link does not sign in a directory user who did not change their directory
  password. Keycloak fails the same way with a model exception.

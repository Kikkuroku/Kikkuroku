# M16 — user profile & LDAP federation

The user profile parts of M16 (requested scopes and `verify-profile`, groups and input hints,
configuration checks and unmanaged attributes) are described with the rest of the user profile
in [m7-user-profile.md](m7-user-profile.md). This document covers user federation
(`kc-federation`) and LDAP (`kc-federation-ldap`).

## Directory connection

`kc_model::LdapConnection` says where and how the realm reaches a directory;
`kc_federation_ldap::LdapDirectory` is its adapter on `ldap3` (tokio, rustls with `aws-lc-rs`)
behind the `Directory` port (search, password check, connection check).

| Keycloak (`LDAPConfig`, component config) | keycloak-rs |
|----------|-------------|
| `connectionUrl`, several URLs separated by spaces | `urls: Vec<LdapUrl>` (`ldap://host[:port]`, `ldaps://host[:port]`), tried in order until one connects |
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
  unauthenticated bind, which succeeds, so it is refused before any request. Invalid
  credentials answer `false`; other refusals are errors.
- **Filters** are typed (`Filter::{Equals, Present, And, Or, Not, Raw}`) and escape assertion
  values as RFC 4515 asks (`*`, `(`, `)`, `\`, NUL), so user input cannot change a filter's
  structure; `Raw` is for filters administrators configure, written as given.
- **Distinguished names** (`LdapDn`) are `type=value` pairs whose escapes RFC 4514 allows: `\`
  before a special character or two hex digits; entries and password checks take them typed,
  so an empty name never reaches a bind.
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

| Keycloak (`LDAPStorageProviderFactory` config) | keycloak-rs (`LdapFederation`) |
|----------|-------------|
| `enabled`, `priority` | `enabled`, `priority` (ascending) |
| connection keys (see above) | `connection: LdapConnection` |
| `usersDn`, `searchScope` (`1` one level, `2` subtree; subtree when unset) | `users.dn`, `users.scope: LdapScope::{OneLevel, Subtree}`, subtree by default |
| `userObjectClasses` (comma-separated) | `users.object_classes: Vec<LdapAttribute>`, at least one |
| `customUserSearchFilter` | `users.filter`, a filter as written |
| `usernameLDAPAttribute`, `rdnLDAPAttribute`, `uuidLDAPAttribute` | `users.username_attribute`, `users.rdn_attribute`, `users.uuid_attribute` (`LdapAttribute`: a descriptor or a numeric OID) |
| `editMode` (`READ_ONLY`, `WRITABLE`, `UNSYNCED`) | `edit_mode: FederationEditMode::{ReadOnly, Writable, Unsynced}` |
| `vendor` (`ad`, `rhds`, `tivoli`, `edirectory`, `other`) | `vendor: LdapVendor::{ActiveDirectory, Other}`: the others only differ by their UUID attribute, which is configured |
| `trustEmail` | `trust_email` |
| `importEnabled` (no-import mode) | not ported: users are always imported (decision 14) |
| `cachePolicy`, `evictionDay`, ... | not ported: imported users are refreshed from the directory instead |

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

`kc-federation` holds the `UserFederation` port (find a user by username or e-mail, get one by
their external id, check a password, check the connection) and `Federations`, the kinds of
provider the server knows by provider id. The server registers
`kc_federation_ldap::LdapUserFederation` as `ldap`; logins reach the registry through the flow
context (`LoginService::with_federations`).

| Keycloak | keycloak-rs |
|----------|-------------|
| `UserStorageProvider`, `UserLookupProvider`, `CredentialInputValidator` | `UserFederation` (`find`, `get`, `authenticate`, `check`) |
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
  found again by its UUID). Failures count towards brute-force protection like local ones;
  expiry and rehashing are the directory's. Users of a disabled or deleted provider have no
  valid password, so they get the invalid-credentials answer where Keycloak reports a disabled
  account. Users of an unsynced provider who have a local password are checked against it
  alone; Keycloak tries the provider first, then the local credential.
- **Unreachable providers** are passed over with a warning: lookups go on at the next provider,
  an imported user keeps their copy, and their password is refused as invalid without counting
  as a failure. A provider's user whose username or e-mail clashes with another user of the
  realm is passed over the same way. Keycloak fails the login with an error page in both cases.
- **Profile:** until mappers configure them, LDAP providers read the e-mail from `mail` and the
  names from `givenName` and `sn`. Keycloak's default mappers read `mail` and `sn` too, but the
  first name from `cn` unless `cn` names the entries. The e-mail counts as verified with
  `trust_email`, or when it is the address the user had verified.
- **Searches** join the user object classes, the configured filter and the condition with
  AND; several matching entries refuse the lookup, as Keycloak's `getFirstResult` does.
- **Active Directory:** with the `ActiveDirectory` vendor and `objectGUID` as the UUID
  attribute, the GUID is read as bytes and written the way Keycloak and Windows write it (the
  first three groups byte-reversed); entries are found again by those bytes, escaped in the
  filter.
- **Other lookups** (admin user searches, CIBA login hints, token exchange subjects, X.509 user
  mapping) see users already imported; Keycloak also asks the providers there. Sync jobs fill
  the realm ahead of logins.
- **Not yet:** read-only enforcement (profile edits, password changes and resets of users of
  read-only providers are not refused yet), writable mode, mappers and sync jobs.
- **Tests:** `Federations` against the in-memory store with `kc_federation::testkit`'s
  `FakeFederation` (`kc-federation/tests/integration`); logins of federated users in
  `kc-authn/tests/integration/federation.rs`; `LdapUserFederation` against the OpenLDAP
  container.

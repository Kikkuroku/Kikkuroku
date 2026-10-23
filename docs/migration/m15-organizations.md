# M15 — organizations

Organizations are the customers of a realm: they share its clients, roles, flows and settings,
and bring their own members, e-mail domains and identity providers. Platform tenants stay the
hard isolation layer; a tenant owns realms, a realm holds organizations.

## Admin API

| Keycloak | keycloak-rs (below `/admin/v1/realms/{realm}`) |
|----------|-----------------------------------------------|
| `GET /organizations` (`search`, `exact`, `q`, `first`, `max`, `briefRepresentation`), `GET /organizations/count` | `GET /organizations` (`search`: substring of name or alias), sorted by name, paged with `next`; no count, no attribute query |
| `POST /organizations`, `GET/PUT/DELETE /organizations/{id}` | same; `view-realm` to read, `manage-realm` to change |
| `OrganizationRepresentation` with `domains` as a list of `{name, verified}` and `identityProviders` as full IdP representations | `domains` keyed by domain name (`{"verified", "identityProvider", "autoRedirect"}`) and `identityProviders` keyed by IdP id (`{"autoMembership", "membershipType"}`); `attributes` as everywhere else |
| IdP linking: `POST/GET/DELETE /organizations/{id}/identity-providers[/{alias}]`; the domain and the redirect on e-mail match are settings of the IdP | part of the organization document: an IdP is linked by listing it in `identityProviders`; the IdP for a domain and the redirect switch live on the domain |
| `POST /organizations/{id}/members` (the user id as body) | `PUT /organizations/{id}/members/{user}?membershipType=unmanaged\|managed`; `manage-users` |
| `GET /organizations/{id}/members` (`search`, `exact`, `membershipType`, `first`, `max`) | `GET /organizations/{id}/members`: `{"user", "membershipType"}`, sorted by user id, paged; `view-users`; no filters yet |
| `DELETE /organizations/{id}/members/{member}` | same |
| `GET /organizations/members/{member}/organizations` | `GET /users/{id}/organizations`, sorted by name; `view-users` |
| `PUT /organizations/{id}/members/{member}/membership-type` | not done yet; adding a member again with another type is a 409 |
| `/organizations/{id}/members/invite-user`, `invite-existing-user` | not done yet |

## Organization groups

Groups of an organization use the same handlers as realm groups, below
`/organizations/{id}`; an owner (the realm or one organization) decides which groups a route
sees and which users may join them.

| Keycloak | keycloak-rs (below `/admin/v1/realms/{realm}/organizations/{id}`) |
|----------|-----------------------------------------------|
| `GET /groups` (`search`, `q`, `exact`, `populateHierarchy`, `subGroupsCount`, `briefRepresentation`) | `GET /groups` (`search`, paged): top-level groups |
| `POST /groups` (with an `id`: moves the group to the top level), `POST /groups/{group}/children` | `POST /groups`, with `parentId` for subgroups; moving is a `PUT` with another `parentId`, as for realm groups |
| `GET/PUT/DELETE /groups/{group}`, `GET /groups/{group}/children` | same |
| `GET /groups/group-by-path/{path}` | `GET /group-by-path/{path}` |
| `/groups/{group}/role-mappings/realm`, `.../clients/{client}` | `GET /groups/{group}/role-mappings`, `PUT/DELETE .../role-mappings/{role}`, realm and client roles alike |
| `GET /groups/{group}/members` | same, by username, paged |
| `PUT/DELETE /groups/{group}/members/{user}` (400 for non-members, 409 when already in the group) | `PUT/DELETE /members/{user}/groups/{group}`, as `/users/{id}/groups/{group}` for realm groups; 404 for users who are not members, joining is idempotent |
| `GET /members/{member}/groups` | same, with paths |

- Realm group routes never show organization groups, and an organization's routes show only
  its own groups. A group, parent or member of another owner is a 404 (a foreign `parentId` a
  field error), so the same names may exist in the realm and in every organization.
- Organization groups take shared realm and client roles; their members hold them like the
  roles of realm groups (`/users/{id}/role-mappings/effective`, tokens).
- Keycloak checks `view-organizations`/`manage-organizations` (or `manage-realm`) plus user
  permissions. Here groups and memberships are user administration (`view-users`/
  `manage-users`) for realm and organization groups alike; dedicated organization roles come
  with delegated organization administrators.
- Admin events use `Group`, `GroupMembership` and `RoleMapping` with paths below
  `organizations/{id}/`, where Keycloak has `ORGANIZATION_GROUP` and
  `ORGANIZATION_GROUP_MEMBERSHIP`.

## Semantics

- Creating an organization is refused (409) while the realm has `organizationsEnabled` off.
  Existing organizations stay readable and their members manageable, so switching the feature
  off loses nothing.
- Names, aliases and domains are unique within the realm (409). Domain names are normalized
  (lowercase, no trailing dot) as everywhere else.
- The alias cannot change after creation (field error on `alias`): tokens and login hints name
  organizations by it.
- A domain's `identityProvider` must be one of the organization's linked IdPs, and
  `autoRedirect` needs one; linked IdPs must exist. Violations are field errors on
  `domains.{domain}.identityProvider`, `domains.{domain}.autoRedirect` and
  `identityProviders.{id}`. `PUT` replaces domains and links as a whole.
- Membership is user management, so members need `view-users`/`manage-users`, while the
  organization itself is realm configuration (`view-realm`/`manage-realm`). An organization's
  customer administrators get delegated rights later in M15.
- Administrators may add members as `managed`, binding the user's lifecycle to the
  organization; Keycloak creates managed members only through the organization's IdPs. Adding
  an existing member again with the same type changes nothing; another type is a 409. Service
  accounts cannot be members (409).
- Removing an unmanaged member also takes the user out of the organization's groups. Removing
  a managed member deletes the user, and deleting an organization deletes its managed members,
  as in Keycloak.
- Admin events: `Organization` (`organizations/{id}`) and `OrganizationMembership`
  (`organizations/{id}/members/{user}`); users deleted with a managed membership or with their
  organization are recorded as `User` deletions in the same transaction.

## Not done yet

- Invitations, delegated organization administrators with `view-`/`manage-organizations`,
  organization-owned roles, changing a member's membership type.
- Identity-first routing by e-mail domain, brokered logins adding members, the `organization`
  scope forms and selection page.
- An IdP linked to at most one organization is not enforced yet.
- Organizations in realm documents (export/import).

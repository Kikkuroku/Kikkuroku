---
title: "M15 - organizations"
sidebar:
  label: "M15 - Organizations"
  order: 15
---

Organizations are the customers of a realm: they share its clients, roles, flows and settings,
and bring their own members, e-mail domains and identity providers. Platform tenants stay the
hard isolation layer; a tenant owns realms, a realm holds organizations.

## Admin API

| Keycloak | Kikkuroku (below `/admin/v1/realms/{realm}`) |
|----------|-----------------------------------------------|
| `GET /organizations` (`search`, `exact`, `q`, `first`, `max`, `briefRepresentation`), `GET /organizations/count` | `GET /organizations` (`search`: substring of name or alias), sorted by name, paged with `next`; no count, no attribute query |
| `POST /organizations`, `GET/PUT/DELETE /organizations/{id}` | same; see [Permissions](#permissions) |
| `OrganizationRepresentation` with `domains` as a list of `{name, verified}` and `identityProviders` as full IdP representations | `domains` keyed by domain name (`{"verified", "identityProvider", "autoRedirect"}`) and `identityProviders` keyed by IdP id (`{"autoMembership", "membershipType"}`); `attributes` as everywhere else |
| IdP linking: `POST/GET/DELETE /organizations/{id}/identity-providers[/{alias}]`; the domain and the redirect on e-mail match are settings of the IdP | part of the organization document: an IdP is linked by listing it in `identityProviders`; the IdP for a domain and the redirect switch live on the domain |
| `POST /organizations/{id}/members` (the user id as body), `PUT /organizations/{id}/members/{member}/membership-type` | `PUT /organizations/{id}/members/{user}?membershipType=unmanaged\|managed` adds the user or changes the type; idempotent |
| `GET /organizations/{id}/members` (`search`, `exact`, `membershipType`, `first`, `max`) | `GET /organizations/{id}/members`: `{"user", "membershipType", "admin"?}`, sorted by user id, paged; no filters yet |
| `DELETE /organizations/{id}/members/{member}` | same |
| `GET /organizations/members/{member}/organizations` | `GET /users/{id}/organizations`, sorted by name; `view-users` |
| FGAP v2 permissions on single organizations | `PUT /organizations/{id}/members/{user}/administration` (`{"access": "view"\|"manage"}`) makes a member an admin of its organization, `DELETE` ends it; see [Organization admins](#organization-admins) |
| `POST /organizations/{id}/members/invite-user` (form: `email`, `firstName`, `lastName`, `clientId`), `invite-existing-user` (form: user id) | `POST /organizations/{id}/invitations` (`{"email", "firstName"?, "lastName"?, "clientId", "redirectUri"?}`) for new and existing users alike; see [Invitations](#invitations) |
| `GET /organizations/{id}/invitations` (`status`, `email`, `search`, `firstName`, `lastName`, `first`, `max`) | same with `status` (`pending`, `expired`), by e-mail, paged |
| `GET/DELETE /organizations/{id}/invitations/{invitation}`, `POST .../resend` | `GET/DELETE /organizations/{id}/invitations/{invitation}`, `POST .../resends` |

## Organization groups

Groups of an organization use the same handlers as realm groups, below
`/organizations/{id}`; an owner (the realm or one organization) decides which groups a route
sees and which users may join them.

| Keycloak | Kikkuroku (below `/admin/v1/realms/{realm}/organizations/{id}`) |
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
- Admin events use `Group`, `GroupMembership` and `RoleMapping` with paths below
  `organizations/{id}/`, where Keycloak has `ORGANIZATION_GROUP` and
  `ORGANIZATION_GROUP_MEMBERSHIP`.

## Permissions

`realm-management` gains `view-organizations` and `manage-organizations` (Keycloak 26 also has
them; `query-organizations` is left out like the other `query-*` roles). They cover the
organizations area only: unlike Keycloak, `manage-realm` does not grant them, and they grant
nothing outside organizations. `realm-admin` includes both.

| Operation | Needs |
|-----------|-------|
| List, create, update, delete organizations | `view-organizations` / `manage-organizations` |
| Read one organization; its members; its groups, their members and role mappings | `view-organizations`, or administering that organization |
| Organization groups and their members; removing members (managed ones are deleted); appointing and dismissing admins | `manage-organizations`, or administering that organization with `manage` |
| Adding an existing user, changing a membership type, granting roles to organization groups, linking a provider that makes managed members | `manage-organizations` and `manage-users` |
| A user's organizations (`/users/{id}/organizations`) | `view-users` |

Adding existing users, changing membership types and granting roles also need `manage-users`
because they reach beyond the organization: a user pulled into an organization is exposed to
its admins, a managed member is deleted with its membership, and a role granted to a group is
held by every member.

## Organization admins

Keycloak delegates single organizations through fine-grained admin permissions (FGAP v2). Here
a member can be made an admin of its own organization, so a customer's administrators manage
their organization from their application, with tokens of the realm itself:

- `view` reads the organization, its members, its groups and its theme; `manage` also manages
  the groups and their members, removes members, appoints or dismisses admins of the
  organization and changes its theme.
  Neither can change the organization (domains, identity providers), delete it, add existing
  users, change membership types or grant roles.
- Admins act through tokens of the administered realm whose client has full scope; the
  administration cannot be narrowed by a client's role scope like admin roles can, so clients
  without full scope do not carry it. Tokens of the admin realms never do.
- The administration ends with the membership. Admin events record the admin as the actor.

## Organization themes

Keycloak picks a theme per organization only through extensions. Here an organization has typed
theme settings over its realm's (m7-browser-login.md, decision 6), so a customer's logins show
its brand:

- `Organization::theme` (`OrganizationTheme`): `layout`, `seed`, `logo` and `panel`, each optional.
  What it leaves unset is the realm's (`OrganizationTheme::over`).
- `GET/PUT /organizations/{organization}/theme` reads and replaces the layout and colour. The
  images show read-only and a `PUT` keeps them; a `PUT` with nothing returns everything to the
  realm.
- `PUT/DELETE …/theme/{logo,panel}` upload and remove images, with the realm's checks (format by
  `Content-Type` and first bytes, at most 2 MiB).
  - Images are stored for their owner (`ImageOwner::Organization`, the column
    `theme_images.organization_id`) and deleted with the organization.
  - Changing one deletes the organization's images its theme shows no more; the realm's images
    are untouched.
- Reading needs `view-organizations` or the organization's `view`; changing needs
  `manage-organizations` or its `manage`, so organization admins brand their own organization
  and no other.
- Pages of a login for an organization show its theme. The login is for one when its
  authorization request names it (`organization:<alias>` scope) or identity-first login found
  it by the user's domain (`Login::organization`). This applies only while the realm has
  organizations on, the organization is enabled and its theme sets anything.
  - The page shows the settings over the realm's, and the organization's name in place of the
    realm's (the logo's `alt` when it has one).
  - It loads its files below the organization (`…/resources/organizations/{id}/{digest}/…`):
    the theme's assets, the stylesheet of the shown settings, and the shown logo and panel,
    each the organization's own or else the realm's.
  - An organization deleted or disabled since the page was shown makes those paths answer
    with the realm's files, so open pages never break.
- Realm documents do not carry themes.

## Invitations

An invitation names an e-mail address, optionally a name, and its target: a client of the
realm and one of that client's redirect URIs, where the invitee lands after joining (the given
`redirectUri`, else the organization's `redirectUrl` when the client has it, else the client's
only redirect URI; anything else is a field error). Keycloak defaults to the `account` console
and resolves the target from the client's base URL; there is no account console yet, and only
registered redirect URIs are trusted.

- Making an invitation needs `manage-organizations` or a `manage` admin of the organization:
  inviting is how organization admins bring people in, since they cannot add existing users.
  The invitee decides by accepting.
- It is refused (409) while the realm has organizations off, the organization is disabled,
  the address belongs to a member already, or the address has a pending invitation (resend it
  instead). An expired invitation for the address is replaced.
- Invitations last as long as action links an administrator sends
  (`tokens.actionTokens.adminIssuedSeconds`); resending renews pending and expired ones alike.
  An invitation is sent again at most once per 30 seconds (`RESEND_COOLDOWN`, the cooldown of
  the login pages' e-mailed links), counted from when it was made or last resent; sooner is
  refused (409, `error-resent-too-soon`). Keycloak resends as often as it is asked.
  One address gets at most 5 invitation e-mails per hour from a realm, first sends and resends
  of all its organizations together (`RecipientLimit`, by default 5 per hour, counted in the
  single-use store all instances share); beyond that inviting and resending answer 429
  `error-too-many-invitations` with `Retry-After`.
  An organization holds at most 200 pending invitations (`error-too-many-pending-invitations`)
  and sends invitations to at most 50 new addresses per hour, resends not counted
  (`error-too-many-invited-addresses`); both answer 429 with `Retry-After`. The numbers are
  the server's `mail_limits` (`per_recipient`, `pending_invitations`, `invited_addresses`,
  `period_secs`). The address rate is counted like the per-address limit, for all instances;
  the pending count is read in the request's transaction, so two instances inviting at the
  same moment can exceed it by the invitations in flight. Keycloak has no such limits.
  Revoking deletes the invitation, which makes its links useless. The purge job deletes expired
  invitations: an expired one is listed until the next run, and inviting the address again
  after it makes a new invitation.
- The admin API queues invitations through the `InvitationDelivery` port in the request's
  transaction and flushes it after the commit. The server renders them into the e-mail outbox
  (see [m11-email.md](m11-email.md)), sent through the realm's mail settings, in the invitee's language when they have an
  account, with the template `organization-invitation`; a realm without mail settings refuses
  invitations (409), as does an admin API without a delivery.
- The mailed link carries an `org-invite+jwt` token (HS512, like action tokens): the issuer,
  the client (`azp`), the organization (`org`) and the invitation (`inv`), expiring with the
  invitation. It holds no user and no address: the stored invitation is the authority, so
  revoking or accepting it ends every link. Keycloak's token names the user or the address.
- Admin events use the resource `OrganizationInvitation`: `create`, `delete`, and `action` on
  `.../invitations/{id}/resends`. Keycloak records `ORGANIZATION_MEMBERSHIP` actions.

Accepting (Keycloak's `InviteOrgActionTokenHandler` and its registration link):

- Opening the link starts a login for the invitation's client with the invited address as
  `login_hint`: the registration form, its address filled in, when no account has the address
  (also when the realm does not offer registration otherwise: the invitation is the permission),
  else the sign-in. Switching between the two keeps the invitation; a browser that is signed in
  already goes straight to the question below.
- A login an invitation started registers an account for the invited address only (session
  note `invited-address`, kept when switching flows): another address is refused on the form's
  e-mail field with `invitationForAnotherAddressMessage` and no account is made. One
  invitation therefore yields at most the invitee's account, also in realms without
  self-registration. Keycloak pre-fills the address and lets the form change it.
- Once the flow and the required actions are done, the user must have the invited address,
  verified, or be the account this very login registered with it; anyone else gets
  `invitationForAnotherAddressMessage` and the invitation stays. An account that only claims
  the address (never verified it) is not the invitee and is not offered the sign-in: the
  address selects accounts that verified it. Keycloak matches any account with the address.
- Opening the link proves the invited address the opener's. An account holding that address
  unverified loses it at that moment (`release_unverified`): its username, credentials,
  sessions and memberships stay, the address is gone, and `update_email` is recorded for it
  with `previous_email` and `reason: unverified_claim_released`; the invitee then registers.
  Where the account cannot be without the address (the e-mail is the username, the profile
  requires one, as the default profile does, or a user federation provider owns the account)
  the link shows
  `authenticationFailedMessage` and nothing changes. A page asks
  whether to join the organization, also after a fresh login (Keycloak asks only when the
  browser was signed in already).
- Joining adds an unmanaged membership, verifies the invited address (the invitation reached
  the user there), deletes the invitation, signs the browser in and redirects to the
  invitation's redirect URI without an authorization code: the application signs the user in
  as usual, through the new single sign-on session. Declining ends the login and keeps the
  invitation.
- Login events `JOIN_ORGANIZATION` (with `org_id`) and `LOGIN` are recorded (Keycloak:
  `INVITE_ORG`).
- Links of revoked, expired or accepted invitations, of disabled organizations or clients, and
  of realms with organizations off show the expired-link page.

## Organization scope

The built-in client scope `organization` carries the `organization` claim (aliases by default,
or objects with ids and attributes). Client scopes have a typed `parameter`: `organization`
lets the scope be requested as `organization:<argument>`; scopes without one refuse arguments
(`profile:x` stays `invalid_scope`). Keycloak recognises its organization scope by name and
handles dynamic scopes separately.

| Requested | Token is about |
|-----------|----------------|
| `organization` (or the scope as a default scope) | the user's only organization; with several, the one the user chooses on a page asking for it (`interaction_required` with `prompt=none`); none without memberships |
| `organization:<alias>` (repeatable) | those organizations; a user who is no member of one gets `access_denied` |
| `organization:*` | every organization of the user |

- The choice is made once the user is known and the required actions are done, before consent,
  and kept as a note of the client session, so refresh tokens and userinfo keep it. Tokens of
  logins that did not ask the scope (client credentials, the JWT bearer grant) name every
  organization of the user.
- A token made from another token keeps to the organizations of the login behind that token:
  token exchange (access, ID and refresh tokens, and the tokens an impersonation starts or
  ends with) and the `uma-ticket` grant (the requesting party token and the claims its
  policies read) take the selection of the subject token's client session. The `scope` claim
  names only `organization`, so an argument in the exchange's own `scope`
  (`organization:<other>`, `organization:*`) neither widens nor changes it. An exchange for a
  refresh token writes the selection into the requesting client's session; when that session
  already has one, it keeps the organizations both name, so its later refreshes stay as
  narrow. Subject tokens without a session (service accounts) are not limited.
- The `scope` of issued tokens names `organization` without the argument (Keycloak repeats the
  requested form).
- Realms with organizations off put no organization into tokens.

The claim's format is `{"style": "aliases"}` (an array of aliases) or
`{"style": "detailed", "details": [...]}`: an object keyed by alias whose entries hold the
chosen details:

| Detail | Member of the entry |
|--------|---------------------|
| `id` | `id` |
| `attributes` | each attribute of the organization |
| `groups` | `groups`: paths of the organization's groups the user is a direct member of |
| `roles` | `realm_access.roles` and `resource_access.<client>.roles`: the roles the organization's groups (and their ancestors) grant, expanded through composites, as far as the token carries them |

Keycloak adds groups and their role mappings through a separate mapper ("Organization Group
Membership", `addGroupRoleMappings`) that writes into the organization claim and does not limit
the roles to what the client may carry; here they are details of the same mapper and roles
outside the token's grant (a client without full scope) stay out.

## Identity-first login

The browser flow's `organization` sub-flow holds the `organization` authenticator directly;
Keycloak wraps it in a conditional sub-flow with "user configured", which here would never run
before the user is known. The step is skipped in realms with organizations off or without any
organization, and when the user is known already (single sign-on).

- It asks who is signing in (a `login_hint`, e.g. an invitation's address, answers for them).
- The organization is the one the request names (`organization:<alias>`), else the one owning
  the domain of the address typed. A plain username names no organization.
- The browser goes to an identity provider of that organization when the typed domain is
  verified and redirects (`autoRedirect`) to a provider. Unverified domains never redirect,
  since they could send anybody's logins to a provider of the organization's choosing.
- Anyone else goes on to the password form with their name filled in. When the step found an
  organization, the following pages are for it (session note `organization`) and offer its
  identity providers.
- No account is looked up: the answer depends on the name typed and on the organizations'
  own data only, so a known account, an unknown name, a member and an account that signs in
  only through a provider all get the same answer, at the same cost. Users without a
  password reach their provider through the button the page offers.

The step's configuration widens or narrows the routing (none of it exists in Keycloak, whose
`organization` authenticator only has `requiresUserMembership`):

| Key | Effect |
|-----|--------|
| `route_single_provider` | without another destination, the organization's only provider that allows logging in |
| `excluded_users` | names as typed (`##`-separated, any case) that are never routed and get no organization, e.g. break-glass accounts |
| `verified_domains_only` | the organization of an address is found only through a verified domain |

The destination is, in order: the provider a verified domain redirects to, the single
provider. Routing by per-account state (a home provider attribute, linked identities, the
user's only membership or stored address) was removed in 0.1.1: it told known accounts,
members and provider-only accounts apart from unknown names before anyone authenticated.

While the realm has organizations on, login pages offer buttons for the identity providers
linked to no organization, and for those of the organization the login is for: the one
identity-first login found, else the one the request names. Providers of other organizations
never show. Keycloak shows every organization's public providers until an organization is
known, unless each one is configured to hide (`kc.org.broker.public` off or "hide on login page
when organization unknown"), and on the identity-first page of an unknown user in an
organization with public providers only those, without the registration link; here neither
applies.

Flows can depend on organizations through the `conditional-organization-attribute` condition
(m7-authenticators.md): e.g. a sub-flow asking for a second factor when the user's
organization has `mfa` set to `required`. Once the user is known only their own organizations
count; the one the login names narrows them when the user is a member of it. Keycloak has no such
condition.

Signing in through an identity provider that organizations link with `autoMembership` makes
the user a member of each of them (enabled ones), both for new accounts and after linking an
existing one; existing memberships stay as they are. The link's membership type applies only
to an account that this first broker login created: an account that existed before, linked
now or earlier, joins as `unmanaged`, because a managed member is deleted with its
membership and an organization must not come to own accounts it did not bring. Keycloak
does this in the first broker login flow (`idp-add-organization-member`) and makes every
such member managed.

Setting a link that makes managed members (`autoMembership` with `membershipType: managed`),
on a new organization or on one whose link did not do so before, needs `manage-users` besides
`manage-organizations`, like adding an existing user as a managed member: 403 otherwise.
Memberships made before this rule stay as they are; operators should review managed
members that links created from accounts older than the link.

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
- Administrators may add members as `managed`, binding the user's lifecycle to the
  organization; Keycloak creates managed members only through the organization's IdPs. Adding
  an existing member again with the same type changes nothing; another type changes it.
  Service accounts cannot be members (409).
- Removing an unmanaged member also takes the user out of the organization's groups. Removing
  a managed member deletes the user, and deleting an organization deletes its managed members,
  as in Keycloak.
- Organizations are flat, as in Keycloak: no organization has a parent. Structure within an
  organization comes from its groups.
- Admin events: `Organization` (`organizations/{id}`) and `OrganizationMembership`
  (`organizations/{id}/members/{user}`, appointments below `.../administration`); users deleted
  with a managed membership or with their organization are recorded as `User` deletions in the
  same transaction.

## Membership events and the account API

| Keycloak | Kikkuroku |
|----------|-------------|
| `OrganizationMemberJoinEvent` / `OrganizationMemberLeaveEvent`, provider events for extensions fired whenever a membership is added or removed | login events `join_organization` and `leave_organization` with `org_id`, so listeners and the event store see every membership change: joining through an invitation, a brokered login with automatic membership or an administrator adding the user; leaving when an administrator or organization admin removes the member (also a managed one, who is deleted) or deletes the organization (every member leaves). Changing the membership type records none, nor do realm imports or deleting a user. The admin API records its admin events (`OrganizationMembership`) as well |
| `GET /account/organizations` (`manage-account` or `view-profile`): `id`, `name`, `alias`, `description`, `enabled`, `domains` | `GET /realms/{realm}/account/v1/organizations`: the same, by alias, plus the user's `membershipType` and `admin` (`view`/`manage`); empty while the realm has organizations off |

## Realm documents

Organizations are part of realm documents (m9-export-import.md): `organizations` with their
domains, linked identity providers by alias and groups, and memberships on the users
(`users[].organizations`), so users import in batches after their organizations. Keycloak lists
members on the organization and the linked providers as full provider representations.

## Member e-mail domains

| Keycloak | Kikkuroku |
|----------|-------------|
| `OrganizationMemberValidator` on `email` in every user profile context | checked where profiles are stored: `PUT /account/v1` (400), the update-profile and update-email required actions, admin `PUT /users/{id}` (400 on `email`) and the profile review of the first broker login. Registration has no membership yet and is not checked, as in Keycloak |
| managed members: the address must be in a domain the organization binds to one of the user's home brokers (its providers the user is linked to); one organization, resolved from the session, the membership or the domain | the address must be in a domain that an enabled organization managing the user binds to a provider the user is linked to; every managed membership counts, so no organization has to be resolved |
| profile review (`IDP_REVIEW`): the resolved organization's domains bound to the provider in use | the domains enabled organizations linking the provider bind to it. With `update_profile` `missing` the page shows when the address is outside them; with `never` nothing is checked, as the create step validates no profile |
| wildcard domains, most specific match | exact domains |
| raw message `Email domain does not match any domain from the organization`; `Email not set` for a blank value | message key `error-organization-email-domain`; a missing address passes, the profile decides whether one is required |

No domains bound to the relevant providers means any address. Unmanaged members are not
checked.

## Tests

- Storage contract: `kc-storage/src/testkit/organizations.rs` (organizations, domains and
  links, memberships, invitations) and `groups.rs` (organization groups) run against both
  backends.
- Admin API (`kc-admin-api/tests/integration/`): `organizations` (CRUD, domains and providers,
  members, managed lifecycle, member e-mail domains), `organization_groups`,
  `organization_admins`, `invitations`; `transfers` round-trips an organization and a member
  through realm documents.
- Login (`kc-login/tests/integration/`): `organization_login` (identity-first routing, the
  organization the pages are for, automatic membership, the domain check of the profile
  review), `invitations` (registering or signing in to join, only the invited address,
  declining, links that no longer open).
- Server (`kc-server/tests/integration/`): `organization_scope` (the scope's forms, the
  selection page, claim details, refreshes), `invitations` (e-mail to joining),
  `account_api/organizations` (the list, the domain check), `brokering` (provider buttons per
  organization), and end to end in `upstream_tenant`: a second tenant of the server is the
  identity provider of an organization of the first, whose user is routed there by the domain
  they typed, joins as a managed member and gets the `organization` claim.

## Not done yet

- Organization-owned roles.
- An IdP linked to at most one organization is not enforced yet.
- Wildcard organization domains (`*.example.com`).

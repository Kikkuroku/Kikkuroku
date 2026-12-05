---
title: "M20 - Authorization Services (reduced)"
sidebar:
  label: "M20 - Authorization Services"
  order: 20
---

Keycloak's Authorization Services (`authorization/` in `server-spi` and `services`, the
`ResourceServer`, `Resource`, `Scope`, `Policy` and `PermissionTicket` models, the
`uma-ticket` grant and the Protection API) are ported for clients acting as resource servers
that ask for permission decisions. User-managed access (UMA 2.0: user-owned resources,
permission tickets, sharing and requests) is not ported.

## Model

| Keycloak | Kikkuroku |
|----------|-------------|
| `ResourceServer` (a separate entity whose id is the client's) with `policyEnforcementMode`, `decisionStrategy`, `allowRemoteResourceManagement` | `OidcSettings.authorization: Option<ResourceServer>`: `enforcement` (`enforcing`, `permissive`, `disabled`), `strategy` (how the permissions covering the same access combine), `registration` (`allowed`, `refused`: whether the server manages its resources through the resource registration endpoint). Only OpenID Connect clients act as resource servers; replacing a client through the admin API keeps the settings |
| Enabling authorization creates the server and a default resource, policy and permission; disabling it deletes everything | Nothing is created or deleted with the settings; the resources, scopes, policies and permissions belong to the client and are deleted with it |
| `Resource`: name, display name, `type`, `uris`, scopes, icon, owner, `ownerManagedAccess`, attributes | `Resource`: `name` (unique per server), `display_name`, `kind` (the type), `uris`, `scopes`, `icon_uri`, `attributes`. The server owns every resource: no user-owned resources and no owner-managed access |
| `Scope`: name, display name, icon | `ResourceScope`: `name` (unique per server), `display_name`, `icon_uri`. Deleting a scope removes it from the resources |
| Permissions are policies of type `resource` (resources or a `resourceType`) or `scope` (scopes, optionally of one resource) | `ResourcePermission` is its own entity: `protects` is `Resources(selection)` (every scope of the selected resources) or `Scopes { scopes, resources: selection }`; a selection is `All`, `Only(ids)` or `OfType(type)`. Its `policies` combine by its `strategy`. Deleting a resource or scope it names leaves the permission, which then no longer applies to it |
| Policies belong to a resource server; fine-grained admin permissions (FGAP v2) keep theirs in the `admin-permissions` client | A `Policy` has an `owner`: `Realm` (for admin permissions) or `ResourceServer(client)`. Names are unique per owner, aggregates and permissions only name policies of their owner, so a client's authorization cannot change the policies that decide admin permissions |

## Policies

Resource servers use the policy rules of admin permissions (users, clients, roles, groups, time,
aggregates, positive or negative logic) and three more:

| Keycloak | Kikkuroku |
|----------|-------------|
| Client scope policy: client scopes, each `required` or not | `client_scopes`: every required client scope was granted to the request and at least one of the scopes |
| Organization policy | `organizations`: the user is a member of one of the organizations |
| Regex policy: `targetClaim`, `pattern`, `targetContextAttributes` | `claim`: the claim (a dotted path into nested objects) has a value the whole pattern matches; strings, numbers and booleans match as their text, an array when one of its elements matches. Context attributes are not matched |
| JavaScript policies, deployed as JAR providers | Not ported |

Keycloak nests aggregate policies without a limit. Here aggregates nest at most 8 deep
(`AGGREGATE_DEPTH_LIMIT`; an aggregate of plain policies has depth one) and one aggregate
decides at most 1024 policies (`AGGREGATE_SIZE_LIMIT`), itself included and each policy counted
as often as it is reached through nested aggregates, because policies are compiled and decided
by recursion on the request's worker: an unbounded chain would exhaust its stack and end the
process for every tenant, and aggregates sharing members multiply the decisions of one
evaluation. Writes over a limit are refused (`error-policy-too-deep`,
`error-policy-too-large`), by the admin API, the resource server routes and imports alike.
Policies stored before the limits that exceed them no longer compile: their owner's
permissions deny (the `uma-ticket` grant answers a server error and logs the resource server)
until the aggregates are flattened.

The client scope and claim rules decide on what the request carries: its token's scopes and
claims. Claims are the token's own only when the token was issued to the resource server
itself. Keycloak evaluates the claims of whatever token is presented; here a token issued to
another client is read through the resource server's eyes: the claims are what the mappers of
the resource server and of its default client scopes say about the token's user and session,
under the claims the realm itself wrote into the token (`client_id`, `scope`, `sid`, `exp` and
the like). Otherwise whoever manages the mappers of any client allowed the `uma-ticket` grant
could add a hardcoded claim and satisfy the claim policies of a resource server they do not
manage. A claim policy therefore needs the claim among the resource server's own mappers. The realm's policies decide admin permissions on stored facts and refuse these two
rules; the organization rule works for both, the organizations being read from storage. Realm
documents carry the new rules by natural key: client scopes by name, organizations by alias.

## Evaluation

`kc_authz::protection::Protection` decides, without I/O, for an identity and the access it asks
for:

- **What is asked for:** a resource with every scope of it, some scopes of a resource, or some
  scopes of every resource having one of them; nothing asked for means every resource.
  Resources the server does not have, and resources asked for with none of their scopes, are
  left out.
- **What covers access:** for a resource with scopes, each scope is decided on its own: a
  permission on the resource covers every scope of it, a permission on scopes covers the scopes
  it names of the resources it selects. A resource without scopes is decided by the permissions
  on it.
- **How it is decided:** each covering permission combines its policies by its strategy (a
  missing policy denies, a permission without policies denies); the server's strategy combines
  the covering permissions. With none covering, `enforcing` denies and `permissive` grants;
  `disabled` grants everything without deciding.
- **What comes back:** per resource the decision of the resource or of each scope, with the
  reason (not enforced, uncovered, or each permission's decision and each of its policies'),
  and the granted resources with their granted scopes. Keycloak's permission tickets, pushed
  claims and `claim_token` are not part of it.

## Requesting party tokens

The token endpoint answers the `uma-ticket` grant without tickets: a client asks a resource
server which of its resources and scopes who asks may use.

| Keycloak | Kikkuroku |
|----------|-------------|
| `grant_type=urn:ietf:params:oauth:grant-type:uma-ticket` for any client | Only for clients whose grant types include it; client policies, DPoP and certificate binding apply as to every grant |
| `audience`: the resource server's `client_id` | Same; without it the requesting client has to be the resource server |
| `permission`: `resource#scope`, resources by id or name; `permission_resource_format`, `permission_resource_matching_uri` | `resource#scope,scope`, `resource` or `#scope,scope`, repeatable; resources by id or name, scopes by name or id. URI matching is not ported. Unknown resources answer `invalid_target`, unknown scopes `invalid_scope`, a malformed permission `invalid_request` |
| Who asks: the bearer token of the request, or `subject_token` from a confidential client | `subject_token`: an active access token issued to the requesting client or naming it as audience (a bound token only for its holder, and a public client only its own tokens, as token exchange lets no public client turn another client's token into its own). A delegated token (with `act`) may ask, and the requesting party token names the same delegate in `act`; `may_act` is not carried on. Without one, a confidential client's service account asks for itself. Policies see the user with effective roles, groups and organizations, the client the token was issued to, the token's client scopes, and the claims the resource server's own mappers give the user (the token's claims when it was issued to the resource server). A requesting client that neither holds the token nor is the resource server itself gets the answer, so it is judged as well: it is granted only what the policies grant both the token's client and itself, the second time as the client, with the token's scopes it is bound to and its own id in `client_id` and `azp`. Client, client scope and claim policies thus do not open to a client just because it is in the audience of a permitted client's token. The resource server asking about a request made to it is judged by the token's client alone |
| `response_mode=decision` (`{"result": true}`), `permissions` (the list), otherwise a requesting party token | Same; `response_include_resource_name=false` leaves the resource names out |
| Nothing granted: 403 `access_denied` | 403 `request_denied` (UMA 2.0 Grant section 3.3.6) |
| The token: an access token with `authorization.permissions`: `rsid`, `rsname`, `scopes` | Same claim, in an access token of the requesting client within the subject token's scopes (`scope` narrows them), bound to its session, with the resource server among its audiences; introspection shows the claim |
| `ticket`, `claim_token`, `submit_request`, `rpt` (adding to an earlier token), `response_permissions_limit` | Not ported |
| Event `PERMISSION_TOKEN` | `permission_token` |

## Resource registration

Resource servers manage their resources at `/realms/{realm}/authz/protection/resource_set`
(UMA 2.0 Federated Authorization section 3.2).

| Keycloak | Kikkuroku |
|----------|-------------|
| A protection API token: an access token of the resource server with the `uma_protection` role | A bearer access token of the resource server's own service account (client credentials); the server has to allow registration (`registration: allowed`), otherwise 403 `insufficient_scope` |
| `POST` creates, `GET/PUT/DELETE /{id}` | Same; `POST` answers 201 with the resource, `PUT` 200 with it, `DELETE` 204; an unknown id answers 404 `not_found` |
| Representation: `_id`, `name`, `displayName`, `type`, `uris`, `resource_scopes`, `icon_uri`, `owner`, `ownerManagedAccess`, `attributes` | `_id`, `name`, `display_name`, `type`, `uris`, `resource_scopes` (by name), `icon_uri`, `attributes`; no owner. Unknown members are refused |
| Scopes a resource names that do not exist are created | Same |
| A name in use: 409 | 400 `invalid_request` |
| `GET` lists ids; `name`, `uri`, `owner`, `type`, `scope`, `matchingUri`, `exactName`, `deep`, `first`, `max` | `name` (exact), `uri` (one of the resource's), `type`, `scope`, `deep` (whole resources), `first`, `max`; by name |
| Permission tickets, policies of user-owned resources (`/permission`, `/uma-policy`) | Not ported |

## Admin API

Below `/admin/v1/realms/{realm}/clients/{client}/authorization`; whoever views or manages the
client views or manages its authorization (Keycloak has the separate `view-authorization` and
`manage-authorization` roles).

| Keycloak | Kikkuroku |
|----------|-------------|
| `authorizationServicesEnabled` on the client; `GET/PUT .../authz/resource-server` | `GET/PUT/DELETE` the path itself: `{"enforcement", "strategy", "registration"}`. `PUT` makes an OpenID Connect client a resource server (409 `error-not-openid-connect` for SAML clients), `DELETE` stops it and keeps its data; a client acting as none answers 404 below the path |
| `.../authz/resource-server/scope`, `/resource` | `/scopes`, `/resources`: list by name, create, `GET/PUT/DELETE /{id}` with `ETag`/`If-Match`; resources name their scopes by id |
| `.../authz/resource-server/policy/{type}` | `/policies`: the realm policies' representation and rules, owned by the server; aggregates and permissions only name the server's policies (400 otherwise), a policy still named is not deleted (409 `error-policy-in-use`) |
| `.../authz/resource-server/permission/{resource,scope}` | `/permissions`: `{"name", "description", "protects", "policies", "strategy"}`; `protects` is `{"resources": "all" \| {"only": [ids]} \| {"of_type": "<type>"}}` or `{"scopes": {"scopes": [ids], "resources": <selection>}}`; policies must not be empty |
| `POST .../authz/resource-server/policy/evaluate` | `POST /evaluations` with `{"user", "client", "scopes", "claims", "permissions": [{"resource", "scopes"}]}`: what the permissions decide as for a token of the user issued to `client` (the resource server by default) with those client scopes and claims, per resource and scope, with the reason down to each policy's decision. Writes nothing. Besides `view-clients` (or a permission on the client) the caller must be allowed to view the user, by `view-users` or a fine-grained permission on that user: 403 otherwise, for unknown user ids too, since the answer tells the user's roles, groups and organizations. Keycloak asks for the client only |
| Admin events `AUTHORIZATION_RESOURCE_SERVER`, `AUTHORIZATION_RESOURCE`, `AUTHORIZATION_SCOPE`, `AUTHORIZATION_POLICY` | `authorization_resource_server`, `authorization_resource`, `authorization_scope`, `authorization_policy`, `authorization_permission` |

## Export and import

A client's realm document carries its authorization as resource server under `authorization`:
`enforcement`, `strategy`, `registration`, and its `scopes`, `resources`, `policies` and
`permissions`, referring to each other by name (resources name their scopes, permissions their
resources, scopes and policies, aggregates the server's policies). Policies are written like
the realm's and name users, clients, roles, groups, client scopes and organizations by natural
key. A client without it acts as no resource server; a SAML client with it is refused.

The authorization belongs to its client: a new client gets all of it, an overwritten one has it
replaced, so the entities its document leaves out are deleted (permissions, then policies,
resources and scopes), and a skipped one keeps its own. The server's entities keep their ids
across imports, new ones get ids derived from the client and their name, so importing the same
document again changes nothing. A change below the client reports the client as updated.
Unknown names, aggregates containing themselves or exceeding the limits of nesting and size,
and permissions without policies are refused
at their field (`clients[0].authorization.resources[0].scopes.fly`).

## Storage

The contract is in `kc-storage` (`ResourceScopeRepository`, `ResourceRepository`,
`ResourcePermissionRepository`, the owner on `PolicyRepository`) and the `testkit`
(`resource_scopes`, `resources`, `resource_server_policies`, `resource_permissions`,
`resource_server_cascade`). PostgreSQL keeps the server's rows in their own tables
(`0030_resource_servers`), every row naming its server, so composite foreign keys keep a
resource's scopes, an aggregate's members and a permission's policies within one server. The
policies of resource servers live apart from the realm's (`server_policies`): an older release
running during a rolling update keeps seeing only the realm's.

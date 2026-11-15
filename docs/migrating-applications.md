---
title: "Moving applications from Keycloak"
---

Applications that sign users in through Keycloak's OpenID Connect endpoints keep working against
keycloak-rs: the paths (`/realms/{realm}/protocol/openid-connect/…`, below `/t/{tenant}` in path
mode), discovery, JWKS and the standard claims are the same. What changes is what Keycloak keeps
for compatibility and keycloak-rs leaves out. This guide lists those changes with what to use
instead. The per-milestone notes in `docs/migration/` hold the details.

## Checklist

1. Move the realm in: `POST /admin/realms` with Keycloak's export (`keycloak-compat` feature;
   clients with their secrets, scopes, mappers, roles, groups, users with their password hashes,
   the user profile and the realm's settings;
   [m23](migration/m23-keycloak-compat.md#realm-import)), or as a native realm document
   ([m9](migration/m9-export-import.md)).
2. Replace the password grant (below).
3. Replace wildcard redirect URIs with the exact callbacks (below).
4. Give confidential clients their secrets in the export, or rotate them (below).
5. Replace polling of admin or login events with an event sink (below).
6. Switch clients that read `azp` or `typ` from access tokens to the compatible token profile
   (below).
7. Replace server extensions (SPIs, themes) with their counterparts (below).

## The password grant

The resource owner password grant (`grant_type=password`) is not supported: OAuth 2.1 removes
it, and it hands the user's password to the application. The compatibility profile accepts
`directAccessGrantsEnabled` and reports it as `false`.

- **Applications signing users in** (first-party mobile or desktop apps, scripts acting for a
  person): use **headless login**
  ([m7](migration/m7-browser-login.md#headless-login-not-in-keycloak)). It is a JSON API over the
  same login flows, so required actions, second factors and brute-force protection still apply.
  1. `POST …/protocol/openid-connect/headless/start` with the authorization request (`client_id`,
     `response_type=code`, `redirect_uri`, `scope`, PKCE `S256`).
  2. `POST …/headless/continue` with each challenge's `fields` (e.g. username and password), until
     the answer is `authorized` with a `code`.
  3. Exchange the code at the token endpoint with the PKCE verifier.

  The client has to allow it (`oidc.headlessLogin`). Steps that need a browser, such as
  passkeys, answer `browser_required`.
- **Services acting as themselves:** use the client credentials grant with the client's service
  account, and grant that account the roles the service needs.
- **Services acting for a user** they already hold a token of: use token exchange (RFC 8693,
  [m18](migration/m18-grants.md)).

## Redirect URIs

Redirect URIs match exactly. `*` is not a wildcard, so `https://app.example.com/*` matches no
callback. List every callback the client uses (`oidc.redirectUris`). For preview environments,
register each one, or give each its own client. After logout, `postLogoutRedirects:
also_redirect_uris` (Keycloak's `+`) also allows the redirect URIs. Web origins for CORS match
exactly too.

The one exception is native apps listening on the loopback interface (RFC 8252): a registered
`http://127.0.0.1/callback`, `http://[::1]/callback` or `http://localhost/callback` matches the
same URI on any port, so the app can take whichever port it gets.

## Client secrets

Secrets are stored hashed, so they cannot be read back. `GET /clients/{id}/client-secret`
answers `501` in the compatibility profile.

- A Keycloak export carrying the secrets moves them in as they are, so applications keep theirs.
- Otherwise rotate (`POST /clients/{id}/client-secret`, natively
  `…/secret?gracePeriodSeconds=` to keep the old secret valid meanwhile) and hand the new secret
  to the application. It is shown once.
- Consider `private_key_jwt` or mutual TLS instead of shared secrets.

## Events

There is no need to poll `GET /admin-events` or `GET /events` to react to changes. **Event
sinks** deliver every login and admin event at least once, through an outbox stored with the
change ([m10](migration/m10-observability.md)).

- `[event_webhook]`: each event is posted to a URL and signed as Standard Webhooks
  (`webhook-id` = the event id, so receivers drop duplicates). Realms name the `webhook` sink
  among their event listeners.
- WebAssembly components and compiled-in extensions can be sinks too
  ([m24](migration/m24-wasm-extensions.md)), e.g. to publish to a message broker.

The admin event listings remain for audits. They page by cursor, and the compatibility profile
keeps `first`/`max`.

## Tokens

- Access tokens carry `azp` and `typ: "Bearer"` only with the compatible access token profile
  (admin API: `oidc.accessTokenProfile: "keycloak_compatible"`,
  [m6](migration/m6-oidc.md)). Keycloak's adapters and libraries that check `typ` need it.
- Access tokens carry no `nonce`. Keycloak's backwards-compatible nonce mapper is not ported;
  the ID token has the nonce.
- Protocol mappers move in with a Keycloak export ([m23](migration/m23-keycloak-compat.md#realm-import)).
  Script mappers have no counterpart, so the import refuses them. Use a hardcoded or session
  note mapper, or a mapper component.
- Impersonation is a token exchange with `requested_subject`. Its tokens name the impersonator in
  `act`, and session note mappers give the claims applications built for Keycloak extensions read
  ([m18](migration/m18-grants.md#impersonation), [m23](migration/m23-keycloak-compat.md#impersonation)).

## Server extensions

- **SPIs** (authenticators, mappers, event listeners, user storage) do not load. Protocol mappers,
  identity provider mappers, profile validators, event sinks and REST routes can be WebAssembly
  components installed at runtime, or compiled-in Rust extensions
  ([m24](migration/m24-wasm-extensions.md), [extensions.md](extensions.md)).
- **Themes** (FreeMarker, Keycloakify) do not load.
  - Realms choose a layout, a colour, a logo and a panel picture (`/settings/theme`), and
    organizations their own over the realm's.
  - The operator replaces templates and CSS for every realm from a theme directory
    ([m7](migration/m7-browser-login.md), [deploy](../deploy/README.md#login-page-theme)).
- **The admin console** has no counterpart: administer through the admin API, or through the
  compatibility profile's Keycloak paths for tools built against them.

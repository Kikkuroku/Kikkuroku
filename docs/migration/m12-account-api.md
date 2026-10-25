# M12 — account API (`kc-account-api`)

Users manage their own account through a JSON API. There is no account console: applications
build their own pages on the API.

## Access

| Keycloak | keycloak-rs |
|----------|-------------|
| `/realms/{realm}/account` (`AccountRestService`, versions `v1`…, and the account console) | `/realms/{realm}/account/v1` below the tenant (`/t/{tenant}` in path mode), JSON only |
| `account` client (confidential, the console's backend) with the roles `manage-account`, `manage-account-links`, `view-profile`, `view-applications`, `view-consent`, `manage-consent`, `view-groups`, `delete-account` | built-in `account` client without grant types, a role container and the API's audience, with typed roles (`AccountRole`): `view-profile` (read), `manage-account` (change, and read), `delete-account`. Every user gets `view-profile` and `manage-account` through the realm's default roles, as in Keycloak |
| Bearer token whose audience includes `account` and that carries the client's roles (`resource_access.account`); service accounts refused | the same. Tokens get `aud: account` through the `roles` scope's audience resolution when they grant `account` roles. The roles allowed are the user's effective `account` roles that the token's client may carry: all of them with full scope, else those within its role scope. Service accounts' tokens are invalid tokens |
| `Auth.require` / `requireOneOf` per endpoint | each operation names the roles any one of which allows it; the OpenAPI document lists them as `x-required-roles` |
| A realm without the `account` client, or with it disabled: 404 | the same |
| `Cors.builder().checkAllowedOrigins(token)`; preflight with any origin | the same: preflight (`OPTIONS`) is answered for any origin, since it carries no token. Actual answers carry `Access-Control-Allow-Origin` only for the web origins of the token's client (`allowed_origins`), with `Vary: Origin` |
| Errors as `ErrorRepresentation` (`errorMessage`, `field`, `params`) | RFC 9457 problems like the admin API's: `kind`, `detail`, and `errors` with `field`, `code`, `message`, `parameters` |

- `kc-account-api` is a library like `kc-admin-api`. The server mounts its router with an
  `AccountState`: the store, the key rings, the protocol mappers, the event listeners, and the
  `Realms` port, through which the server resolves tenants and issuers.
- The routes and the OpenAPI document come from the same table (`kc-openapi`, shared with the
  admin API). The server serves the document at `/account/v1/openapi.json` when
  `account.openapi` is set; its server URL is every tenant's routes.

## Profile

| Keycloak | keycloak-rs |
|----------|-------------|
| `GET /` (`UserRepresentation` with `userProfileMetadata`; `view-profile` or `manage-account`) | `GET /realms/{realm}/account/v1`: `{"id", "attributes": {name: [values]}, "emailVerified", "metadata": [{"name", "displayName", "group", "multivalued", "access": "read_only"\|"optional"\|"required"}]}`. Attributes and metadata are those the realm's user profile shows in the account context (`ProfileContext::Account`), in display order; hidden attributes are left out |
| `POST /` (`manage-account`), attributes not sent are removed | `PUT` with `{"attributes": {…}}`: the profile as it shall be. Editable attributes left out are cleared, read-only ones may be left out or sent unchanged, and attributes outside the profile are refused by the profile. It answers the account as `GET` does |
| `ValidationException` → 400 with the errors | user profile errors are field errors at `attributes.<name>` (400). A username or e-mail address another user has is a 409 conflict at the same path (`kc_core::taken_identities`, shared with the login pages) |
| `UPDATE_PROFILE` event with `context=ACCOUNT` and `updated_*`/`previous_*` details | `update_profile` with the client, session and address, and `updated_attributes` listing the changed attributes |
| `GET /supportedLocales` | the realm's locales are the `locale` attribute's options in the metadata, when the realm is localized |

## Not done yet

Step-up challenges, credentials, sessions and devices, applications and consents, account
deletion, linked accounts and groups (planned); `manage-account-links`, `view-applications`,
`view-consent`, `manage-consent` and `view-groups` as separate roles (`manage-account` and
`view-profile` cover them); UMA resources and verifiable credentials (not planned).

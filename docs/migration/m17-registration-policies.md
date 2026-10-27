# M17 — client registration, client policies & FAPI 2.0

## Dynamic client registration (RFC 7591, RFC 7592)

| Keycloak | keycloak-rs |
|----------|-------------|
| `/realms/{realm}/clients-registrations/openid-connect` | same path below the realm; `registration_endpoint` in discovery |
| `/clients-registrations/default` (Keycloak representations), `install` (adapter config), SAML entity descriptors | not ported |
| registration access token: a signed JWT, its id stored on the client | `{client id}.{secret}`; the client keeps only the secret's hash (`ClientRegistration::token`) |
| initial access token: a signed JWT, its id names the stored access | `{id}.{secret}` (M8); the access keeps only the secret's hash |

- **Admission:**
  - a request with an initial access token is *authenticated* and uses up one of the token's
    registrations; an invalid one answers `invalid_token` (401);
  - a request without a token is *anonymous*;
  - each kind has its own policies (below);
  - registration with a user's bearer token (Keycloak: `create-client` role) is not ported.
- **What a client gets:**
  - a generated `client_id` (a request naming one is refused);
  - the realm's default client scopes, and as optional ones the client scopes `scope` names
    (without `scope`, the realm's optional ones);
  - a secret with `client_secret_basic`/`client_secret_post` (the default), none with `none`,
    and keys from `jwks_uri` or `jwks` with `private_key_jwt`;
  - the authorization code and refresh token grants when `grant_types` is absent, and a
    service account with `client_credentials`.
- **Checked metadata:**
  - `redirect_uris` are absolute and without fragments; the authorization code grant needs one
    (`invalid_redirect_uri`);
  - `response_types` may only be `code`, with the authorization code grant;
  - unknown grant types, authentication methods and client scopes, unparsable URIs and
    `private_key_jwt` without keys answer `invalid_client_metadata`, as does a body that is not
    a JSON object of client metadata;
  - other members (`logo_uri`, `tos_uri`, `policy_uri`, `contacts`, `software_statement`, …) are
    ignored and not stored.
- **Responses:** `201` on registration, `200` on read and update, `204` on delete, all with
  `Cache-Control: no-store`. `client_secret` appears only in the response that issued it, with
  `client_secret_expires_at: 0`: secrets are stored hashed and cannot be shown again (Keycloak
  returns the secret on every read). `token_endpoint_auth_method` is reported as
  `client_secret_basic` for every secret client.
- **Registration access tokens:**
  - every registration and update issues a new one and invalidates the previous one;
  - they work only while the client is enabled, as in Keycloak;
  - a read answers with the token it was called with (Keycloak re-signs it);
  - a token that is not the client's current one, or names another client, answers
    `invalid_token` (401).
- **Updates (`PUT`)** replace the registered metadata, repeat the `client_id` (else
  `invalid_client_metadata`), and issue a secret only when the client switches to secret
  authentication. Settings not described by RFC 7591 (roles, mappers, flows) stay as they were.
- **Events:** `client_register`, `client_update` and `client_delete` login events. Reads are not
  recorded (Keycloak records `CLIENT_INFO`), nor are refused requests.

## Registration policies

| Keycloak | keycloak-rs |
|----------|-------------|
| components of type `ClientRegistrationPolicy`, sub-type `anonymous` or `authenticated` | `Realm::client_registration`: `RegistrationPolicies { anonymous, authenticated }` of typed `RegistrationPolicy` values; admin API `GET/PUT /settings/client-registration` |
| `ClientRegistrationPolicy` providers (SPI) | `RegistrationRule` implementations in `kc-oidc`, one per policy; not an extension point |
| `RegistrationAuth` stored in the registration access token | `ClientRegistration::auth` on the client |

- **Which policies apply:**
  - a registration answers to the set of the way it is authorized;
  - reads, updates and deletes answer to the set the client was registered under;
  - a refusal answers `insufficient_scope` (403) with the policy's reason, as Keycloak does.
- **Policies:**

  | Policy | Keycloak provider | Effect |
  |--------|-------------------|--------|
  | `trusted_hosts` | `trusted-hosts` | `sender`: the request's address is a trusted address, or one a trusted name resolves to; `client_uris`: redirect URIs, post-logout redirect URIs, root and home URL and logout URLs point to trusted hosts |
  | `consent_required` | `consent-required` | new clients ask for consent |
  | `full_scope_disabled` | `scope` | new clients have no full scope |
  | `client_disabled` | `client-disabled` | new clients start disabled |
  | `max_clients` | `max-clients` | registrations stop at `limit` clients in the realm |
  | `allowed_scopes` | `allowed-client-templates` | client scopes a registration or update adds must be listed, or with `realmDefaults` be one of the realm's default or optional scopes |

- **Trusted hosts:**
  - entries are addresses, host names, or `*.example.com` for a domain and its subdomains;
  - names are resolved through the `HostResolver` port (the system resolver in the server);
  - Keycloak also trusts senders whose reverse DNS name falls into a trusted domain; here
    `*.` entries apply to client URIs only;
  - the sender is the peer address of the connection.
- **Defaults:** as in Keycloak's `DefaultClientRegistrationPolicies`:
  - anonymous: trusted hosts with no hosts (so nothing anonymous gets in), consent required,
    full scope disabled, at most 200 clients, realm default scopes;
  - authenticated: realm default scopes.
- **Not ported:**
  - `allowed-protocol-mappers`: registration metadata creates no protocol mappers;
  - `registration-web-origins`: the registration endpoint answers no CORS requests;
  - Keycloak refuses turning `consentRequired` off in an update, but RFC 7591 metadata cannot
    change it.
- **Not in realm documents:** like the other setting groups, the policies are not part of
  exports and imports.

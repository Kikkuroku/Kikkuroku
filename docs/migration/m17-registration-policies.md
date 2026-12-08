---
title: "M17 - client registration, client policies & FAPI 2.0"
sidebar:
  label: "M17 - Client registration, client policies & FAPI 2.0"
  order: 17
---

## Dynamic client registration (RFC 7591, RFC 7592)

| Keycloak | Kikkuroku |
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
  - encrypted ID tokens, user info and request objects with
    `id_token_encrypted_response_alg`/`_enc`, `userinfo_encrypted_response_alg`/`_enc` and
    `request_object_encryption_alg`/`_enc` (`enc` defaults to `A128CBC-HS256`); its
    `jwks_uri` or `jwks` are the keys content is encrypted for unless it authenticates with
    them (m6-oidc.md).
- **Checked metadata:**
  - `redirect_uris` are absolute and without fragments; the authorization code grant needs one
    (`invalid_redirect_uri`);
  - `response_types` may only be `code`, with the authorization code grant;
  - unknown grant types, authentication methods, client scopes and encryption algorithms,
    unparsable URIs, `private_key_jwt` or encryption without keys, and an `*_enc` without its
    `*_alg` answer `invalid_client_metadata`, as does a body that is not a JSON object of
    client metadata;
  - other members (`logo_uri`, `tos_uri`, `policy_uri`, `contacts`, `software_statement`, …) are
    ignored and not stored.
- **Responses:** `201` on registration, `200` on read and update, `204` on delete, all with
  `Cache-Control: no-store`. `client_secret` appears only in the response that issued it, with
  `client_secret_expires_at` set to its expiry under a secret rotation policy and `0` otherwise:
  secrets are stored hashed and cannot be shown again (Keycloak returns the secret on every
  read). `token_endpoint_auth_method` is reported as
  `client_secret_basic` for every secret client.
- **Registration access tokens:**
  - every registration and update issues a new one and invalidates the previous one;
  - they work only while the client is enabled, as in Keycloak;
  - a read answers with the token it was called with (Keycloak re-signs it);
  - a token that is not the client's current one, or names another client, answers
    `invalid_token` (401).
- **Updates (`PUT`)** replace the registered metadata, repeat the `client_id` (else
  `invalid_client_metadata`), and issue a secret only when the client switches to secret
  authentication or a secret rotation policy replaces its secret. Settings not described by RFC 7591 (roles, mappers, flows) stay as they were.
- **Events:** `client_register`, `client_update` and `client_delete` login events. Reads are not
  recorded (Keycloak records `CLIENT_INFO`), nor are refused requests.

## Registration policies

| Keycloak | Kikkuroku |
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
  | `trusted_hosts` | `trusted-hosts` | `sender`: the request's address is a trusted address, or one a trusted name resolves to; `client_uris`: every URL the client names points to a trusted host: redirect URIs, post-logout redirect URIs, root and home URL, logout URLs, the `jwks_uri` (of its authentication or of its encryption keys) and the CIBA notification endpoint, the last two being URLs the server itself sends requests to. Keycloak checks the root, admin and base URL and the redirect URIs |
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
- **Consent to self-registered clients:** the consent page of a client registered without a
  token warns that no administrator reviewed it (`consentUnreviewedClient`; headless clients get
  the key as the challenge's `message`). Clients registered with an initial access token, and
  those administrators create, come without it. Keycloak's consent screen does not tell them
  apart (OWASP ASVS 10.4.7).
- **Not ported:**
  - `allowed-protocol-mappers`: registration metadata creates no protocol mappers;
  - `registration-web-origins`: the registration endpoint answers no CORS requests;
  - Keycloak refuses turning `consentRequired` off in an update, but RFC 7591 metadata cannot
    change it.
- **Not in realm documents:** like the other setting groups, the policies are not part of
  exports and imports.

## DPoP (RFC 9449)

| Keycloak | Kikkuroku |
|----------|-------------|
| `DPoPUtil`, a transient protocol mapper adding `cnf` | `kc_oidc::dpop::verify_proof`; `Issuance::confirmation` binds the tokens being signed |
| client attribute `dpop.bound.access.tokens` | `OidcSettings::require_dpop` (compatibility profile: the same attribute) |

- **Proofs** (the `DPoP` header, exactly one):
  - `typ` `dpop+jwt`;
  - an asymmetric algorithm (`dpop_signing_alg_values_supported` in discovery);
  - a `jwk` header without private key members;
  - `htm` the request's method and `htu` its URL (query and fragment ignored);
  - `iat` at most 10 seconds old, allowing 15 seconds of clock skew, as Keycloak's defaults;
  - `jti` used once per `htu` until the proof expires.
  - Server-provided nonces (`DPoP-Nonce`) are not issued, as in Keycloak.
- **Token endpoint:**
  - a request with a valid proof gets access tokens with `cnf.jkt` and `token_type: DPoP`;
  - public clients' refresh tokens are bound too, and their refreshes need a proof of the same
    key;
  - confidential clients' refresh tokens stay unbound, and each refresh binds the new access
    token to the key it proves;
  - clients with `require_dpop` get no tokens without a proof.
- **Refusals:** an invalid, replayed or missing proof, or the wrong key, answers
  `invalid_dpop_proof` (400, RFC 9449 section 5). Keycloak answers `invalid_request` for invalid
  proofs.
- **`dpop_jkt`:**
  - an authorization request may name the key the code is bound to;
  - a pushed request with a proof binds it to the proof's key (a different `dpop_jkt` is
    refused);
  - the code's token request then needs a proof of that key.
- **Resource side:**
  - userinfo accepts `Authorization: DPoP <token>` with a proof carrying `ath`;
  - a bound token presented as a bearer token is refused there and everywhere else; the admin
    and account APIs do not accept DPoP yet;
  - token exchange takes a bound subject token, as Keycloak does, only from the client it was
    issued to and with a proof of its key (`invalid_request` otherwise);
  - such failures answer `invalid_token` (401), without a `DPoP` challenge.
- **Introspection** reports bound tokens with `token_type: DPoP` and their `cnf`.

## Request objects (JAR, RFC 9101)

| Keycloak | Kikkuroku |
|----------|-------------|
| `AuthzEndpointRequestObjectParser`, request object values replacing query values one by one | `kc_oidc::authorize::unpacked`: only the request object's parameters count (RFC 9101 section 6.3) |
| client attributes `request.object.required`, `request.object.signature.alg` | `OidcSettings::request_objects`: `requirement` (`optional`, `required`) and `signing_algorithm` |
| `request_uri` fetched from the client's `request.uris` | not ported: `request_uri` only names pushed requests |
| encrypted request objects (`request.object.encryption.alg`, `.enc`) | `request_objects.encryption` (`keyManagement`, `content` in the admin API): an encrypted object has to use them; any supported ones when unset |

- **Where:** the `request` parameter works at the authorization endpoint and in pushed requests.
  A pushed request object is verified when it is pushed; the `request_uri` then stands for its
  parameters.
- **Verification:**
  - signed with an asymmetric algorithm (or the one the client names), never unsigned (Keycloak
    accepts `none` when the client allows it);
  - verified with the client's `private_key_jwt` keys, inline or from `jwks_uri`; clients without
    such keys cannot send request objects (Keycloak also takes HMAC with the client secret,
    which is stored hashed here);
  - `iss` and `client_id` name the client, `aud` names the realm's issuer, `exp` lies ahead, and
    the object is valid already and for at most an hour (FAPI 2.0 Message Signing): from its
    `nbf`, or without one from now, so an object whose `exp` is more than an hour ahead and
    that has no `nbf` is refused (`nbf` stays optional);
  - an object that names a `jti` is taken once: the authorization and the pushed request
    endpoint remember it for its client until its `exp` (single-use entry
    `request-object:{client}:{hash of jti}`, in the storage every instance shares) and refuse
    it when it comes again (`invalid_request_object`). So a browser that reloads an
    authorization URL carrying such an object gets the error page. `jti` is not required:
    an object without one can be presented again until it expires, at most an hour; a pushed
    request is taken once either way, as its `request_uri` is single-use. The `jti` is
    written with the request, so a request refused for another reason does not use it up;
  - `request` and `request_uri` inside the object are refused;
  - an object of five parts is a JWE encrypted for the realm (RSA-OAEP or RSA-OAEP-256 with
    A128CBC-HS256, A256CBC-HS512, A128GCM or A256GCM): it is decrypted with the realm's
    encryption keys, the one its `kid` names or without a `kid` the first two in turn, only for
    clients that have keys to verify request objects with (a client without them is refused
    before anything is decrypted, since the authorization endpoint is anonymous and a
    decryption is an RSA private key operation), and has to hold a signed object,
    verified as above.
- **Parameters:** string members are taken as they are, others as JSON (`max_age`, `claims`);
  `client_id` comes from the object. Query parameters besides `client_id` and `request` are
  ignored.
- **Required request objects:** a client with `requirement: required` sends every authorization
  request as a request object, directly or pushed. Keycloak's `request only` and `request_uri
  only` are not told apart; `require_par` asks for pushed requests.
- **The `request-objects` executor** (alone or in the message signing profiles) holds for
  requests, not only for what a client is stored with: at the authorization and the pushed
  authorization request endpoint a request of a selected client that did not come as a
  verified request object is refused, also when the client was stored before the policy or is
  selected by a condition about the request, and its own `requirement` is still `optional`.
  A pushed request keeps the form it was pushed in, so its `request_uri` passes when the
  pushed request was a signed object.
- **Refusals:** invalid objects answer `invalid_request_object`, a missing required one
  `invalid_request`; at the authorization endpoint both show the error page, since the object's
  redirect URI cannot be trusted.
- **Discovery:** `request_parameter_supported: true`, `request_uri_parameter_supported: false`,
  `request_object_signing_alg_values_supported`, and with an encryption key
  `request_object_encryption_alg_values_supported` and `..._enc_values_supported`. The JWKS lists
  the realm's encryption keys with `use: enc`.

## JWT-secured authorization responses (JARM)

| Keycloak | Kikkuroku |
|----------|-------------|
| `OIDCResponseMode` `jwt`, `query.jwt`, `fragment.jwt`, `form_post.jwt` | the same `response_mode` values; `OidcRequest::response_jwt` |
| client attribute `authorization.signed.response.alg` | `OidcSettings::authorization_response_algorithm` |
| `authorization.encrypted.response.*` | not ported |

- **The response:** one `response` parameter instead of the usual ones, delivered in the query,
  the fragment or a form post (`jwt` means the query for codes, as in Keycloak). Its claims are
  the response parameters (`code` or `error` and `error_description`, `state`, `iss`) with
  `aud` (the client) and `exp`.
- **Signing:** with the realm's key for the client's algorithm, else the realm's default
  algorithm. Without such a key the browser gets the error page.
- **Lifetime:** `exp` lies the realm's authorization code lifespan ahead, as in Keycloak.
- **Errors:** errors sent to the client are JWT-secured too, once the client and its redirect
  URI are known. Errors before that show the error page, as with the other modes.
- **Discovery:** `response_modes_supported` lists the four modes;
  `authorization_signing_alg_values_supported` lists the realm's signing algorithms.

## Client policies

| Keycloak | Kikkuroku |
|----------|-------------|
| realm attributes `client-policies.profiles` / `client-policies.policies` (JSON) | `Realm::client_policies: ClientPolicies { profiles, policies }`; admin API `GET/PUT /settings/client-policies` |
| `ClientPolicyConditionProvider` / `ClientPolicyExecutorProvider` (SPI, configured by provider id and string maps) | typed `Condition` and `Executor` enums; `kc_oidc::client_policy` votes per condition and runs one `PolicyExecutor` per executor |
| `ClientPolicyEvent` (register, update, authorization request, PAR, token request, logout request, token revocation, …) | `PolicyEvent::{Configure, Authorize, PushedRequest, Token, Logout, Revocation}`; refreshes are token requests with the refresh grant |
| global profiles | built-in profiles every realm has (`built_in_profiles`); realm profiles may not take their names |

- **Selection:** a policy applies to an event when it is enabled, no condition votes against it
  and at least one votes for it (conditions that do not concern the event abstain), as in
  Keycloak.
- **Conditions:** `any_client`, `client_access_type` (`confidential`, `public`), `grant_type`
  (token requests), `client_scopes` (clients bound to one of the scopes), `client_roles` (clients
  holding a role of their own with one of the names), `acr` (authorization requests asking for
  one of the values) and `updater_context`
  (`anonymous`, `initial_access_token`, `registration_access_token`, `administrator`; Keycloak's
  `client-updater-context`).
- **Executors:** `pkce`, `client_authenticator`, `secure_client_uris` (`https`, loopback `http`
  when allowed), `pushed_requests`, `dpop`, `holder_of_key`, `request_objects`, `consent_required`,
  `full_scope_disabled`, `confidential_client`, `signed_responses` (JARM response modes),
  `secure_logout` (no front-channel logout URL unless allowed), `signing_algorithms`,
  `secret_rotation`, `resource_indicators` (authorization requests, and token requests that
  start a grant of their own, name their resources with RFC 8707 `resource`, so every token's
  `aud` is exactly those; codes and refresh tokens keep their authorization's resources, UMA
  tickets their resource server, SAML requests their service provider; Keycloak has no such
  executor), `encryption_algorithms`
  (`keyManagement` and `content`: the only JWE `alg` and `enc` of the client's ID token, user
  info and request object encryption; request objects open to any algorithms get the first
  of each with `autoConfigure` and are refused without it; Keycloak has no such executor).
  Those with
  `autoConfigure` set the client up when it is registered or updated; without it they refuse
  clients that are not.
- **Where they apply:** dynamic registration and management, client creation and updates in the
  admin API, pushed requests, authorization requests (refusals go back to the client as
  `invalid_request`), token requests, RP-initiated logout requests naming a client
  (refusals show the logout error page), token revocation and logout with a refresh token.
- **Refusals:** a registration answers `invalid_client_metadata`, the admin API a field error on
  `oidc` (`error-client-policy`), requests `invalid_request` with the policy's reason.
- **Holder of key** (Keycloak's `holder-of-key-enforcer`): with `autoConfigure` the client gets
  `certificate_binding: required`, without it clients lacking that setting are refused; token
  requests, refreshes included, need a TLS client certificate. Keycloak also checks the
  certificate at userinfo, logout and revocation: here userinfo refuses certificate-bound tokens
  without their certificate anyway, and revocation and logout with a refresh token are
  `Revocation` events needing the certificate (below).
- **Secure client URIs** (Keycloak's `secure-client-uris`): every URI of the client must use
  `https` (loopback `http` when allowed): root and home URLs, redirect and post-logout redirect
  URIs, front- and back-channel logout URLs, listed web origins, the `jwks_uri` of
  `private_key_jwt` and `self_signed_tls_client_auth` and that of the keys ID tokens and user
  info are encrypted for, and the CIBA notification endpoint;
  requests are held to it for their `redirect_uri` and `post_logout_redirect_uri`. Keycloak also
  checks the logo, terms of service and policy URIs, which are not stored here. The executor
  and the trusted-hosts registration policy read the same list (`Client::named_urls`), so a URL
  added to clients is checked by both.
- **Logout requests:** an RP-initiated logout naming a client (by `client_id` or the ID token
  hint) is a `Logout` event. `secure_client_uris` checks its `post_logout_redirect_uri` and
  `secure_logout` refuses clients with a front-channel logout URL, which catches clients set up
  before the policy applied. Keycloak's `secure-logout` refuses logout requests sent with `GET`
  instead. The confidential client and client authenticator executors do not refuse logouts:
  no client authenticates at RP-initiated logout.
- **Revocations:** token revocation (RFC 7009) and logout with a refresh token (M7) are a
  `Revocation` event once the token is known to be the client's own (unknown and invalid
  tokens are ignored before policies, as in Keycloak). `holder_of_key` needs a TLS client
  certificate and `dpop` a DPoP proof, each matching the token's binding if it has one;
  `client_authenticator` checks the client's method. `confidential_client` and
  `secure_logout` do not refuse revocations, matching Keycloak's events for those executors.
- **Secret rotation** (Keycloak's `secret-rotation`):
  - settings: `lifespanSeconds` (Keycloak's `expiration-period`, default 29 days),
    `gracePeriodSeconds` (`rotated-expiration-period`, 2 days) and `renewalWindowSeconds`
    (`remaining-rotation-period`, 10 days); the lifespan is positive and the other two are not
    longer, as in Keycloak;
  - registrations and updates, in the admin API and dynamic registration, give a secret
    without an expiry one `lifespan` from then, and replace an expired secret;
  - dynamic client updates also replace a secret expiring within the renewal window, and the
    replaced secret stays valid for the grace period;
  - a replaced secret is answered once, like any issued secret: `secret` in the admin API,
    `client_secret` with its `client_secret_expires_at` in dynamic registration;
  - the admin API's secret rotation (`POST /clients/{id}/secret`) gives the new secret the
    policy's expiry; the old one stays valid for the request's `gracePeriodSeconds`, where
    Keycloak takes the policy's grace period;
  - token requests refuse an expired secret whether or not the policy still applies.
- **Secret rotation, differences to Keycloak:**
  - Keycloak also sets the expiry on a client's first authorization or token request under the
    policy; here only registrations, updates and secret rotations do, so the secret of a client
    not changed since the policy applies does not expire;
  - an expired secret is replaced without becoming the grace-period secret (Keycloak keeps it
    valid for the grace period after replacing it);
  - an expiry stays with its secret when the policy stops applying (Keycloak removes it on the
    next update);
  - Keycloak's endpoints reading and invalidating the rotated secret are not needed: secrets
    are stored hashed, and a rotation without grace period drops the previous one.

### Built-in profiles

| Profile | Executors |
|---------|-----------|
| `fapi-2-security-profile` | confidential client, `private_key_jwt` or mutual TLS (`tls_client_auth`, `self_signed_tls_client_auth`), `https` client URIs, PS256/ES256/EdDSA (default PS256), and auto-configured consent, no full scope, PKCE, PAR and certificate-bound tokens |
| `fapi-2-message-signing` | the above and auto-configured signed request objects |
| `fapi-2-dpop-security-profile` | as `fapi-2-security-profile`, with DPoP in place of certificate-bound tokens |
| `fapi-2-dpop-message-signing` | the above and auto-configured signed request objects |
| `oauth-2-1-for-confidential-client` | confidential client, `private_key_jwt` or mutual TLS, `https` or loopback client URIs, auto-configured PKCE and certificate-bound tokens |
| `oauth-2-1-for-public-client` | `https` or loopback client URIs, auto-configured PKCE and DPoP |

- **Differences to Keycloak's global profiles:**
  - Keycloak's `client-x509` covers `tls_client_auth`; `self_signed_tls_client_auth`, which
    RFC 8705 and FAPI 2.0 allow as well, is allowed here too;
  - the FAPI profiles require PAR outright, where Keycloak checks the content of pushed requests
    (`secure-par-content`);
  - `reject-implicit-grant` and `reject-ropc-grant` are not needed: neither grant exists here,
    nor is `secure-response-type`: `code` is the only response type;
  - private-use URI schemes are not allowed as redirect URIs.

## Mutual TLS (RFC 8705)

| Keycloak | Kikkuroku |
|----------|-------------|
| `X509ClientCertificateLookup` providers (`default`, `haproxy`, `apache`, `nginx`, `envoy`, `rfc9440`) | `[client_certificates]`: `header = "rfc9440"` (`Client-Cert`, `Client-Cert-Chain`) or `"nginx"` (`ssl-client-cert`, URL-encoded PEM), honoured only from the trusted proxies (`http.proxies.trusted`, [m21-ha.md](m21-ha.md#client-addresses-behind-proxies)) |
| TLS terminated by Keycloak with a truststore | not ported: the server terminates no TLS; a proxy passes the certificate on |
| `client-x509` authenticator with `x509.subjectdn` (a regular expression) | `tls_client_auth` with one exact `CertificateIdentity`: the subject DN (compared attribute by attribute) or one SAN (DNS, URI, IP, e-mail), as RFC 8705 section 2.1.2 defines |
| - | `self_signed_tls_client_auth`: the certificate is one in the `x5c` of the client's keys (`jwks` or `jwks_uri`) |
| client attribute `tls.client.certificate.bound.access.tokens` | `OidcSettings::certificate_binding` (`disabled`, `required`); admin API `requireCertificateBinding` |

- **Chain verification:** with `trust_anchors` (a PEM file) a `tls_client_auth` certificate must
  chain to one of them for client authentication (`clientAuth` usage); without it the proxy's
  verification is relied on. Certificates must be valid at the time of the request;
  self-signed ones are matched by thumbprint.
- **Binding:** a client with `certificate_binding: required` gets access tokens with
  `cnf: {"x5t#S256": …}` of the token request's certificate, and token requests without one are
  refused (`invalid_grant`). Public clients' refresh tokens are bound too, and refreshes need
  the same certificate.
- **The `cnf` claim** holds the DPoP key (`jkt`) and the certificate (`x5t#S256`); a token bound
  to both needs both.
- **Resources:** userinfo accepts certificate-bound tokens on requests with the same certificate;
  the admin and account APIs refuse bound tokens.
- **Discovery:** `tls_client_auth` and `self_signed_tls_client_auth` among the authentication
  methods, `tls_client_certificate_bound_access_tokens: true`. `mtls_endpoint_aliases` are not
  published: the same endpoints take certificates.
- **Dynamic registration:** `tls_client_auth_subject_dn` / `tls_client_auth_san_*` (exactly one)
  and `tls_client_certificate_bound_access_tokens`.
- **Compatibility profile:** `tls.client.certificate.bound.access.tokens` is mapped; the
  `client-x509` authenticator is not.
- **Client policies:** the `holder_of_key` executor and the built-in profiles
  `fapi-2-security-profile`, `fapi-2-message-signing` and `oauth-2-1-for-confidential-client`
  bind tokens to certificates (see Client policies).

## X.509 user authentication (browser)

| Keycloak | Kikkuroku |
|----------|-------------|
| `auth-x509-client-username-form` | the same provider id, `X509Username` in the browser flow registry |
| `x509-cert-auth.mapping-source-selection` | `mapping_source`: `subject_email` (default), `subject_common_name`, `san_email`, `subject_dn`, `serial_number` (hex), `thumbprint` |
| `x509-cert-auth.mapper-selection` (`Username or Email`, `Custom Attribute Mapper`) | `user_lookup`: `username_or_email` (default) or `attribute` with `user_attribute` |
| `x509-cert-auth.confirmation-page-disallowed` | `confirm` (`true` by default) |
| `auth-x509-client-username-form` direct grant variant | not ported (no password grant) |

- **The certificate** is the browser's, passed on by the trusted proxy (see mutual TLS). With
  `trust_anchors` it has to chain to one of them for `clientAuth`; otherwise the proxy's
  verification is relied on.
- **Matching:** the name from `mapping_source` finds the user by username, then by e-mail, or by
  exactly one user holding it in `user_attribute`. Disabled users do not count.
- **Outcome:** without a certificate, or one naming nobody, the step does not apply and the flow
  goes on with its other alternatives. With `confirm`, the user sees "sign in as … with the
  certificate of …" and continues or signs in another way.
- **Not ported:** regular expressions over the subject DN, `otherName` (UPN) and issuer-based
  mappings, CRL/OCSP and certificate policy checks, key usage settings per step (the chain check
  requires `clientAuth`), and the "certificate KeyIdentifier" mapping.

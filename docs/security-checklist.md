# Security checklist

How Kikkuroku stands against the security best practices its authorization server follows
(M22 in `ROADMAP.md`). Each recommendation has its status, how the server meets it, and the
tests that show it. The threats behind them, surface by surface, are in
[threat-model.md](threat-model.md).

Statuses: **Met**; **Met by configuration** (the setting and its default named); **Partly**;
**Not met**; **Not applicable**.

## RFC 9700: OAuth 2.0 Security Best Current Practice

### Redirect-based flows (2.1)

| Recommendation | Status | How | Shown by |
|---|---|---|---|
| Exact redirect URI matching; no open redirectors | Met | Registered URIs match exactly, compared as parsed URLs, without wildcards; `http` loopback URIs match on any port (native apps). Unknown or disabled clients and unregistered URIs get an error page, never a redirect; logouts go only to registered post-logout URIs. | `redirect::tests::other_redirect_uris_match_exactly`, `loopback_redirect_uris_take_any_port`; `request::tests::untrusted_clients_and_redirects_are_shown_not_redirected`; `logout::request::redirects_need_a_client_and_an_exactly_registered_uri` |
| CSRF protection of the redirect (PKCE, or `state` and `nonce`) | Met | PKCE is required of public clients, and of every new client by default (`require_pkce`, on); `state` and `nonce` go back as sent. | `request::tests::public_clients_need_pkce`; `new_clients_are_locked_down` |
| Mix-up defence: `iss` in authorization responses (RFC 9207) | Met | Every response, error and JARM response carries the realm's issuer; discovery announces `authorization_response_iss_parameter_supported`. | `response::tests::query_responses_keep_the_registered_query`; `oidc::discovery_describes_the_realm` |
| PKCE with `S256`; no downgrade (2.1.1) | Met | Only `S256` is accepted and announced; a verifier for a code issued without a challenge, or none for one issued with, fails the exchange. | `pkce::tests::pkce_accepts_only_the_matching_verifier`; `authorization_code_is_exchanged_once_with_pkce`; `protocol_errors_go_back_to_the_client` (`plain` refused) |
| No implicit grant (2.1.2) | Met | Only `response_type=code` is accepted and announced. | `protocol_errors_go_back_to_the_client` (`token` refused) |

### Token replay and privilege (2.2, 2.3)

| Recommendation | Status | How | Shown by |
|---|---|---|---|
| Sender-constrained access tokens (2.2.1) | Met by configuration | DPoP (RFC 9449) binds tokens of any client sending proofs (single-use, `htm`, `htu`, `iat`, `ath` checked; codes bound to `dpop_jkt`); certificate binding (RFC 8705) per client. `require_dpop` and `certificate_binding` are off by default; the `oauth-2-1-for-public-client` and `fapi-2-security-profile` policies require binding. | `dpop` tests (`proofs_name_their_key_and_are_used_once`, `proofs_must_fit_the_request`); `grants::clients_requiring_dpop_get_no_bearer_tokens`, `certificate_bound_clients_get_tokens_bound_to_their_certificate`; `client_policy::the_mutual_tls_profiles_bind_tokens_to_certificates` |
| Public clients' refresh tokens bound or rotated (2.2.2) | Met | Bound refresh tokens need their key; unbound ones of public clients always rotate, whatever the realm's policy, and a reused one revokes its family, as does a replayed code. | `rotation::tests::public_clients_rotate_unless_a_key_binds_their_tokens`; `refresh_rotation::a_public_client_s_unbound_refresh_tokens_rotate_and_reuse_ends_their_family`, `each_code_starts_a_family_of_its_own` |
| Audience-restricted access tokens (2.3) | Partly | Resource indicators (RFC 8707) are always on: each `resource` must be one the client may ask for, and `aud` is then exactly those. Without `resource`, `aud` comes from the clients whose roles the token carries and from audience mappers, and may be broad. | `resources` tests (`token_requests_narrow_the_resources_of_codes_and_refresh_tokens`, `client_credentials_keep_to_the_requested_resources`); `oidc::token_requests_repeat_resource_and_get_tokens_for_those_resources` |

### Grants and client authentication (2.4, 2.5)

| Recommendation | Status | How | Shown by |
|---|---|---|---|
| No resource owner password credentials grant (2.4) | Met | Not implemented: an unknown grant type is `unsupported_grant_type`. The headless first-party login API is another protocol, off by default. | `grants::unknown_grants_are_unsupported` (`password`, `token`) |
| Asymmetric client authentication (2.5) | Met | `private_key_jwt`, `tls_client_auth` and `self_signed_tls_client_auth` besides client secrets; generated secrets are 256-bit, given ones at least 32 characters. Asserted keys are single-use. The FAPI and OAuth 2.1 profiles require the asymmetric methods. | `oidc::private_key_jwt_clients_authenticate_with_remote_keys`, `clients_authenticate_with_certificates_from_trusted_proxies`; `mtls` tests; `provided_secrets_need_enough_characters` |

### Other recommendations (2.6) and attacks (4)

| Recommendation | Status | How | Shown by |
|---|---|---|---|
| Authorization server metadata (RFC 8414) | Met | OpenID Connect discovery per realm. | `oidc::discovery_describes_the_realm` |
| TLS end to end | Met | The server sits behind a TLS-terminating proxy, whose forwarded scheme (`X-Forwarded-Proto`, `Forwarded: proto`) it believes only from trusted proxies, and as https only when every value says so. A realm refuses plain HTTP from external clients (public addresses) by default (`tls: external`), and every plain request with `tls: all` (403 `HTTPS required`), on its protocol endpoints, login pages, admin and account APIs. Cookies are `Secure` (and `__Host-` or `__Secure-`) when the public URL is https; HSTS is sent by default. | `tls_requirement::plain_http_from_external_clients_is_refused`; `transport::tests::the_scheme_is_believed_from_trusted_proxies_only`; `forwarded::tests::only_schemes_every_proxy_forwarded_as_https_count`; `cookies::tests::own_https_hosts_get_host_cookies_per_realm`; `browser::browsers_sign_in_and_clients_exchange_the_code` (HSTS) |
| `https` redirect URIs except loopback | Met by configuration | The `secure-client-uris` executor requires https for every URI of a client; no policy applies it by default. | `secure_client_uris_cover_every_uri_of_the_client` |
| No 307 after a form post; 303 recommended (4.12) | Met | Login pages redirect with `303 See Other`, so a form post carrying credentials is never repeated; the only 307 sends an alias domain to its canonical one. | `browser::browsers_sign_in_and_clients_exchange_the_code` |
| Clickjacking (4.16) | Met | `X-Frame-Options: SAMEORIGIN` and `frame-ancestors 'self'` by default, on pages and redirects. | `browser::browsers_sign_in_and_clients_exchange_the_code`; `csp` tests |
| Credentials leaking through `Referer` (4.2) | Met | `Referrer-Policy: same-origin` by default; codes travel only in the redirect. | `browser::browsers_sign_in_and_clients_exchange_the_code` |
| `Cache-Control: no-store` on token responses | Met | Token, introspection and similar answers carry `no-store` and `Pragma: no-cache`. | `client_credentials_tokens_can_be_introspected_and_revoked` |
| Error redirects only to verified URIs (4.11.2, 4.17) | Partly | Unknown clients and unregistered URIs get a page; later errors go to the registered URI, so a registered client can still use the server as a redirector (see the OAuth entry of the threat model). Anonymous dynamic registration is limited to trusted hosts, none by default. | `request::tests::untrusted_clients_and_redirects_are_shown_not_redirected` |
| Clients cannot impersonate users with `sub` (4.15) | Met | A client credentials token's `sub` is its service account's generated id, never the `client_id`; dynamic registration refuses a client-chosen `client_id`. | `client_credentials_issue_an_access_token_for_the_service_account`; `registration::invalid_metadata_is_refused` (a chosen `client_id` first) |
| Headers of TLS-terminating proxies (4.13) | Met | Forwarded addresses and client certificates are read from trusted proxies only (none by default); issuers come from configuration, never from headers. | `proxies::tests::untrusted_peers_are_the_client_whatever_they_forward`; `oidc::clients_authenticate_with_certificates_from_trusted_proxies` |
| Short-lived, single-use authorization codes | Met | Stored hashed, taken atomically, bound to the client and redirect URI; 60 seconds by default. | `authorization_code_is_exchanged_once_with_pkce`; `record::tests::a_requested_redirect_uri_is_named_again`; `new_realm_has_secure_defaults` |
| Short-lived access tokens | Met | Five minutes by default, per client if set. | `new_realm_has_secure_defaults` |

### Open

- **The realm's `tls` setting** is not checked on the Keycloak compatibility profile's routes
  when their translated requests lose the transport, nor on routes without a realm (tenants,
  the realm list).
- **Audience:** tokens issued without `resource` may carry broad audiences.

## OWASP ASVS L2

To come.

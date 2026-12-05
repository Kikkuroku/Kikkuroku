---
title: "Security checklist"
---

How Kikkuroku stands against the security best practices it follows: RFC 9700 and OWASP ASVS
5.0 at levels 1 and 2 (M22 in `ROADMAP.md`). Each recommendation has its status, how the server meets it, and the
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
| Audience-restricted access tokens (2.3) | Met by configuration | Resource indicators (RFC 8707) are always on: each `resource` must be one the client may ask for, and `aud` is then exactly those. The `resource_indicators` client policy executor makes the clients it selects name their resources, so all their tokens are restricted; without it, `aud` comes from the clients whose roles the token carries and from audience mappers, and may be broad. | `resources` tests (`token_requests_narrow_the_resources_of_codes_and_refresh_tokens`, `client_credentials_keep_to_the_requested_resources`); `oidc::token_requests_repeat_resource_and_get_tokens_for_those_resources`; `resources::a_resource_indicators_policy_makes_clients_name_their_resources` |

### Grants and client authentication (2.4, 2.5)

| Recommendation | Status | How | Shown by |
|---|---|---|---|
| No resource owner password credentials grant (2.4) | Met | Not implemented: an unknown grant type is `unsupported_grant_type`. The headless first-party login API is another protocol, off by default. | `grants::unknown_grants_are_unsupported` (`password`, `token`) |
| Asymmetric client authentication (2.5) | Met | `private_key_jwt`, `tls_client_auth` and `self_signed_tls_client_auth` besides client secrets; generated secrets are 256-bit, given ones at least 32 characters. Asserted keys are single-use. The FAPI and OAuth 2.1 profiles require the asymmetric methods. | `oidc::private_key_jwt_clients_authenticate_with_remote_keys`, `clients_authenticate_with_certificates_from_trusted_proxies`; `mtls` tests; `provided_secrets_need_enough_characters` |

### Other recommendations (2.6) and attacks (4)

| Recommendation | Status | How | Shown by |
|---|---|---|---|
| Authorization server metadata (RFC 8414) | Met | OpenID Connect discovery per realm. | `oidc::discovery_describes_the_realm` |
| TLS end to end | Met | The server sits behind a TLS-terminating proxy, whose forwarded scheme (`X-Forwarded-Proto`, `Forwarded: proto`) it believes only from trusted proxies, and as https only when every value says so and, in a `Forwarded` header, the proxy's own hop names it. A realm refuses plain HTTP from external clients (public addresses) by default (`tls: external`), and every plain request with `tls: all` (403 `HTTPS required`), on its protocol endpoints, login pages, admin and account APIs. Cookies are `Secure` (and `__Host-` or `__Secure-`) when the public URL is https; HSTS is sent by default. | `tls_requirement::plain_http_from_external_clients_is_refused`; `transport::tests::the_scheme_is_believed_from_trusted_proxies_only`; `forwarded::tests::only_schemes_every_proxy_forwarded_as_https_count`; `cookies::tests::own_https_hosts_get_host_cookies_per_realm`; `admin::pages_carry_the_server_s_hsts_not_the_realm_s` (HSTS) |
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

## OWASP ASVS 5.0, levels 1 and 2

The requirements of ASVS 5.0.0 at levels 1 and 2; level 3 is left out. Requirements that do not
apply to an identity provider are listed at the end of each chapter. Partly and Not met ones are
explained under each chapter's open items.

### V1 Encoding and Sanitization

| Requirement | Status | How | Shown by |
|---|---|---|---|
| 1.1.1, 1.1.2 | Met | Input is decoded once by the extractors; templates escape HTML when they render. | `rendering::login_pages_are_localized_and_escaped` |
| 1.2.1, 1.2.3 | Met | Every value in pages is escaped; header values refuse line breaks; page scripts are constants, WebAuthn options sit in an escaped attribute. | `rendering::form_post_responses_carry_escaped_fields`; `header_text_stays_on_one_line` |
| 1.2.2 | Met | URLs of clients refuse script schemes (`javascript:`, `data:`, `vbscript:`, `file:`); pages' CSP blocks inline scripts besides. | `client_uris_refuse_script_schemes`; `csp::pages_allow_only_their_own_scripts_and_styles` |
| 1.2.4 | Met | SQL is built with bound values (sea-query); searches use `strpos`, not `LIKE`. | `raw_sql_sees_only_the_bound_tenant` |
| 1.2.6 | Met | LDAP filter values (RFC 4515) and names (RFC 4514) are escaped. | `filter::tests::values_cannot_change_the_filter`; `dn::tests::values_are_escaped_for_relative_names` |
| 1.2.9 | Met | User input never becomes a regular expression; admins' patterns run on the linear `regex` crate. | |
| 1.3.2, 1.3.7 | Met | No evaluation of input; templates are built in or the operator's; realms' components run sandboxed and are off by default. | `component_pages::component_pages_show_their_texts_escaped_with_typed_fields` |
| 1.3.3, 1.3.11 | Met | E-mail headers stay on one line, addresses are parsed. | `header_text_stays_on_one_line` |
| 1.3.4 | Met | Uploaded SVG images must be drawings: SVG drawing elements only, no event handlers, no references outside the image; they are served with a sandboxing CSP and `nosniff`, in `<img>` only. | `login_pages_show_the_realm_s_logo_and_panel_picture_from_its_resources`; `drawing::tests::scripts_handlers_and_references_out_are_refused`; `images_must_be_what_their_content_type_says_and_small_enough` |
| 1.3.5 | Met | Realms style pages through typed settings only. | `theme::colours_are_a_hash_and_six_hex_digits_kept_lowercase` |
| 1.3.6 | Met | Servers realms name are reached at allowed addresses only ([m4-server.md](migration/m4-server.md#outbound-destinations-m22)). | `addresses_outside_the_allowed_networks_are_unreachable`; `servers_outside_the_allowed_networks_are_not_connected_to` |
| 1.3.10 | Met | Message formats are fixed; texts fill placeholders. | |
| 1.4.1, 1.4.3 | Met | Safe Rust: `unsafe_code = "forbid"`. | |
| 1.4.2 | Met | The workspace denies arithmetic that can overflow or divide by zero (`clippy::arithmetic_side_effects`): parsed numbers and lengths use checked operations and are refused when out of range, counters saturate, instants move with `SaturatingTime` and differ by `signed_duration_since`. Only tests and test support, built with overflow checks, are exempt. | `cargo clippy` (`arithmetic_side_effects`); `cbor` and `dn` parser tests |
| 1.5.1 | Met | XML refuses document types, entities beyond the predefined ones and processing instructions, within size and depth limits. | `parse::document_types_entities_and_instructions_are_forbidden`, `limits_bound_documents` |
| 1.5.2 | Met | Typed deserialization refusing unknown members; YAML within a budget. | `realm::bodies_are_checked_strictly`; `format::tests::alias_bombs_are_refused_before_they_expand` |

Not applicable: 1.2.5, 1.2.7, 1.2.8, 1.3.1, 1.3.8, 1.3.9.

### V2 Validation and Business Logic

| Requirement | Status | How | Shown by |
|---|---|---|---|
| 2.1.1-2.1.3 | Met | Field rules, cross-field rules and limits are documented per surface (m7-user-profile, m8-admin-api, m21-ha, m24). | |
| 2.2.1-2.2.3 | Met | Every check is on the server: typed, strict bodies, field errors, cross-field checks. | `realm::bodies_are_checked_strictly`; `identity_providers::unknown_members_of_provider_configs_are_refused`; `email_settings::secrets_are_kept_only_for_the_same_destination` |
| 2.3.1 | Met | Steps run in the flow's order; forms carry a token of the page shown. | `step::forms_of_earlier_pages_are_stale`; `another_way::only_listed_ways_can_be_chosen` |
| 2.3.2 | Met | Quotas and request rates. | `quotas::creations_stop_at_the_tenant_s_quotas`; `limits::unauthenticated_requests_do_not_use_up_the_admins_rate` |
| 2.3.3 | Met | Every change commits in one transaction, deleting a federation provider with the users it imported included. Bulk work over a directory's users (syncs, removing or unlinking imported users) commits a hundred users per transaction, each user whole; an interrupted run leaves no user half-changed, and running it again completes it. | `realm::changes_are_recorded_as_admin_events_when_the_realm_stores_them` |
| 2.3.4 | Met | Quotas and session limits are counted after guarding their key, so concurrent creations and logins take turns on every instance: the second fails with a retryable conflict instead of passing the limit. A login that shows a page after the session count opens its session outside that turn. | `guarded_transactions_take_turns` (storage contract, both backends) |
| 2.4.1 | Met by configuration | Request rates per tenant (`limits`, unlimited by default); brute-force protection per realm (off by default); the human check (off by default). | `limits::a_tenant_s_new_limits_apply_at_once_on_every_instance` |

### V3 Web Frontend Security

| Requirement | Status | How | Shown by |
|---|---|---|---|
| 3.2.1, 3.2.2 | Met | Component answers and realm images carry a sandboxing CSP and `nosniff`; the APIs need bearer tokens; the WebAuthn script reads data attributes. | `headers::tests::answers_set_no_header_acting_on_the_whole_origin` |
| 3.3.1, 3.3.2, 3.3.4 | Met by configuration | Every cookie is `HttpOnly` and `SameSite=Lax`, `Secure` with a `__Host-` or `__Secure-` prefix when the public URL is https. | `cookies::tests::own_https_hosts_get_host_cookies_per_realm`, `shared_hosts_scope_cookies_to_the_realm_path` |
| 3.3.3 | Partly | `__Host-` only when a tenant has its https host to itself; on a shared host (path tenancy) `__Secure-` cookies on the realm's path. | `cookies::tests::shared_hosts_scope_cookies_to_the_realm_path` |
| 3.4.1, 3.4.4, 3.4.6 | Met by configuration | Every answer of the public listener carries `nosniff`, and HSTS when the public URL is https (`http.strict_transport_security`). Answers without a policy of their own get `frame-ancestors 'none'`. Pages carry their realm's policy, `frame-ancestors 'self'` by default, which realm admins may change, and the server's HSTS: it acts on the whole host, so no realm sets it. | `admin::answers_are_not_sniffed_framed_or_fetched_over_http_again`; `admin::pages_carry_the_server_s_hsts_not_the_realm_s`; `browser::browsers_sign_in_and_clients_exchange_the_code` |
| 3.4.2 | Met | CORS grants only the client's exact origins; the admin API grants only the configured admin UI's origins, without credentials. | `browser::cors_is_granted_only_to_the_client_origins`; `admin::the_admin_api_grants_no_cross_origin_access`; `admin_ui::the_admin_ui_signs_in_and_calls_the_admin_api_from_its_origin` |
| 3.4.3 | Met | Pages allow only their own scripts (nonce, one hashed script). The optional Swagger UI (off by default) allows scripts from its own origin and its pinned release, no inline script, and keeps no token in the browser's storage. | `csp::pages_allow_only_their_own_scripts_and_styles`; `admin::the_openapi_document_and_swagger_ui_are_served_when_configured` |
| 3.4.5 | Met by configuration | `Referrer-Policy: same-origin` by default. | `browser::browsers_sign_in_and_clients_exchange_the_code` |
| 3.5.1, 3.5.2 | Met | Forms carry an HMAC token and posts need the realm's origin; the APIs use bearer tokens only. | `browser::answers_need_the_realm_s_origin_and_the_page_s_token` |
| 3.5.3 | Met | Logouts that end a session by `GET` without asking (OpenID Connect with an `id_token_hint`, SAML logout requests) do so only for a navigation, as the fetch metadata tells (`Sec-Fetch-Dest: document`, or none from older browsers); loaded into a page, the OpenID Connect one asks for confirmation and the SAML one ends nothing. Login pages change nothing without a `POST` carrying the page's token. | `hinted_logouts_loaded_into_a_page_ask_for_confirmation`; `unsigned_or_stray_logout_messages_leave_other_sessions_alone` |
| 3.5.4 | Met by configuration | Host tenancy gives each tenant its own origin; path tenancy (the default) shares one. | |
| 3.7.1 | Met | No plugins. | |
| 3.7.2 | Met | Redirects go only to URIs registered for the client, the allowlist: administrators register them, or registrations with an administrator's initial access token, or anonymous registrations whose URIs policy confines to the realm's trusted hosts (none by default). Unknown clients and unregistered URIs get a page. A registered client turning its error redirects against users stays a residual risk (threat model). | `request::tests::untrusted_clients_and_redirects_are_shown_not_redirected` |

Not applicable: 3.5.5.

### V4 API and Web Service

| Requirement | Status | How | Shown by |
|---|---|---|---|
| 4.1.1 | Met | Answers carry their media type; text and XML ones (pages, styles, scripts, metrics, SAML metadata) name `charset=utf-8`. | `http::saml_metadata_describes_the_realm_as_identity_provider` |
| 4.1.2 | Met | No HTTP to HTTPS redirects; realms refuse plain HTTP instead. | `tls_requirement::plain_http_from_external_clients_is_refused` |
| 4.1.3 | Met | Forwarded headers count from trusted proxies only; `X-Forwarded-Host` is not read. | `proxies::tests::untrusted_peers_are_the_client_whatever_they_forward` |
| 4.2.1 | Met | Message framing by hyper. | |

Not applicable: 4.3.1, 4.3.2, 4.4.1-4.4.4 (no GraphQL, no WebSocket).

### V5 File Handling

| Requirement | Status | How | Shown by |
|---|---|---|---|
| 5.1.1 | Met | Upload kinds and sizes are documented (m7-browser-login, m15-organizations, m24). | |
| 5.2.1-5.2.3 | Met | Images 2 MiB, modules 8 MiB, documents 16 MiB; an image's type must match its first bytes; SAML messages inflate within a limit. | `images_must_be_what_their_content_type_says_and_small_enough`; `uploads_must_be_components_within_the_limit`; `extensions::transfer::documents_beyond_the_server_s_limit_are_refused`; `binding::malformed_redirect_queries_are_refused` |
| 5.3.1, 5.3.2 | Met | Uploads live in the database and are served as data, by name from a map; no user file names. | |
| 5.4.1 | Met | No user file name is used: uploads are stored under their digest and served under the server's names (a theme's asset names, the image slots). Nothing is offered as a download: images are shown inline with their media type, `nosniff` and a sandboxing policy, and realm documents are API answers. | `login_pages_show_the_realm_s_logo_and_panel_picture_from_its_resources` |
| 5.4.3 | Met by configuration | With `malware_scanning.clamd` set, ClamAV's `clamd` scans uploaded theme images, uploaded modules and the modules imported documents write before they are stored; malicious content is refused (`error-malware`) and logged as a `malware` security event, and content that cannot be scanned is not taken (503). Off by default. Components the operator installs by digest are not scanned. | `malware::tests::clamd_finds_malware_in_chunked_content`; `extensions::malware::uploaded_images_and_modules_are_scanned_before_they_are_stored`, `modules_of_imported_documents_are_scanned` |

Not applicable: 5.4.2.

### V6 Authentication

| Requirement | Status | How | Shown by |
|---|---|---|---|
| 6.1.1, 6.1.3 | Met | Every pathway with its controls and strength, brute-force protection and how lockouts are kept from telling or denying more than they must, in one place ([authentication.md](authentication.md)). | `component_steps::locked_out_users_answers_do_not_reach_the_component`; `account_api::linked_accounts::unlinking_asks_for_a_step_up_the_session_lacks` |
| 6.2.4 | Met | New realms refuse about 97 000 of the most common passwords (47 000 of 8 characters or more), whatever the case (`notCommon`). | `password_policy::tests::common_passwords_and_the_organization_s_words_are_refused_in_any_case`; `common_passwords::tests::the_list_is_sorted_lowercase_and_finds_common_passwords_in_any_case` |
| 6.1.2, 6.2.11 | Met by configuration | The realm's `contextWords` document the organization's words, and passwords containing one are refused. | `password_policy::tests::common_passwords_and_the_organization_s_words_are_refused_in_any_case` |
| 6.2.12 | Met by configuration | `notBreached` asks a Pwned Passwords range API (k-anonymity) when a password is set; off by default, and a source that does not answer lets the password through. | `breached_passwords::tests::breached_passwords_are_refused_where_the_policy_asks_and_a_source_tells`; `password_change::breached_passwords_are_refused_where_the_policy_asks`; `admin::realms_refusing_breached_passwords_ask_the_range_api_by_prefix_only` |
| 6.2.1, 6.2.5, 6.2.9, 6.2.10 | Met by configuration | `min_length`, character rules, `max_length` and expiry in the realm's password policy; none by default. | `password_policy::every_broken_rule_is_reported`; `expired_passwords_must_be_changed_after_the_login` |
| 6.2.2 | Met | Users change their password through `UPDATE_PASSWORD`. | `update_password_enforces_confirmation_and_policy` |
| 6.2.3 | Met | A password change the user starts through a client (`kc_action=update-password`) needs the current password, unless the same login just verified it; wrong ones count towards brute-force protection and are recorded. After a reset link or when required by an administrator, none is asked. | `password_change::password_changes_an_application_asks_for_need_the_current_password`; `actions_need_a_recent_authentication` |
| 6.2.6-6.2.8 | Met | Password fields, `autocomplete`, no paste blocking, passwords used as typed. | |
| 6.3.1 | Met by configuration | Brute-force protection (off by default) with lockouts at every credential step. | `browser_flow::brute_force_locks_out_even_correct_passwords`; `lockouts::locked_out_users_are_refused_even_the_right_code` |
| 6.3.2 | Met | No built-in accounts; the first administrator comes from configuration. | `http::bootstrap_gives_administrators_a_way_in` |
| 6.3.3 | Met by configuration | Second factors through flows and required actions. | `otp_users_need_a_second_factor` |
| 6.3.4 | Met | One list of pathways ([authentication.md](authentication.md)); what is not implemented is named, and the gaps between pathways are its open items. | |
| 6.4.1 | Met | The server generates no initial passwords. A temporary one an administrator sets signs nobody in until the user chose another, which may not be the same, so it never becomes the lasting password; admin-issued action links last 12 hours. | `users_choosing_a_password_may_not_keep_the_current_one`; `update_password_enforces_confirmation_and_policy` |
| 6.4.2 | Met | No hints or secret questions. | |
| 6.4.3, 6.4.4 | Met | The default reset-credentials flow asks a user with a second factor for it (a code, a security key or a recovery code) after the e-mailed link and before the new password; it never removes the factor. Losing every factor needs an administrator. | `reset_credentials::users_with_a_second_factor_prove_it_before_choosing_a_password`; `mail_flows::resets_ask_for_the_second_factor_before_a_new_password` |
| 6.5.1, 6.5.4 | Met | TOTP codes are single-use unless the realm allows reuse; recovery codes are single-use, 136 bits. | `otp::totp_codes_are_single_use_unless_reusable`; `recovery_codes::codes_are_shown_once_and_stored_after_confirmation` |
| 6.5.2 | Met | Recovery codes have 136 bits, so SHA-256 stores them; Argon2 for each of a user's codes would cost twelve password hashes per attempt. | `codes_are_grouped_unique_and_verify_loosely` |
| 6.5.3 | Met | The operating system's random generator (aws-lc-rs). | |
| 6.5.5 | Met by configuration | A TOTP code is accepted in its 30-second step and one step either side (`look_ahead_window`, 1 by default), so at most 90 seconds, and once only unless the realm allows reuse; realms set the period and the window (0 leaves the code its own step). | `otp::totp_codes_are_single_use_unless_reusable` |
| 6.6.2 | Met | Backchannel decisions are bound to their request. | `backchannel_requests_poll_until_the_device_decides` |
| 6.8.1-6.8.3 | Met | Links keyed by provider and subject; provider tokens and assertions verified, signed, bound to the login's request. | `first_login::accounts_linked_to_another_identity_of_the_provider_are_refused`; `signed::tests::symmetric_and_unsigned_tokens_are_refused`; `sign_on::assertions_naming_no_request_are_refused_whatever_wraps_them` |
| 6.8.4 | Met | Recentness comes from the provider: `max_age` goes on to it, and a login only it authenticated takes its `auth_time`. Strength falls back to the least: a brokered login is level 1 whatever the provider's `acr` and `amr` say, and higher levels need the realm's own steps (documented in authentication.md). | `logins_through_the_provider_pass_max_age_on_and_take_its_authentication_time` |

Not applicable: 6.6.1, 6.6.3.

### V7 Session Management

| Requirement | Status | How | Shown by |
|---|---|---|---|
| 7.1.1-7.1.3 | Met | Timeouts per session and token, justified against NIST SP 800-63B-4 with their deviations; concurrent sessions unlimited by default, limited per realm or client with denial or the end of the oldest; the federated systems and how their sessions end together ([sessions.md](sessions.md)). | `online_sessions_stop_at_idle_or_max_lifespan`; `logins_beyond_the_realm_limit_are_denied` |
| 7.2.1-7.2.3 | Met | Sessions are checked on the server; the single sign-on secret has 256 bits, stored hashed. | `browser_login::single_sign_on_cookies_open_only_the_session_holding_their_secret` |
| 7.2.4 | Met | Authenticating again in a single sign-on session gives it a new secret and the browser a new cookie; the old cookie signs nobody in. | `journeys::authenticating_again_replaces_the_single_sign_on_cookie` |
| 7.3.1, 7.3.2 | Met by configuration | Idle (30 minutes) and absolute (10 hours) session timeouts. | `online_sessions_stop_at_idle_or_max_lifespan`; `new_realm_has_secure_defaults` |
| 7.4.1, 7.4.2 | Met | Logout deletes the session; tokens check their session and revoked ids; disabled users are refused. | `logging_out_a_session_ends_it_and_names_the_clients_to_tell`; `disabled_users::disabled_users_are_not_signed_in_whatever_the_flow` |
| 7.4.3 | Met | A new password, a new factor and a removed one offer to end the other sessions (checked by default); the account API ends them on request too. | `journeys::a_new_password_signs_the_user_out_of_other_browsers_when_asked`; `required_actions::a_new_otp_signs_the_user_out_elsewhere_when_asked`; `sessions::users_end_one_session_or_every_other` |
| 7.4.5 | Met | Admins end a session, every session of a user, or, with the realm's `revokedBefore`, every session of the realm: tokens issued before are refused, and single sign-on cookies of sessions authenticated before sign nobody in. | `single_sessions_are_ended_by_id`; `journeys::a_revocation_ends_single_sign_on_until_the_user_signs_in_again` |
| 7.5.1, 7.5.2 | Met | Removing credentials, deleting the account, a new e-mail address and ending another session need a recent login (and the realm's level when set). Administrators' changes through the admin API need one too when their realm asks (`settings/admin`, off by default; service accounts exempt). | `account_api::deletion::sensitive_operations_ask_for_a_step_up_the_session_lacks`; `account_api::profile::new_e_mail_addresses_ask_for_a_step_up_the_session_lacks`; `account_api::sessions::ending_other_sessions_asks_for_a_step_up_the_session_lacks`; `admin_step_up::changes_need_a_recent_login_when_the_realm_asks_for_one` |
| 7.6.1 | Met | Client sessions live within the user session; clients force a login with `max_age` and `prompt=login`; logouts reach clients and upstream providers as documented ([sessions.md](sessions.md#federated-sessions)), the provider's own logouts end the sessions it signed in. | `max_age_and_prompt_login_authenticate_again`; `brokering::providers_log_users_out_over_the_back_channel` |
| 7.6.2 | Met by configuration | Consent per client (`consent_required`, on for anonymously registered clients). | `clients_requiring_consent_ask_once` |

Not applicable: 7.4.4.

### V8 Authorization

| Requirement | Status | How | Shown by |
|---|---|---|---|
| 8.1.1, 8.1.2 | Met | Every operation documents its roles (m8, OpenAPI `x-required-roles`); field rules in the user profile. | |
| 8.2.1 | Met | | `authorization_matrix::every_operation_answers_by_the_roles_it_documents`; `account_api::access::every_operation_asks_for_a_token_and_one_of_its_roles` |
| 8.2.2 | Met | Other tenants', realms' and users' objects are not found; escalation guards. | `authorization_matrix::ids_of_other_realms_and_tenants_are_not_found`; `escalation::admins_manage_no_users_holding_admin_roles_they_lack` |
| 8.2.3 | Met | Attribute permissions, locked attributes, write-only secrets. | `mail_settings_are_stored_without_answering_secrets`; `takeovers::only_realm_admins_trust_providers_e_mails` |
| 8.3.1 | Met | Roles are read from storage on every request. | `tokens_need_the_account_audience_and_a_role_allowing_the_operation` |
| 8.4.1 | Met | Row-level security per tenant; data keys per tenant. | `raw_sql_sees_only_the_bound_tenant`; `tenants_cannot_open_each_others_secrets` |

### V9 Self-contained Tokens

| Requirement | Status | How | Shown by |
|---|---|---|---|
| 9.1.1-9.1.3 | Met | Signatures verified with the realm's or provider's keys by `kid`, each key with its own algorithm, no `none`; `jku`/`x5u` ignored. | `tampered_tokens_are_rejected`; `algorithm_confusion_is_rejected` |
| 9.2.1 | Met | Tokens' `exp` and `nbf` are checked. Client assertions need `exp`, honour `nbf`, and are usable a minute after `iat` (or, without one, must expire within a minute), with 15 seconds of skew. | `id_token::tests::every_expectation_is_checked`; `lifetime::tests::assertions_are_usable_for_a_minute_after_they_were_issued` |
| 9.2.2, 9.2.3 | Met | `typ` per kind of token; the account and admin APIs check `aud`. | `hints_must_be_id_tokens_of_this_issuer`; `authorization::expired_misdirected_or_tampered_tokens_are_unauthenticated` |
| 9.2.4 | Met by configuration | One key signs tokens for every audience; `aud` names the resource servers a request named (`resource`), and the `resource_indicators` executor requires them. Without it, `aud` may be broad. | `token_requests_narrow_the_resources_of_codes_and_refresh_tokens`; `a_resource_indicators_policy_makes_clients_name_their_resources` |

### V10 OAuth and OIDC

The RFC 9700 section above covers most of this chapter.

| Requirement | Status | How | Shown by |
|---|---|---|---|
| 10.1.1, 10.4.1, 10.4.2, 10.4.4-10.4.6, 10.6.1 | Met | Code flow only, exact redirect URIs, single-use codes, rotated public refresh tokens, PKCE `S256`. | see RFC 9700 above |
| 10.1.2, 10.2.1, 10.2.2 | Met | As a client of other providers: `state` bound to the browser, `nonce`, PKCE, `iss` checked. | `login::tests::the_state_names_the_session_and_is_given_up_once`; `first_login::answers_that_do_not_verify_are_rejected` |
| 10.3.1-10.3.4 | Met | Resource servers (account, admin APIs) check audience, roles, the session's user, and recent logins for sensitive changes. | `removing_a_credential_needs_the_level_its_kind_is_checked_at` |
| 10.4.3 | Met by configuration | Codes live 60 seconds by default; the realm may set more. | `new_realm_has_secure_defaults` |
| 10.4.7 | Met | Anonymous registration only from the realm's trusted hosts (none by default), with consent required; the consent page warns that no administrator reviewed such a client. | `disabled_registrations_wait_for_an_administrator`; `consent::tests::clients_that_registered_themselves_without_a_token_come_with_a_warning`; `rendering::consent_pages_warn_about_clients_no_administrator_reviewed` |
| 10.4.8 | Met by configuration | Offline sessions without an absolute lifetime unless set. | `offline_sessions_only_idle_out_without_max_lifespan` |
| 10.4.9-10.4.11 | Met | Consents and sessions are revocable; every endpoint authenticates the client; full scope is off by default. | `revoking_consent_ends_the_offline_access_it_allowed`; `new_clients_are_locked_down` |
| 10.5.1-10.5.4 | Met | `nonce`, `aud`, `azp`, `sub` of provider ID tokens. | `id_token::tests::every_expectation_is_checked`; `identity::tests::identities_need_a_subject` |
| 10.5.5 | Met | Logout tokens are verified with the provider's asymmetric keys and need its issuer, the client as audience, a recent `iat`, a `jti` taken once, the back-channel logout event and no `nonce`, so neither a replayed token nor an ID token passes; `typ` must be `logout+jwt` when present, since providers often send none. | `logout_token::tests::foreign_old_or_nonced_tokens_are_refused`; `logout_token::tests::tokens_without_the_logout_event_do_not_parse`; `brokering::providers_log_users_out_over_the_back_channel` |
| 10.6.2 | Met | A logout without a hint asks the signed-in browser. | `logout_without_a_hint_is_confirmed_by_the_signed_in_browser_only` |
| 10.7.1 | Met by configuration | Consent per client. | `clients_requiring_consent_ask_once` |
| 10.7.2 | Met | The consent page names the client (warning when no administrator reviewed it), the scopes, the resource servers asked for, and how long the access lasts: the session, or until revoked for offline access. | `rendering::consent_pages_name_the_services_and_how_long_access_lasts`; `clients_requiring_consent_ask_once` |
| 10.7.3 | Met | Users review their consents, narrow them to some of their scopes and revoke them (account API); the application's sessions end with what it lost. | `consents_narrow_to_some_of_their_scopes_and_the_application_signs_in_again`; `revoking_consent_ends_the_offline_access_it_allowed` |

### V11 Cryptography

| Requirement | Status | How | Shown by |
|---|---|---|---|
| 11.1.1, 11.1.2 | Met | One inventory of keys and secrets with algorithms, sizes, uses, cryptoperiods and rotation ([cryptography.md](cryptography.md)); lifecycle details in [m3-crypto.md](migration/m3-crypto.md). Rotation is the operator's, not scheduled. | |
| 11.2.1, 11.2.2 | Met | aws-lc-rs, RustCrypto `argon2`, rustls; key rings per algorithm, sealed values versioned, `kc-server rekey`, rehash on login. | `rotating_data_keys_seals_with_the_newest`; `rekeying_seals_secrets_stored_in_the_open`; `parameter_changes_require_rehash` |
| 11.2.3 | Met | Generated keys have at least 128-bit strength: RSA 3072 bits (4096 for RS512 and PS512), EC P-256 and up, Ed25519, HS512; AES-128 and up. Keys of 2048 bits a realm had before or imports keep working until rotated. | `rsa_keys_of_new_realms_have_3072_bits` |
| 11.3.2, 11.6.1 | Met by configuration | Sealing uses AES-256-GCM-SIV. JWE takes the `enc` and `alg` clients choose, CBC-HMAC (OpenID Connect's default) and `RSA-OAEP` included; the `encryption_algorithms` client policy executor limits the clients it selects to approved ones, e.g. `A128GCM`/`A256GCM` with `RSA-OAEP-256`. | `encryption::tests::clients_encrypt_only_with_the_allowed_algorithms` |
| 11.3.1, 11.3.3 | Met | No ECB, no RSA1_5; sealing is bound to tenant and version. | `sealed_values_open_with_their_key_and_data_only` |
| 11.4.1 | Partly | SHA-1 remains where interoperability needs it: HMAC-SHA1 TOTP by default (realms may choose SHA-256 or SHA-512), JWE `RSA-OAEP` unless the `encryption_algorithms` executor rules it out, XML Encryption OAEP. | |
| 11.4.2 | Met | Argon2id (m=19456, t=2, p=1); imported PBKDF2 hashes are rehashed at the first login. | `hashes_verify_and_are_salted`; `pbkdf2_hashes_verify_and_reject_wrong_passwords` |
| 11.4.3 | Met | SHA-256 or longer elsewhere; SAML refuses RSA-SHA1. | `signature::weak_or_unexpected_algorithms_and_transforms_are_refused` |
| 11.5.1 | Met | Secrets are 256 bits; recovery codes 136 bits. | |

Not applicable: 11.4.4.

### V12 Secure Communication

| Requirement | Status | How | Shown by |
|---|---|---|---|
| 12.1.1, 12.1.2 | Met by configuration | Outbound TLS 1.2 and 1.3 with forward-secret AEAD suites (rustls); inbound TLS is the proxy's. | |
| 12.1.3 | Met by configuration | Client certificates from trusted proxies, against `client_certificates.trust_anchors`. | `oidc::clients_authenticate_with_certificates_from_trusted_proxies` |
| 12.2.1, 12.2.2 | Met | Realms refuse plain HTTP from external clients (or all); HSTS by default; TLS at the ingress. | `tls_requirement::plain_http_from_external_clients_is_refused` |
| 12.3.1-12.3.4 | Met by configuration | Outbound HTTP, SMTP and LDAP verify certificates when they use TLS. Realms' HTTP destinations need `https` by default; their SMTP and LDAP servers need TLS with `outbound.plaintext = "refused"` (allowed by default, as in Keycloak). PostgreSQL uses TLS as its URL says (`sslmode`), OTLP for `https` endpoints; the management listener is plain, for the platform's network. | `plain_http_is_refused_unless_allowed`; `starttls_servers_are_verified_against_the_trust_anchors`; `directory::tls_connections_trust_the_given_certificates`; `collector_tls::tests::collectors_are_reached_over_tls_trusting_the_configured_authorities`; `smtp::tests::servers_without_encryption_are_refused_where_the_destinations_refuse_them`; `adapter::tests::directories_without_encryption_are_refused_where_the_destinations_refuse_them` |

### V13 Configuration

| Requirement | Status | How | Shown by |
|---|---|---|---|
| 13.1.1 | Met | One list of every inbound and outbound connection, who sets each address (operator, realm administrator, registered client), how each is protected, and which are confined to public addresses ([connections.md](connections.md)). | `addresses_outside_the_allowed_networks_are_unreachable` |
| 13.2.1 | Met by configuration | PostgreSQL authenticates the server by a client certificate when the URL names one (`sslcert`, `sslkey`, read at every new connection, so renewed certificates need no restart), else by password. Prometheus scrapes `/metrics` with the operator's bearer token when `management.metrics_token` is set; health stays open for the platform's probes, limited by the network policy. | `certificates::client_certificates_authenticate_in_place_of_passwords`; `metrics_ask_for_the_operator_s_token_and_health_does_not` |
| 13.2.2 | Met by configuration | The server's role can be one that only reads and writes rows while another owns and migrates the schema (chart: `migrations.databaseUrlKey`); the storage contract holds under it. | `least_privilege` run of the storage contract; `roles::the_server_role_verifies_the_schema_and_cannot_change_it` |
| 13.2.3 | Met | No default credentials. | |
| 13.2.4, 13.2.5 | Met by configuration | Servers realms name are confined to public addresses and `outbound.allowed_networks`; the operator's destinations are those it configures. The chart's `networkPolicy.egress` makes a list of destinations the only way out of the pods. | `addresses_outside_the_allowed_networks_are_unreachable` |
| 13.3.1 | Met by configuration | Secrets are sealed in PostgreSQL with key encryption keys (on in the chart; without one the binary warns and stores them in the open), components' secret installation settings too; settings per use hold no secrets, and a component marking one secret is refused. | `secrets_are_sealed_in_every_row_and_open_again`; `settings::tests::settings_per_use_hold_no_secrets` |
| 13.3.2 | Met | Key encryption keys used for wrapping only; key files checked. | `unusable_key_files_and_repeated_ids_are_refused` |
| 13.4.1-13.4.3 | Met | Only the binary in the image; release builds; no directory listings. | |
| 13.4.4 | Met | `TRACE` and `CONNECT` are refused (405) on component routes; other routes answer their own methods only. | `components::the_operator_s_component_answers_below_its_name_in_every_realm` |
| 13.4.5 | Met by configuration | Health and metrics on the management listener, which listens on loopback unless `management.bind` names another address; a warning at startup while it is reachable from other hosts and `/metrics` asks for no token. | `management_listener_serves_health` |

### V14 Data Protection

| Requirement | Status | How | Shown by |
|---|---|---|---|
| 14.1.1, 14.1.2 | Met | Secret, personal, internal and public data, their inventory and what protects each level: at rest, in transit, access, logs, caches, export, retention (`docs/data-protection.md`). | |
| 14.2.1 | Met by configuration | No session or API secret travels in a URL. Authorization codes and action tokens do, as the protocols require, single-use and time-limited (`response_mode=form_post` keeps codes out of URLs). SAML responses go by HTTP-POST unless a provider is set to answer by the binding it asks for (`binding: requested`). | |
| 14.2.2, 14.3.2 | Met | Token, user info and introspection answers, login pages and every admin and account API answer carry `Cache-Control: no-store`. | `client_credentials_tokens_can_be_introspected_and_revoked`; `api_answers_are_not_cached` |
| 14.2.3 | Met | Pages load nothing from other origins. | `csp::pages_allow_only_their_own_scripts_and_styles` |
| 14.2.4 | Met by configuration | As documented (`docs/data-protection.md`); the purge job deletes expired invitations and lockout records that no longer count; events are kept for the realm's expiration, without one for good. | `login_failures` and `organization_invitations` storage contract tests |
| 14.3.1 | Met | Nothing authenticated stays in the browser: logout clears the `HttpOnly` cookies, pages and API answers are `no-store`, and no page uses browser storage. `Clear-Site-Data` is not sent: its `cookies` type clears the whole registrable domain, other realms and applications on it included. | `logout::hinted_logout_redirects_with_state_and_clears_the_cookie`; `api_answers_are_not_cached` |
| 14.3.3 | Met | Only `HttpOnly` cookies; no browser storage. | |

### V15 Secure Coding and Architecture

| Requirement | Status | How | Shown by |
|---|---|---|---|
| 15.1.1 | Met | Remediation timeframes by severity and routine updates of crates, toolchain and base images (`docs/supply-chain.md`). | |
| 15.1.2 | Met | Crates from crates.io only, checked by `cargo deny`; the crate list in the binary (`cargo auditable`), an SPDX SBOM per image, a CycloneDX SBOM per release. | `cargo deny check sources` |
| 15.2.1 | Partly | `cargo deny check` refuses vulnerable, unsound, unmaintained and yanked crates before every merge; no scheduled check between changes until CI. | `cargo deny check advisories` |
| 15.1.3 | Met | Resource-heavy work and its limits are documented (password hashing, components, rates, quotas). | |
| 15.2.2 | Met by configuration | Built-in bounds always on (hash concurrency, body sizes, YAML budget, pool and statement timeouts); rates and quotas unlimited unless set. | `alias_bombs_are_refused_before_they_expand`; `unauthenticated_requests_do_not_use_up_the_admins_rate` |
| 15.2.3 | Met | The in-memory development storage is a feature (`memory`) that images leave out: they start only with PostgreSQL configured. No test code, examples or development endpoints are in the binary. | `cargo tree -p kc-server -e normal --no-default-features --features "postgres wasm" -i kc-storage-memory` finds nothing |
| 15.3.1-15.3.5, 15.3.7 | Met | Write-only secrets, no redirects outbound, strict bodies, trusted proxies only, typed parsing, repeated parameters refused. | `rejections_and_redirects_are_final`; `repeated_parameters_are_rejected` |

Not applicable: 15.3.6.

### V16 Security Logging and Error Handling

| Requirement | Status | How | Shown by |
|---|---|---|---|
| 16.1.1 | Met | One inventory of logs, traces, metrics, stored events and event deliveries: what each records, its format, where it is stored, who reads it and for how long it is kept; the platform's retention and access are the operator's ([logging.md](logging.md)). | |
| 16.2.1 | Met | Stored events and the `log` listener's lines carry the address, session and actor; security events their address and path, the span the route, tenant, realm and request id. | `tracing::request_spans_carry_their_context_and_refusals_reach_the_security_log` |
| 16.2.2-16.2.5 | Met | UTC timestamps, documented sinks, JSON format in the chart, redacted `Debug`. | `debug_output_is_redacted` |
| 16.3.1 | Met by configuration | Login events stored per realm, or logged by the `log` listener (both off by default); metrics always. | |
| 16.3.2, 16.3.3 | Met | Every 401, 403 and 429 answer is a security event in the log (target `security`), with path, client address and reason; the span names the actor. Login answers from other origins, forged form tokens and sessions continued by other browsers are logged too (m10). | `tracing::request_spans_carry_their_context_and_refusals_reach_the_security_log` |
| 16.3.4 | Met | Failures of storage, keys, providers and directories are logged. | |
| 16.4.1 | Met | Both log formats escape control characters in messages and values: JSON by its encoding, the plain format as `\n`-style escapes, so no value starts a line of its own. | `plain::tests::values_and_messages_stay_on_their_line` |
| 16.4.2, 16.4.3 | Met by configuration | Logs go to the platform's collector and OTLP. | |
| 16.5.1-16.5.3 | Met | Generic error answers, details in logs only; 503 with `Retry-After`; failed steps fail the login. | `storage_outages_ask_clients_to_come_back_later`; `provider_errors_show_a_page` |

### V17 WebRTC

Not applicable.

### Open

What the checklist found and is not fixed yet, by weight:

- **Supply chain (15.2.1):** advisories are checked at every change, not on a schedule.

---
title: "M7 - Logout (kc-oidc, kc-login, kc-server)"
sidebar:
  label: "M7 - Logout"
  order: 7
---

| Keycloak | Kikkuroku |
|----------|-------------|
| `LogoutEndpoint.logout` parameter checks | `LogoutRequest::validate`: a typed `LogoutRequest` or a `Reason` |
| `confirmationNeeded` / `forcedConfirmation` | `LogoutRequest::decide(browser_session)` → `LogoutDecision::{LogOut, Confirm, NoSession}` |
| `AuthenticationManager.browserLogout` / `backchannelLogout` | `log_out_session` / `log_out_user` → `LoggedOut` (ended sessions, back-channel and front-channel targets) |
| `UserResource.logout` (admin sign-out) | `log_out_user(…, SessionScope::Online)`; `SessionScope::All` ends offline sessions too |
| `LogoutToken` (`JsonWebToken` with a `typ` claim) | `LogoutToken` claims, `typ` header `logout+jwt`, `LogoutEvents` for `events` |
| `DefaultTokenManager.initLogoutToken` | `BackchannelTarget::delivery` → `BackchannelDelivery` with a `Signed<LogoutToken>` |
| `ResourceAdminManager.sendBackChannelLogoutRequestToClientUri` | `BackchannelNotifier` port, `notify_backchannel` → one `BackchannelReport` per client |
| `FrontChannelLogoutHandler` | `FrontchannelTarget::logout_url`, `LoggedOut::frontchannel_urls`, the `frontchannel-logout` page |
| `LogoutEndpoint` (`/protocol/openid-connect/logout`) | `LoginService::log_out` / `confirm_log_out` → `Logout` with a `LogoutOutcome`, served by `kc-server` |
| `logout-confirm.ftl`, `frontchannel-logout.ftl` | `View::ConfirmLogout`, `View::FrontchannelLogout` (`logout-confirm.html`, `frontchannel-logout.html`) |
| `HttpClientProvider` back-channel `POST` | `HttpBackchannelNotifier` (`kc-server`), configured by `[backchannel_logout]` |

## HTTP

- `GET` and `POST …/protocol/openid-connect/logout` take the parameters from the query or the
  form. A repeated or invalid parameter shows the error page (400); nothing is redirected.
- The confirmation page posts to `POST …/login-actions/logout`. Keycloak keeps the logout in an
  authentication session and posts its `session_code` to `…/logout/logout-confirm`; here the
  form carries a signed token (HS512, `typ` `logout-confirmation+jwt`, valid for the realm's
  login timeout) with the request's parameters and the session to end. The answer is accepted
  only from the realm's origin (`Origin`, as on the login pages) and only while the browser's
  identity cookie still names that session; the parameters are validated again. A browser
  signed in with another session gets the error page; one already signed out goes on as if
  logged out.
- After the logout committed, the identity cookie is cleared (`Max-Age=0`), also when there was
  no session to end. With front-channel clients the browser gets the front-channel page; else
  it is redirected to the post-logout redirect URI (with `state`), else shown the logged-out
  page.
- The front-channel page loads every client's logout URL in a hidden iframe and links to the
  post-logout redirect URI; a fixed script, allowed by the page's CSP nonce, follows the link once the
  iframes loaded, and without JavaScript the user follows it. Without a redirect URI the page
  says the user is logged out. The realm's Content Security Policy gets the iframes' origins in
  its `frame-src` directive (added when missing, replacing `'none'`), like Keycloak's
  `allowFrameSrc`.
- `ui_locales` chooses the page language before `Accept-Language`.
- Logout tokens are sent in a background task after the commit, so the browser never waits for
  slow or unreachable clients; Keycloak sends them within the request. The outcome of each
  delivery is logged with client and session, never with the token.
- Every ended session records a `Logout` event (user, session, the request's client when one
  was identified, `redirect_uri` detail) through the login service's event publisher, stored
  as the realm configures and sent to listeners after commit, and counted in
  `kc_login_events_total{event="logout"}`.
- Discovery advertises `end_session_endpoint`, `frontchannel_logout_supported`,
  `frontchannel_logout_session_supported`, `backchannel_logout_supported` and
  `backchannel_logout_session_supported` (all `true`; the session variants because `iss` and
  `sid` are always sent to front-channel clients and `sid` whenever a client asks for it).

## Back-channel delivery (`HttpBackchannelNotifier`)

- A `POST` with the form parameter `logout_token`, without following redirects, within
  `timeout_secs` per attempt. 200 and 204 count as delivered; unreachable clients and 5xx
  answers are retried up to `attempts` in all, waiting `backoff_millis` before the first retry
  and twice as long before each further one; any other status is final.
- Only `https` URLs, unless `allow_http` is set (development), at public addresses and in
  `outbound.allowed_networks` ([m4-server.md](m4-server.md#outbound-destinations-m22)); Keycloak posts to any URL.
- Configuration (`[backchannel_logout]`, `KC_BACKCHANNEL_LOGOUT__*`): `allow_http = false`,
  `timeout_secs = 5`, `attempts = 3`, `backoff_millis = 500`. `OidcServices::default()` sends
  nothing (`NoBackchannel`); `OidcServices::for_config` builds the HTTP notifier.

## RP-initiated logout

- Parameters: `id_token_hint`, `client_id`, `post_logout_redirect_uri`, `state`, `ui_locales`.
  Not ported: `logout_hint`, `initiating_idp`, the legacy `redirect_uri`, and the `+` value
  meaning "same as the redirect URIs". A `refresh_token` in the POST form makes the request a
  logout with a refresh token (below).
- `id_token_hint` must be an ID token (`typ` `JWT`) signed with one of the realm's keys, with
  this realm's `iss` and an `aud` containing its `azp`. Expired hints are accepted, as the
  specification asks, to name the client and the session; an expired hint never skips the
  confirmation.
- A hinted logout ends the session without asking only when the browser navigates to it: a
  request whose fetch metadata (`Sec-Fetch-Dest`) says the browser loads the answer into a
  page (an image, a frame, a script's request) gets the confirmation page, so a page cannot
  sign its visitors out with an embedded URL. Requests without fetch metadata count as
  navigations. Keycloak logs out on any hinted `GET`.
- Errors are never redirected: every failure is shown on an error page. Keycloak shows a
  confirmation page for an unknown `client_id`; here an unknown or disabled client, named by
  `client_id` or by the hint's `azp`, is `UnknownClient`. `client_id` and the hint naming
  different clients is `LogoutClientMismatch`.
- `post_logout_redirect_uri` needs an identified client (`PostLogoutRedirectWithoutClient`)
  and must equal one of its `post_logout_redirect_uris` exactly (`PostLogoutRedirectUriMismatch`):
  no wildcards, no resolution against the root URL. `state` is only returned on the redirect.
  Keycloak's `+` (the redirect URIs count too) is the typed setting
  `post_logout_redirects: AlsoRedirectUris` (admin API:
  `oidc.postLogoutRedirects: "also_redirect_uris"`), not a magic list entry.
- `ui_locales` keeps the valid tags in order and drops the rest.
- Confirmation: the session ends without asking only when the browser carries the identity
  cookie of the session a hint that has not expired names. A hint is no authority of its own:
  ID tokens are handed to every relying party and travel in the query of this very endpoint,
  so whoever holds one, of any age, would otherwise sign its user out of every application.
  A browser with another session, an expired hint or no hint is asked first; a browser
  without the cookie is shown the confirmation page too, and confirming ends the session only
  for a browser that holds it by then, so a request from elsewhere ends nothing. Without a
  session and without a hint naming one there is nothing to end. Keycloak ends the hinted
  session of a browser that has no cookie. Logout with a refresh token and back-channel
  logout, which authenticate the client or the provider, are not affected.

## Logout with a refresh token

Keycloak's `LogoutEndpoint.logoutToken`: a `POST …/protocol/openid-connect/logout` whose form
carries `refresh_token` ends the token's user session for a client without a browser. Keycloak
calls it legacy; it is kept here as the server-side counterpart of RP-initiated logout
(`kc_oidc::logout::log_out_with_refresh_token`).

- The client authenticates as at the token endpoint (public clients send `client_id`); the
  refresh token must be one of this realm's, issued to that client. A DPoP- or
  certificate-bound token needs a proof of its key or its certificate, as for a refresh.
  Errors are OAuth errors in JSON (`invalid_client` 401, `invalid_grant` 400), with CORS for
  the client's origins; the endpoint answers CORS preflight requests.
- Expired refresh tokens are accepted, as in Keycloak. A token issued before its session
  started, or naming another user than the session's, is `invalid_grant`.
- The token's session (online or offline) ends with all its client sessions, and every client
  with a back-channel logout URL is told after the commit; the answer is `204` either way.
  A session that already ended, or one the client no longer takes part in (its refresh token
  was revoked), ends nothing; Keycloak ends the session whenever it still exists.
- Every ended session records a `Logout` event with the client and the request's address.
- The realm's client policies check the request as a `Revocation` event (M17): holder-of-key
  and DPoP executors need the proof, the client authenticator executor the client's method.
- Upstream identity providers are not logged out: that needs the browser (RP-initiated logout
  goes through the upstream logout); Keycloak tries back-channel logout at providers that
  support it.

## Ending sessions

- Logout is one transaction: the user session is deleted (storage deletes its client sessions)
  and the clients to tell are returned; notifications run after commit, so a failing client
  never undoes a logout. There is no `LOGGING_OUT` session state.
- A missing or expired session ends nothing (an empty `LoggedOut`).
- Offline sessions survive logout of the online session, as in Keycloak.
- Every client with a live client session in an ended session is a target, including the one
  that asked for the logout. A client with both a back-channel and a front-channel logout URL is
  told on both channels (Keycloak's `frontchannelLogout` flag makes it either/or).
- Not ported: the adapter `k_logout` call to the management URL of clients without a
  back-channel logout URL (adapters are legacy), and logging out at the upstream identity
  provider (M14).

## Logout tokens (Back-Channel Logout 1.0)

- Header `typ` `logout+jwt`; no `typ` claim. Claims: `iss`, `aud` (the client id), `iat`, `exp`
  two minutes after `iat` (`LOGOUT_TOKEN_LIFESPAN_SECS`), `jti`, `sub` (the user id), `sid`
  only when `BackchannelLogout::session_required`, and `events` with the back-channel logout
  event. Never a `nonce`.
- `revoke_offline_sessions` adds Keycloak's `revoke_offline_access: true` member to `events`,
  asking the client to drop its offline tokens; the server's own offline sessions are left alone.
- Signed like the client's ID tokens: the client's `signature_algorithm`, else the realm's.
- Logout token mappers (`LogoutTokenMapper`, e.g. pairwise `sub`) are not ported.
- Delivery goes through the `BackchannelNotifier` port: POST of the form parameter
  `logout_token`, with timeout and retry policy in the adapter (see above). Outcomes are
  `Delivered` (200 or 204), `Rejected { status }` and `Unreachable`. Up to
  `BACKCHANNEL_CONCURRENCY` tokens are sent at once; Keycloak sends them one by one inside the
  request.

## Front-channel logout (Front-Channel Logout 1.0)

- Each URL is the client's `frontchannel_logout_url` with `iss` and `sid` added to its query;
  there is no `frontchannel_logout_session_required` switch, and no fallback to the client's
  base URL when the logout URL is missing.
- Front-channel logout relies on the client's cookies inside an iframe on the server's page.
  Browsers that block third-party cookies keep the client from seeing its session, so the
  client cannot end it; clients that need reliable logout use the back channel.

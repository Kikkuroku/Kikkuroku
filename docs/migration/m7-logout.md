# M7 — Logout (`kc-oidc`)

| Keycloak | keycloak-rs |
|----------|-------------|
| `LogoutEndpoint.logout` parameter checks | `LogoutRequest::validate`: a typed `LogoutRequest` or a `Reason` |
| `confirmationNeeded` / `forcedConfirmation` | `LogoutRequest::decide(browser_session)` → `LogoutDecision::{LogOut, Confirm, NoSession}` |
| `AuthenticationManager.browserLogout` / `backchannelLogout` | `log_out_session` / `log_out_user` → `LoggedOut` (ended sessions, back-channel and front-channel targets) |
| `UserResource.logout` (admin sign-out) | `log_out_user(…, SessionScope::Online)`; `SessionScope::All` ends offline sessions too |
| `LogoutToken` (`JsonWebToken` with a `typ` claim) | `LogoutToken` claims, `typ` header `logout+jwt`, `LogoutEvents` for `events` |
| `DefaultTokenManager.initLogoutToken` | `BackchannelTarget::delivery` → `BackchannelDelivery` with a `Signed<LogoutToken>` |
| `ResourceAdminManager.sendBackChannelLogoutRequestToClientUri` | `BackchannelNotifier` port, `notify_backchannel` → one `BackchannelReport` per client |
| `FrontChannelLogoutHandler` | `FrontchannelTarget::logout_url`, `LoggedOut::frontchannel_urls` |

The HTTP side (`kc-server`) wires these up: it validates the request, decides from the SSO
cookie, ends the session, commits, then sends the logout tokens and renders the front-channel
page or redirects.

## RP-initiated logout

- Parameters: `id_token_hint`, `client_id`, `post_logout_redirect_uri`, `state`, `ui_locales`.
  Not ported: `logout_hint`, `initiating_idp`, the legacy `redirect_uri`, logout by
  `refresh_token` in the POST form, and the `+` value meaning "same as the redirect URIs".
- `id_token_hint` must be an ID token (`typ` `JWT`) signed with one of the realm's keys, with
  this realm's `iss` and an `aud` containing its `azp`. Expired hints are accepted, as the
  specification asks.
- Errors are never redirected: every failure is shown on an error page. Keycloak shows a
  confirmation page for an unknown `client_id`; here an unknown or disabled client, named by
  `client_id` or by the hint's `azp`, is `UnknownClient`. `client_id` and the hint naming
  different clients is `LogoutClientMismatch`.
- `post_logout_redirect_uri` needs an identified client (`PostLogoutRedirectWithoutClient`)
  and must equal one of its `post_logout_redirect_uris` exactly (`PostLogoutRedirectUriMismatch`):
  no wildcards, no resolution against the root URL. `state` is only returned on the redirect.
- `ui_locales` keeps the valid tags in order and drops the rest.
- Confirmation: the session ends without asking when the hint names the browser's session, or
  when the browser has none and the hint names one. Any other browser session needs the user's
  confirmation; without any session there is nothing to end.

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
  `logout_token`, with timeout and retry policy in the adapter. Outcomes are `Delivered`
  (200 or 204), `Rejected { status }` and `Unreachable`. Up to `BACKCHANNEL_CONCURRENCY` tokens
  are sent at once; Keycloak sends them one by one inside the request.

## Front-channel logout (Front-Channel Logout 1.0)

- Each URL is the client's `frontchannel_logout_url` with `iss` and `sid` added to its query;
  there is no `frontchannel_logout_session_required` switch, and no fallback to the client's
  base URL when the logout URL is missing.
- Front-channel logout relies on the client's cookies inside an iframe on the server's page.
  Browsers that block third-party cookies keep the client from seeing its session, so the
  client cannot end it; clients that need reliable logout use the back channel.

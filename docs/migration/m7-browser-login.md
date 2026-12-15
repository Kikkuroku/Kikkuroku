---
title: "M7 - browser login (kc-authn, kc-login, kc-theme)"
sidebar:
  label: "M7 - Browser login"
  order: 7
---

| Keycloak | Kikkuroku |
|----------|-------------|
| `RootAuthenticationSessionModel` + tabs | one `AuthenticationSession` per authorization request, bound to the browser by a cookie secret whose hash it stores |
| `AuthenticationProcessor`, `DefaultAuthenticationFlow` | `FlowEngine`: interprets the step tree with Keycloak's requirement semantics over an immutable session value |
| `Authenticator` / `ConditionalAuthenticator` SPI | `Authenticator` and `Condition` traits; `Registry` of providers by id; unknown ids are an error |
| `AuthenticationExecutionModel` statuses | `FlowProgress { statuses, current }` with `StepStatus` |
| `RequiredActionProvider` | `RequiredActionProvider` trait + `RequiredActions` registry, run between flow success and code issuance |
| Application-initiated actions: `kc_action=ALIAS[:param]`, `initiatedActionSupport()`, `maxAuthAge` (5 minutes), `cancel-aia`, `kc_action_status` | `kc_action=alias[:parameter]` with our kebab-case aliases (`update-password`, `configure-totp`, …) in `AuthorizationRequest::action`; refused (`invalid_request`) when malformed or with `prompt=none`. The signed-in user goes through the action among the pending ones, if its provider says `initiated_by_applications` (every built-in one does) and the realm enables it, else the status is `error`. A single sign-on session authenticated more than five minutes ago (`ACTION_MAX_AUTH_AGE`) signs in again first. The action's pages offer to cancel (`cancel-aia`); a user who has the same action pending goes through it anyway. The code response carries `kc_action` and `kc_action_status` (`success`, `cancelled`, `error`), and the provider gets the request (`ActionContext::requested`, `parameter()`). Per-action `maxAuthAge` configuration is not ported |
| `UPDATE_PROFILE` (`UpdateProfile`, `update-profile.ftl`) | `update-profile` (`UpdateProfile`): the attributes the realm's user profile lets users edit in the update profile context, filled in with their current values; the submission is validated like any profile change, and usernames or e-mail addresses other users have are refused on their fields. A changed e-mail is no longer verified, so `verify-email` follows when the realm verifies e-mails (Keycloak adds `UPDATE_EMAIL` instead when that feature is on). Records `update_profile` with `updated_attributes` (the changed attribute names; Keycloak records `previous_*`/`updated_*` values). Clients may ask for it (`kc_action=update-profile`) |
| Locale selection (`DefaultLocaleSelectorProvider`, `kc_locale`, `KEYCLOAK_LOCALE` cookie, locale dropdown) | Pages and e-mails of a login prefer, in this order: the locale picked on the request (`kc_locale`), the one picked earlier in the login (session note `locale`), the user's `locale` attribute once the login knows the user, the client's `ui_locales`, the `KC_LOCALE` cookie, then `Accept-Language`, else the realm's default; only locales the realm supports count. Picking needs realm localization; it sets `KC_LOCALE` (a session cookie on the realm's path). Pages show a switcher when the realm supports several locales: a link per locale to the same page of the same flow with `kc_locale` |
| `UPDATE_USER_LOCALE` (`UpdateUserLocaleAction`) | `update-locale` (`UpdateLocale`): keeps the locale picked during the login in the user's `locale` attribute; triggered only by a pick (`RequiredActionProvider::triggered` sees the authentication session), no page. Keycloak also refreshes or expires the locale cookie from the user's locale; here the cookie only follows picks |
| `delete_credential` (`DeleteCredentialAction`, `CredentialDeleteHelper`) | `delete-credential` (`DeleteCredential`), only at a client's request: `kc_action=delete-credential:{credential id}`. The credential must be the user's and of a kind users may remove (`CredentialKind::removable`: not a password), and the login must have reached the level the client's browser flow checks that kind at (`CredentialLevels`, `Standing`); otherwise the status is `error` instead of Keycloak's error page. The user confirms on a page naming the credential (its label, else its kind); deleting records a `remove_credential` event with `credential_type`, `credential_id` and `credential_user_label`. Keycloak raises the requested level to the credential's on its own; here the client asks for it (`acr_values`), see [m7-step-up.md](m7-step-up.md). Federated credentials and the `{type}-id` placeholder ids are not ported |
| `delete_account` (`DeleteAccount`) | `delete-account` (`DeleteAccount`), disabled by default, only at a client's request and for users holding the `account` client's `delete-account` role; otherwise the status is `error` (Keycloak shows an error page). Once the user confirms, the user is deleted with their sessions and authentication session, a `delete_account` event is recorded, and the login ends on an info page linking to the client's root URL; the client gets no response. Until the account client of M12 is part of the blueprint, realms create it with that role themselves |
| `PasswordPolicy` providers | `kc_core::password_violations`: one pure check returning every violation |
| FreeMarker login theme | `PageRenderer` port (`render` with a typed view model per page, `asset` for the files pages load); built-in minijinja theme with a base layout, HTML auto-escaping, assets addressed by their digest, and JSON message bundles (en, pl), overlaid like the e-mails' (`kc_i18n::Catalog`: fallback, language, full locale) and overridden by the realm's `LocalizedTexts` |
| `KEYCLOAK_IDENTITY` cookie (a signed token) | `KC_IDENTITY`: opaque, `{user session id}.{secret}`; the user session stores the secret's hash (`UserSession::browser`). No key signs it, so key rotation keeps browsers signed in, and ending the session revokes it. A login that signs in by single sign-on alone keeps the browser's cookie; a fresh login or a step-up, even into the same session, stores a new secret, so the cookie changes and the old one stops working |
| `AUTH_SESSION_ID` cookie | `KC_BINDING`: a random secret; only its hash is stored |
| `KEYCLOAK_SESSION`, `AUTH_SESSION_ID_LEGACY`, `KC_STATE_CHECKER` cookies | not ported |
| `LoginActionsService`, `session_code`, `execution`, `tab_id` | `POST …/login-actions/{session}/{step}` answers the page `{step}` of the authentication session: its version when the page was shown (`kc_login::Step`). Each form carries `form_token`, a MAC of session and step keyed with the hash of the browser's binding secret (`FormToken`); the hash never leaves the server, so only pages shown to that browser have valid tokens. An answer to an earlier page (back button, second tab, double submit) shows the current page instead, as Keycloak does for a replayed `session_code`; a token the session did not issue is `invalid_request`. `GET …/login-actions/{session}` shows the current page (also with `kc_locale`) |
| `LoginActionsService.restartSession` (`…/login-actions/restart`, "Restart login") | a `restart` field on the page's form: the session starts the browser flow over, forgetting the user, the secrets the attempt kept (an OTP enrolment secret shown, identity provider tokens) and its user session notes, and records `restart_authentication`. What the session is for survives a restart or a switch to registration or credential reset: a device approval still approves the device and an invitation is still accepted instead of issuing a code; a session opened from a link that only runs required actions refuses both. Pages offer it once the browser flow got past one of its pages, whether or not the user exists, so the offer reveals nothing about accounts; registration and credential reset link back to the login instead. Keycloak also logs out a user session found during re-authentication; here the single sign-on session stays until the login completes: a login that completes as another user than the one the browser was signed in as ends that session (logout event, back-channel logout of its clients), where Keycloak refuses with "already authenticated as different user"; the same user keeps their session |
| `AuthorizationEndpoint` | `GET/POST …/protocol/openid-connect/auth`, validated by a pure `kc_oidc::authorize::validate` |
| PAR endpoint | `POST …/protocol/openid-connect/ext/par/request`; `request_uri` is single-use and stored hashed |

## Semantics

- A level of a flow whose required steps were all skipped (e.g. a conditional sub-flow whose
  condition did not match) is not successful, as in Keycloak.
- A required step the user is not set up for (e.g. OTP without an OTP credential) adds the
  step's setup action (`configure-totp`) instead of failing.
- Unknown users and wrong passwords get the same page; unknown users still pay for one Argon2
  verification. A temporarily locked user sees the invalid-credentials message, not the lockout.
- Brute-force protection in the steps: passwords and passkeys count as first-factor failures,
  OTP codes, security keys and recovery codes as second-factor ones. A first factor that
  verifies clears the failures and lockouts but keeps the second-factor failures; a second
  factor that verifies clears everything (`kc_core::after_success`, as Keycloak's
  `clearFailures`/`clearPrimaryAndSecondaryAuthFailures`), so the second-factor limit counts
  across logins. Each lockout is recorded for the user: `user_disabled_by_temporary_lockout`
  (`num_failures`, `not_before`) or `user_disabled_by_permanent_lockout`, which also disables
  the user; Keycloak's `disabledReason` attribute is not set. Steps record such events through
  `Outcome::Recording`; the flow's `Run::events` reach the realm's events with the login.
- A locked user's answers are refused at every step that checks a credential, without checking
  or counting them: passwords and passkeys (the invalid-credentials message), OTP codes and
  recovery codes (their invalid-code message, as Keycloak's `OTPFormAuthenticator` does) and
  security keys; a step component's answer does not reach the component, and the login fails
  with the error `user_temporarily_disabled`. A session already past the password therefore
  cannot go on guessing second factors once a lockout starts.
- A password change a client asks for (`kc_action=update-password`) asks for the current
  password too, unless the same login just verified it (the authentication session's
  `pwd` method) or the user has none; a provider's user is asked when the provider keeps their
  password. The current password is checked like one at login: a wrong one counts towards
  brute-force protection, a locked user's is refused unchecked, and each wrong one records
  `update_password` with the error `invalid_user_credentials`. Changes after a reset link, or
  required by an administrator or an expired password, ask for none. Keycloak's
  `UpdatePassword` relies on `maxAuthAge` only; here the recent login stays required as well.
- A disabled user is never signed in, whatever the flow: steps that identify a user without
  checking a credential (the username form, a component step) leave the check to the end of the
  flow, which fails the login as `user_disabled` (Keycloak's `AuthenticationProcessor`
  validates the user the same way).
- Errors that concern the client or its redirect URI are shown to the user and never
  redirected; every other error goes back to the client with `iss` (RFC 9207).
- Only `response_type=code`; PKCE only `S256`; `plain` is refused; public clients and clients
  with `require_pkce` must send a challenge.
- `acr` is the value of the level the login reached; in flows without levels it is `1` when
  the user authenticated in the request and `0` when the single sign-on session was reused
  (see [m7-step-up.md](m7-step-up.md)).
- Consent: clients with `consent_required` ask for every granted scope that is shown on consent
  screens and not consented to before (all of them with `prompt=consent`); denial answers
  `access_denied`, `prompt=none` answers `consent_required`. Besides the client and the scopes,
  the page names the resource servers the request asks for (`resource`, RFC 8707) and how long
  the access lasts: while the user stays signed in, or, when `offline_access` is granted, until
  the user revokes it. Headless challenges carry them as `resources` and `lasting` (`session`,
  `until_revoked`). Keycloak's consent screen shows the client and the scopes.
- Cookies are `HttpOnly`, `SameSite=Lax` and, over HTTPS, `Secure`. When the tenant has the
  host to itself (host mode, or its canonical domain) and the server runs over HTTPS, they are
  `__Host-` cookies on `/`, named after the realm (`__Host-KC_IDENTITY-{realm}`) so that the
  tenant's realms keep theirs apart; on a host shared by tenants they live on the realm's path,
  with the `__Secure-` prefix over HTTPS. The host of the request decides, not only the
  tenant's settings: a tenant with a canonical domain that is reached by path on the server's
  own host (`/t/{tenant}/realms/{realm}` in path mode) gets path cookies there, since
  `__Host-` cookies on `/` of that host would replace those of every other such tenant with a
  realm of the same name (M22). Keycloak scopes its cookies to the realm path without
  prefixes. The identity cookie of a remembered session (remember me) lasts as long as the
  session; otherwise it ends with the browser session. A login that authenticates the user
  again in the session (`prompt=login`, `max_age`, a step-up) gives it a new secret and the
  browser a new identity cookie; the cookie from before signs nobody in (OWASP ASVS 7.2.4).
  Keycloak keeps the session's cookie.
- CSRF, in layers:
  - cookies are `SameSite=Lax`;
  - answers are accepted only from the browser whose binding secret the session stores;
  - answers must carry the page's form token;
  - every POST of the login pages (answers, logout and action link confirmations) must come
    from the realm's origin. An opaque `Origin` (`null`), or none with fetch metadata, counts
    only with `Sec-Fetch-Site: same-origin`; requests with neither header (clients other than
    browsers) are not refused for it, as the token and the binding still apply.
- Answers other than pages carry headers of the server's instead (OWASP ASVS 3.4), wherever
  their route sets none:
  - `X-Content-Type-Options: nosniff`;
  - `Content-Security-Policy: frame-ancestors 'none'`;
  - `Strict-Transport-Security` from `http.strict_transport_security` when `http.public_url` is
    https. The default is a year, subdomains included; `null` leaves it to the proxy in front.

  That covers the APIs, the protocol endpoints, theme files and unknown paths, and HSTS covers
  the pages too: it acts on the whole host, so the realm's `strictTransportSecurity` is kept
  but never sent, and a page over plain HTTP carries none. In Keycloak, only pages carry the
  realm's headers, HSTS included. A realm that drops `nosniff` from its pages gets the
  server's there too.
- Every page is `Cache-Control: no-store` and carries the realm's security headers
  (`SecurityHeaders`: Content Security Policy with `frame-ancestors`, `X-Frame-Options`,
  `Referrer-Policy`, …), as do the redirects. Pages also get a second policy of their own:
  `script-src` allows only the response's nonce, which the theme's scripts carry (the inline
  ones and the WebAuthn script it loads), `style-src` only the page's own origin, where its
  stylesheet comes from, so no inline style applies, plus `object-src 'none'` and
  `base-uri 'none'`. Browsers enforce
  both policies, so the realm's cannot loosen the page's. The front-channel logout page's realm
  policy also lets it frame the clients' logout URLs. Pages showing a human check add
  `'strict-dynamic'` to their `script-src`, so the vendor's script (loaded with the nonce) can
  load its own, and the realm policy lets them frame the check's origins (see
  [m11-email.md](m11-email.md)). Keycloak sends only the realm's headers.
- The built-in theme follows Material 3: on a wide screen the form and a panel drawn from the
  palette with the realm's name, below 60rem the panel as a band over the form; filled fields,
  pill-shaped buttons (`secondary` outlined, `danger` in the error colour), Material's
  checkboxes and radios. The stylesheet has three cascade layers (`kc.tokens`, `kc.base`,
  `kc.components`). Every design value is a custom property of the first (`--kc-*`: colours,
  type scale, spacing, shapes, sizes, motion), and the colour roles are tones of one seed
  (`--kc-seed`, `oklch(from …)`) for light and dark schemes (`light-dark()`). Styles outside
  the layers win over them, so a stylesheet loaded after the theme's re-brands the pages by
  setting properties (`:root { --kc-seed: #0f766e; }`) without fighting selectors. Keycloak's
  themes are FreeMarker templates (or Keycloakify bundles) reading Keycloak's own data model;
  they do not load here.
- The theme's stylesheet and WebAuthn script are compiled into the binary and served at
  `…/realms/{realm}/resources/{digest}/{name}`: `{digest}` is the start (16 hex digits) of the
  SHA-256 of the file, so the answer is `Cache-Control: public, max-age=31536000, immutable`
  and a changed file comes at another URL. Pages name them by the issuer's path, so they load
  from whichever host of the tenant shows the page, an alias serving in place included. A path
  whose digest is not the file's (a page of another release, during a rolling update) gets this
  release's file with `no-cache` rather than a 404; an unknown name gets a 404. Keycloak serves
  `/resources/{version}/{type}/{theme}/…` once per installation, cached for a year.
- The operator replaces the built-in theme's files for every realm (open decision 6):
  `theme.directory` holds `templates/` (the pages, the `base.html` layout, the `macros.html`
  components) and `static/` (the stylesheet and the WebAuthn script); each file there replaces the
  built-in one of the same path, the others stay built in, and files of other paths are logged
  and ignored.
  - `kc-server theme list` prints the paths; `kc-server theme eject <path>…` copies built-in files
    into the directory to start from, never over a file there unless `--force`.
  - The directory is read with non-blocking I/O at the start, where files that do not make a
    theme (a template that does not parse) stop the server, and again every
    `theme.reload_interval_secs`: a changed directory is built off the runtime's threads and
    swapped in (`ThemeCell`, an `ArcSwap` read once per page); files that make no theme are
    logged once and leave the last good theme. A changed stylesheet comes at a new digest; pages
    rendered before name the old one and get the current file with `no-cache`.
  - Each instance reads its own directory, so instances behind one address should mount the
    same files (one ConfigMap per folder, see `deploy/README.md`); while a change propagates,
    instances may briefly show different versions.
  - Operator templates run with the page's nonce like the built-in ones: the directory is the
    operator's, not a tenant's, which is why tenants get typed settings only.
- Realms choose their look with typed settings only (open decision 6): `Realm::theme`
  (`ThemeSettings`), in the admin API at `/settings/theme` (`{"layout", "seed"}`), stored with
  the realm's other settings.
  - `layout` puts `data-layout` on the page, and the theme's stylesheet arranges it:
    - `split` (default): the form beside the panel, the panel a band above it below 60rem;
    - `centered`: the form on a card amid the panel's ground, the realm's name above it;
    - `background`: the same card over the panel's whole picture;
    - `minimal`: the form alone, the realm's name a label on the form's edge.
  - `seed` (`#rrggbb`, kept lowercase, nothing else accepted, so nothing but a colour reaches
    CSS) becomes the realm's stylesheet. It is generated from the settings, addressed by a digest
    of its content and served at `…/resources/{digest}/realm.css` after the theme's. It holds
    one layer, `kc.realm`, which comes after the theme's layers, so its properties win over the
    theme's while unlayered stylesheets still win over it. Without a seed, pages link no
    stylesheet of the realm.
  - Changing the settings changes the digest, so browsers load the new stylesheet with the next
    page. A path whose digest is not the current one gets the current stylesheet with
    `no-cache`, or an empty one when the realm sets no colour, rather than a 404. Such a path
    comes from a page rendered before a change, or by an instance whose cache has not seen it
    yet.
  - Two images complete the settings: `logo`, shown in place of the realm's name (the name
    becomes its `alt` text), and `panel`, the panel's picture in place of the palette's, under a
    scrim (`--kc-hero-scrim`) that keeps the name legible.
    - They are uploaded at `PUT …/settings/theme/{logo,panel}` (the image's bytes, as PNG,
      JPEG, WebP or SVG, at most 2 MiB) and removed with `DELETE`. Their digests show read-only
      in `/settings/theme`, and a `PUT` of the settings keeps them. The `Content-Type` has to
      name the format the first bytes show; for SVG, the first element after the prolog has to
      be `svg`. Anything else gets a 415.
    - An SVG image has to be a drawing (400 otherwise, naming what it holds besides): plain XML
      without a document type, of SVG elements that draw (shapes, text, gradients, patterns,
      masks, filters, `use`, `style`; `metadata` with whatever editors keep there), no event
      handler attributes, and no reference outside the image: `href` and `url(…)` name its own
      elements (`#id`), and no `javascript:` or `@import`. `script`, `foreignObject`, `image`,
      `a` and animations are refused (OWASP ASVS 1.3.4).
    - They are stored in the realm's storage (`ThemeImageRepository`, the table `theme_images`
      with row-level security), once per realm under their SHA-256, and deleted with the realm.
      Changing or removing an image deletes the realm's images the settings no longer show, in
      the same transaction, so a realm keeps at most two.
    - Pages load them from the realm's own resources, never from another host, so the page
      policy stays `'self'` and browsers tell no third party about the login:
      `…/resources/{sha256}/logo` (an `<img>`), and the panel through the realm's stylesheet
      (`url("../{sha256}/panel")`, relative to it).
    - Each answer has `nosniff` and `Content-Security-Policy: default-src 'none'; …; sandbox`,
      so an SVG opened on its own runs no script. A path naming another digest (a page shown
      before a change) gets the slot's current image with `no-cache`; a slot without an image is
      a 404.
    - Realm documents (M9) do not carry the theme settings or the images.
- The default `Referrer-Policy` is `same-origin` (Keycloak: `no-referrer`): with `no-referrer`
  browsers send `Origin: null` on the login forms, and the realm's pages never leak a referrer to
  other sites either way.
- CORS on token, userinfo and revocation is granted only to the client's web origins, never
  with wildcards.
- The pages that change a way to sign in offer "Sign out from other devices"
  (`logout-sessions`, checked by default): a new password, OTP, security key or passkey,
  recovery codes, and removing a credential. Keycloak offers it for passwords and OTP. Checked,
  the change ends the user's other online sessions, with logout tokens to their clients; the
  browser's own session and offline sessions stay. The actions answer
  `ActionOutcome::CompletedEnding`, and the login ends the sessions in its transaction (OWASP
  ASVS 7.4.3). Headless clients see `logout-sessions` among the fields of the password and OTP
  pages.
- Login events (`Login`, failed logins with typed error codes) are stored with the request's
  transaction and sent to listeners after commit. So are `update_password` (a new password,
  `credential_type`), `update_credential` (OTP, security key, passkey or recovery codes, with
  `credential_type` and `credential_id`; Keycloak's deprecated `UPDATE_TOTP` is not recorded),
  `update_profile`, `grant_consent` (`granted_scopes`, the scopes the user consented to then),
  `restart_authentication` (a login whose authentication session expired started over from
  its restart cookie) and `pushed_authorization_request` (the client of a pushed request).
- A failed login names the user a rejected password, security key or passkey was given for,
  even when the flow has not identified them, as Keycloak's `LOGIN_ERROR` does. Steps report
  that user with `Outcome::Rejected`, which the run hands on as `Run::rejected`; unknown
  names stay without a user.
- A required action may change the user; the actions after it see the stored user, which is
  read again once an action completes. An action completed or skipped in a request is not
  asked again in it, even when it is still triggered, so a trigger that does not clear cannot
  hold the login on its page.
- Required actions report what they changed as `ActionEvent`s
  (`ActionOutcome::CompletedWith`); the login stores them as events of the user and the client
  with the request's transaction. An action may end the login instead
  (`ActionOutcome::Ended`): no response goes to the client, the authentication session and the
  user's sessions are deleted, and the page shows the action's message.
- Credential levels: a kind of credential is checked at the highest level whose guarded
  sub-flow has a step checking it (`Authenticator::credential_kind`); Keycloak takes the last
  such level in flow order.

## Headless login (not in Keycloak)

First-party apps can sign users in without a browser through a JSON API over the same login
service - same flows, brute-force protection, required actions and consent:

1. `POST …/protocol/openid-connect/headless/start` with the authorization request as a JSON
   object (`client_id`, `response_type=code`, `redirect_uri`, `scope`, PKCE `S256` mandatory).
   The answer carries a `session_token` and the first challenge.
2. `POST …/headless/continue` with `session`, `session_token`, the challenge's `step` and
   `step_token` and its `fields` (e.g. `{"username": …, "password": …}`), until the status
   is `authorized` with a `code`. Every challenge carries its own `step` and `step_token`:
   they are the page token of the login pages, so an answer is accepted only for the
   challenge it was given for. An answer to an earlier challenge gets the current challenge
   again, one with a token the login did not issue fails with `invalidRequestMessage`, and
   one without them is `malformed_request` (400).
3. Exchange the code at the token endpoint with the PKCE verifier, as in the browser flow.

Challenges are typed (`credentials`, `username`, `password`, `otp`, `update_password`,
`configure_totp`, `consent`, `terms`, `update_profile`); steps that need a browser answer
`browser_required`. `update_profile` comes when the user's profile misses what the realm's user
profile asks for (`verify-profile`, `update-profile`), as for a first administrator created
without an e-mail address or names: it lists the `attributes` (`name`, `label`, `required`,
the current `value`, the `input` kind and its `options`) and, after a refused answer, the
`errors` (`field`, message key, `parameters`); the answer sends each attribute by its name.
Clients opt in with `OidcSettings::headless_login` (off by default): the app sees the user's
credentials, so only first-party clients should enable it. The `session_token` replaces the
browser binding cookie; no single sign-on cookie is set.
A login is bound to the transport it was started over: `continue` answers only logins that
`start` began, and only while the client still has headless login on, so a login started at
the authorization endpoint cannot be finished as JSON without the page's form token and
origin check; the page routes in turn refuse headless logins, so a `session_token` is never
usable as a binding cookie. The mark is part of the stored authentication session and
survives a restart of the flow, so every instance decides the same. An answer without the login's `session_token` is the same whether the login exists or not, and is not readable from the client's origins. A `continue` request that names an `Origin` is answered only when that origin is one of the client's web origins (`foreign_origin`, 403, otherwise); requests without an `Origin`, as native apps send them, are judged by their tokens alone. `start` applies the same origin rule. The browser routes that resume a login by its id - the identity provider button and callback, and links sent by e-mail - do not resume a headless login: such steps answer `browser_required`, and a link opened for one goes on without it.
Single-page apps call both endpoints from the client's web origins: they answer preflights,
and their answers are readable from those origins only, as the token endpoint's.

## Not ported

Implicit and hybrid flows, `response_type` other than `code`, `plain` PKCE, the scripts and
Kerberos authenticators, cookie-based "remember me" across browsers. Request objects came with
M17 (see [m17](m17-registration-policies.md)).

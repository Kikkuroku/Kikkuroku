---
title: "M11 - e-mail, registration and credential recovery"
sidebar:
  label: "M11 - E-mail, registration and credential recovery"
  order: 11
---

M11 adds:
- **Sending e-mails:** the SMTP adapter and the e-mail templates (`kc-email`), with message
  catalogs shared with the login theme (`kc-i18n`).
- **Links:** signed, single-use links in e-mails (`kc_login::action`).
- **Flows and actions** (`kc-authn`): e-mail verification and updates, credential reset,
  registration, and bot protection.
- **Server** (`kc-server`): the outbox that sends e-mails, and e-mails about events.

## E-mail (`kc-email`)

| Keycloak | Kikkuroku |
|----------|-------------|
| `EmailSenderProvider` / `DefaultEmailSenderProvider` on Jakarta Mail (blocking) | `EmailSender` async port; `SmtpSender` on `lettre` (tokio, rustls on `aws-lc-rs`) |
| `smtpServer` string map (`host`, `port`, `ssl`, `starttls`, `auth`, `user`, `password`, `from`, `fromDisplayName`, `replyTo`, `envelopeFrom`) | typed `SmtpSettings`: `SmtpEncryption::{Tls, StartTls, None}`, `Option<SmtpAuth>`, validated addresses |
| `ssl=true` / `starttls=true` | `Tls` = implicit TLS; `StartTls` = STARTTLS required, never a plaintext fallback |
| Password authentication over a plaintext connection allowed | refused: credentials need `Tls` or `StartTls` (`EmailErrorKind::Configuration`) |
| Java truststore (`TruststoreProvider`) | Mozilla root store (`webpki-roots`), plus the certificate authorities of the PEM file `smtp_trust_anchors` (`TrustAnchors`, `SmtpSenders::trust`), read once at startup; a file without certificates stops the start |
| `connectionTimeout`, `timeout`, `writeTimeout` (10 s each) | `Timeouts`: TCP connect 10 s, deadline for the whole exchange 30 s |
| `EmailException` | opaque `EmailError` with `kind()` and `is_transient()` (4xx, network and timeouts) for retries; `Unauthenticated` for `53x` replies and refused token requests; `Tls` also for handshakes `rustls` refused (a certificate that does not verify), which `lettre` reports as connection errors, so they are not retried |
| `auth`, `user`, `password` | `SmtpAuth::Password { username, password }` (`{"mechanism": "password", ...}`) |
| `authType=token`, `authTokenUrl`, `authTokenClientId`, `authTokenClientSecret`, `authTokenScope` | `SmtpAuth::OAuth2 { username, grant: SmtpTokenGrant { token_url, client_id, client_secret, scope } }` (`{"mechanism": "oauth2", ...}`): `XOAUTH2` with tokens from the client credentials grant |
| "Test connection" sends a test e-mail | `SmtpSender::test_connection` (connect, TLS, AUTH, `NOOP`) without a message; `Notice::TestConnection` renders the test e-mail |
| `EmailTemplateProvider` / `FreeMarkerEmailTemplateProvider`, `email` theme (`html/*.ftl`, `text/*.ftl`, `messages_*.properties`) | `EmailRenderer` port; `EmailTemplates` with embedded minijinja templates per notice (`subject.txt`, `body.txt`, `body.html`) and JSON bundles `en`, `pl` |
| `email-verification.ftl`, `password-reset.ftl`, `email-test.ftl`, `email-update-confirmation.ftl`, `executeActions.ftl`, `identity-provider-link.ftl`, `org-invite.ftl`, `event-*.ftl` | `Notice::VerifyEmail`, `PasswordReset`, `TestConnection`, `UpdateEmail`, `ExecuteActions`, `LinkAccount`, `OrganizationInvitation`, `Event`; `email-verification-with-code.ftl`, `verifiable-credential-offer.ftl` and `workflow-notification.ftl` belong to features not ported |
| Message bodies carrying HTML (`*BodyHtml`), cleaned by `kcSanitize` | messages are plain text; markup exists only in templates and every inserted value is HTML-escaped |
| Body parameters `{0}` link, `{1}` minutes, `{2}` realm, `{3}` formatted expiration | `{0}` is the realm title; link and expiration are template variables (`fill` filter, single pass) |
| `linkExpirationFormatter` with `ChoiceFormat` patterns | largest exact unit (days, hours, minutes), keys `timePeriodUnit.<unit>.<one\|few\|many\|other>` with CLDR plural rules (English, Polish) |
| Realm localization texts override theme messages | same: `Audience::texts` (`LocalizedTexts::texts`) win over the bundles; subject keys keep Keycloak's names (`emailVerificationSubject`, `passwordResetSubject`, `emailTestSubject`) |

Decisions:

- One connection per e-mail, no pool: concurrency and retries belong to the outbox job.
- Subject and display names are `HeaderText`: whitespace including line breaks collapses to
  single spaces, so realm texts cannot inject header lines.
- Messages are `multipart/alternative` with text and HTML; the envelope sender is
  `envelope_from` or else `from`. `lettre` adds `Date`; `Message-ID` is left to the submission
  server. The `EHLO` name is the address literal `[127.0.0.1]` (no host name lookup).
- Bundles overlay as fallback (`en`) → language (`pl` for `pl-PL`) → full locale → realm texts.
  Missing keys fail rendering (strict undefined) instead of producing empty text.
- The e-mails and the login theme share `kc-i18n`:
  - `Catalog`: bundles by locale, overlaid as above;
  - `fill`: `{0}` placeholders in one pass. The template filter takes its arguments one by
    one or as one list;
  - `environment`: minijinja with the `fill` filter. E-mails escape `.html` templates only and
    are strict about undefined values; pages escape every template and are lenient.
  - Each crate keeps its own templates and bundles, as Keycloak's `email` and `login` themes do.
- `RecordingSender` (feature `testkit`) records e-mails for tests of code that sends them; it is
  also a `SenderSource`, so a server can send every realm's e-mails to it. `FailingSender`
  fails every e-mail with one error kind.
- **XOAUTH2:**
  - Tokens come from the `SmtpTokens` port. `SmtpSenders::tokens` holds it; the default
    `NoSmtpTokens` makes `XOAUTH2` settings a `Configuration` error before any connection.
  - The server's `HttpSmtpTokens` (setting `smtp_tokens`, on by default) posts the client
    credentials grant: `grant_type`, `client_id`, `client_secret` and `scope` in the form, the
    same as Keycloak.
    - It accepts HTTPS only, unless `allow_http`. It follows no redirects and enforces a timeout
      (10 s) and a size limit (64 KiB).
    - Token endpoints and SMTP servers are reached only at public addresses and in
      `outbound.allowed_networks` ([m4-server.md](m4-server.md#outbound-destinations-m22)). The SMTP connection goes to the first
      allowed address of the host; TLS still verifies the host name.
    - It keeps each grant's token until 30 s before it expires; without `expires_in`, for
      60 s. Keycloak keeps tokens until 30 s *after* they expire.
    - A refused token request (4xx) is `Unauthenticated`; network and 5xx failures are
      transient.
  - Like Keycloak, a login the server refuses (`53x`) is tried once more with a fresh token.
  - Credentials, including tokens, still require `Tls` or `StartTls`.
  - Not handled: a server that answers `AUTH XOAUTH2` with an error challenge (`334`) before
    `535` fails as `Unsupported`, because `lettre` does not answer such challenges. The
    `XOAUTH2` exchange itself is not tested on the wire: Mailpit has no `XOAUTH2`.

## Action tokens (`kc_login::action`)

| Keycloak | Kikkuroku |
|----------|-------------|
| `DefaultActionToken` (`typ` = token type id, `iss`, `aud`, `sub`, `azp`, `exp`, `nonce`, `asid`/`oasid`) | `ActionToken<K>`: `LinkClaims` (`iss`, `sub`, `azp`, `iat`, `exp`, `jti`, optional `asid`) flattened with the kind's claims `K` |
| `typ` claim inside the token | JOSE `typ` header per kind: `verify-email+jwt`, `reset-credentials+jwt`, `execute-actions+jwt`; verified with the realm's HS512 key like every other internal token |
| `VerifyEmailActionToken` (`eml`) | `VerifyEmailLink { eml }` |
| `ResetCredentialsActionToken` | `ResetCredentialsLink { eml }`: bound to the address it was sent to as well |
| `UpdateEmailActionToken` (`oldEmail`, `newEmail`, `logoutSessions`, `reduri`) | `UpdateEmailLink { old, eml }` (`update-email+jwt`): applies only while the user's address is still `old`, instead of Keycloak's `kc.email.pending` attribute check; `logoutSessions` is not ported |
| `ExecuteActionsActionToken` (`rqac`, `reduri`) | `ExecuteActionsLink { rqac, reduri, eml }`; `execute_actions_link` refuses a `reduri` that is not one of the client's redirect URIs. Like the other links it names the account (`sub`) and the address it was sent to (`eml`), and stops working once the account's address is another one; Keycloak's token names the user only |
| `ActionTokenHandler` SPI, `ActionTokenHandlerFactory` by token type | `ActionKind` trait (claims, lifespan, `needs_login`, `apply`) + `ActionTokens` registry keyed by `typ`; `apply` returns a typed `Continuation` (`Done`, `Resume`, `RunActions`) that the login service carries out |
| `SingleUseObjectProvider.putIfAbsent(userId.tokenId.exp)`; `canUseTokenRepeatedly` per handler | every kind is single-use: a `SingleUseEntry` under `action-token:<jti>` lives until `exp`; there is no reusable kind |
| `actionTokenGeneratedByUserLifespan`, per-action overrides, `actionTokenGeneratedByAdminLifespan` | `ActionTokenLifespans::user_issued_for(kind)` for verification and reset, `admin_issued` for execute-actions |
| `GET …/login-actions/action-token?key=…` | same; `POST` with the `key` form field answers the confirmation page |

The module lives in `kc-login`: applying a link continues authentication sessions, which only
the login service drives. Steps and required actions stay free of tokens and links; they ask
for e-mails with `kc_authn::Notification` values and the login service mints the tokens.

Opening a link (`LoginService::open_link`):

1. The token's `typ` picks the kind; signature, issuer and expiry are checked, the user must
   exist and be enabled. A token used before is refused before anything else.
2. When the login the token names (`asid`) runs in this browser (its binding cookie matches),
   the link is applied at once. Otherwise the browser first gets a confirmation page whose form
   posts the key back: programs that follow links in e-mails (mail scanners) cannot use a link
   up. The page names the account (its username) and the e-mail address the link acts on, so
   someone who was mailed a link for an account that is not theirs sees it before confirming.
   Keycloak asks only for verification links opened in another browser.
3. The token is used up, then applied: verification marks the address verified (only while it
   is still the user's) and drops a pending `verify-email`; reset marks the address verified
   and notes the user on the login; execute-actions starts a session that only runs the chosen
   required actions and ends on an "account updated" page linking back to `reduri`, without
   signing the user in.
4. A reset link continues the login it was sent from even in another browser: the session is
   rebound to the opening browser (its binding hash replaced, a new binding cookie set) and the
   original browser loses it. Keycloak starts a fresh session for the token's client instead;
   here the user ends up at the client the login was started for, with its original request.

Invalid, expired and used links all show the same page (`expiredActionTokenMessage`).

## Verify e-mail (`kc_authn::required_action::VerifyEmail`)

- Due when the realm has `verify_email` and the user's address is unverified (the new
  `RequiredActionProvider::triggered`), or when the user has the action. Without an address the
  action is skipped for the login and stays on the user (`ActionOutcome::Skipped`, Keycloak's
  `context.ignore()`).
- The first page sends the e-mail once per login (session note `verify-email-sent-at`);
  answering the page asks for another one, at most one per `RESEND_COOLDOWN` (30 s), else the
  page says to wait. Keycloak re-sends on every click.
- The page re-checks the address on every answer, so a login whose link was opened in another
  browser goes on with the next submit.
- Events: `SendVerifyEmail` when the e-mail is produced, `VerifyEmail` when the link is applied.

## Update e-mail (`kc_authn::required_action::UpdateEmail`)

| Keycloak | Kikkuroku |
|----------|-------------|
| `UPDATE_EMAIL` (`UpdateEmail`, preview feature `update-email`), disabled by default | `update-email`, disabled in the blueprint; clients may ask for it (`kc_action=update-email`) |
| `UserProfileContext.UPDATE_EMAIL` | `ProfileContext::UpdateEmail`: only the e-mail address is shown, editable and required, checked by the realm's user profile; other attributes are left as they are, so their problems do not block the change. Addresses other users have are refused on the field |
| Without e-mail verification (or the same, verified address): `updateEmailWithoutConfirmation` | the address changes at once and is no longer verified; `update_email` is recorded with `previous_email` and `updated_email` |
| With verification: `sendEmailUpdateConfirmation` to the new address, cooldown, `emailUpdateConfirmationSent` info page | a link (`Notification::UpdateEmail`, `update-email` e-mail) goes to the new address and `send_verify_email` is recorded. The page waits and names the address (session note `update-email-pending`). A user is sent one link per `RESEND_COOLDOWN` (30 s), whatever the address typed and in whichever login: the turn is a single-use entry `update-email-sent:<user>` in the shared storage, so it holds across logins and instances; answering sooner shows the form again with "too soon" and sends nothing. Keycloak's cooldown is per authentication session. The address stays until the link is opened |
| `UpdateEmailActionTokenHandler`: sets the address, verified, drops `UPDATE_EMAIL` and `VERIFY_EMAIL`, info page `emailUpdated` | `UpdateEmailLink`: the same; the login it was sent from goes on in its browser (the action sees the confirmed address and completes), elsewhere the page says `emailUpdatedMessage` |
| `logout-sessions` checkbox | not ported |

## Credential reset (`kc_authn::builtin::reset`)

| Keycloak | Kikkuroku |
|----------|-------------|
| `reset-credentials-choose-user` (`ResetCredentialChooseUser`) | `ResetCredentialsChooseUser`: `Page::ResetCredentials`; unknown and disabled users go on as nobody (`Outcome::Identified { user: None }`) |
| `reset-credential-email` (`ResetCredentialEmail`): sends, then `forkWithSuccessMessage` back to the login page | `ResetCredentialEmail`: shows `Page::EmailSent` to everybody and asks for the e-mail (`Outcome::Notify`) only for known users with an address, once per login; succeeds once the link was opened for the login (session note `link-user`) |
| `reset-password` (`ResetPassword`): adds `UPDATE_PASSWORD` to the session | `ResetPassword`: `Outcome::Require(update-password)`; the password is set by the `update-password` required action |
| `reset-otp` (`ResetOTP`, "remove one" / "remove all") | `ResetOtp`: removes all OTP credentials and requires `configure-totp`; "remove one" is not ported (the user cannot say which device was lost). Not in the blueprint |
| Default flow: choose user, e-mail, reset password, then "Reset - Conditional OTP" (user configured, `reset-otp`) | choose user, e-mail, then the sub-flow `conditional 2fa` (user configured; `auth-otp-form`, `webauthn-authenticator` and `auth-recovery-authn-code-form` as alternatives), then reset password |

- The reset flow ends like a login: required actions, consent, user session and code.
- **A reset does not take the second factor away.** In Keycloak's default flow the e-mailed
  link alone resets the password and removes the OTP generator, so whoever reads the user's mail
  signs in without the second factor (OWASP ASVS 6.4.3). Here a user with a second factor proves
  it after opening the link, with a code, a security key or a recovery code, before choosing a
  new password; wrong codes count towards the lockout as at login. A user who lost every second
  factor asks an administrator, who deletes the credential (`DELETE
  /users/{id}/credentials/{credential}`) or sends `configure-totp` with the reset. Realms that
  want Keycloak's behaviour put `reset-otp` back into their flow.
- Responses for known and unknown users are identical. E-mails are queued in the outbox and
  sent by its job, so the response time does not depend on SMTP either. Known users cost one
  more user lookup (for the e-mail's locale), one HMAC and the queued row.
- Events: `SendResetPassword` when the e-mail is produced, `ResetPassword` when the flow
  identified the user (the link was opened).

## Registration (`kc_authn::builtin::registration`)

| Keycloak | Kikkuroku |
|----------|-------------|
| `FormAuthenticator` + `FormAction` (`buildPage`, `validate`, `success`) under a form flow | `FormPage` (`page`) and `FormAction` (`validate`, `success`) providers (`Provider::Form`, `Provider::FormAction`); the engine runs a sub-flow with `SubFlow::form` as one page: every required action validates, errors of all of them are shown together, then all act in step order |
| `registration-page-form` | `RegistrationPage`: `Page::Register` with the attributes the realm's user profile lets new users edit (`ProfileContext::Registration`), their submitted values and the errors |
| `registration-user-creation` (`RegistrationUserCreation`) with `DuplicateUsernameValidator` / `DuplicateEmailValidator` | `RegistrationUserCreation`: `kc_core::UserProfile::validate`, then uniqueness checks reported as `FieldErrorKind::AlreadyInUse` on `username` and `email` (on `email` when it is the username); creates the user with the realm's default required actions and groups |
| `registration-password-action` (`RegistrationPassword`) | `RegistrationPassword`: presence and confirmation, then the password policy once the profile is valid (so `not_username` / `not_email` see the real values); stores the Argon2 hash |
| `registration-terms-and-conditions` (`RegistrationTermsAndConditions`, `termsAccepted`) | `RegistrationTerms`, disabled in the blueprint like Keycloak's: when required, the registration form shows the terms text and a `terms_accepted` checkbox (`Page::Register::terms`), and a form without it gets `termsAcceptanceRequired` on that field. As in Keycloak, the acceptance is not stored on the user |
| `prompt=create` (Initiating User Registration via OpenID Connect): the registration form, or an error page when the realm does not allow registration | `Prompt::Create`: the authorization request starts the session in the registration flow; without registration the page says `registrationNotAllowed`. `create` combines with other prompts except `none`, and discovery lists it in `prompt_values_supported` |
| Generated user id | derived from the authentication session (`UserId::derived(session, "registered-user")`), so validation and creation agree without randomness |

- The registration flow ends like a login; `Register` is recorded when it creates the user.

## Bot protection (`kc_authn::human`)

| Keycloak | Kikkuroku |
|----------|-------------|
| `registration-recaptcha-action`, `registration-recaptcha-enterprise`: Google reCAPTCHA on the registration form, site key and secret in the step's configuration, the answer in `g-recaptcha-response` | `registration-human-check`, a form action of the registration form, and `human-check`, a step with a page of its own; Keycloak has nothing like the latter. Both are disabled in the blueprint: the first in the registration form, the second at the start of the reset-credentials flow, before a name is asked for. They run the `HumanCheck` named by the step's configuration key `human_check` |
| Vendors built in (reCAPTCHA, reCAPTCHA Enterprise) | none. Extensions register theirs with `Extensions::with_human_check(id, check)` |
| `recaptchaFailed`, `recaptchaNotConfigured` | `humanCheckFailed`, shown on the form at `human_check` or on the check's page. A required step whose configuration names no registered check, or a configuration the check refuses, is refused when the flow is stored (`StepProblem::InvalidConfig`) |

- A `HumanCheck` has three parts, each taking the step's configuration (the realm's site key,
  secret, …):
  - `check_config`;
  - `widget`, which gives the vendor's script, the class and `data-*` attributes of the
    element the script turns into the challenge, the form field the answer comes in, and the
    origins of the challenge's frames;
  - `verify(answer, ip)`, which asks the vendor through the extension's own client.
- The theme renders the element and the script, with the page's nonce. Those pages' policies
  add `'strict-dynamic'` and the frame origins (see [m7-browser-login.md](m7-browser-login.md)).
- A missing or blank answer fails without asking the vendor.

## Flows of a login (`kc_login::LoginFlow`)

| Keycloak | Kikkuroku |
|----------|-------------|
| `/login-actions/registration`, `/login-actions/reset-credentials` (GET starts the flow), `/login-actions/authenticate` (GET re-renders or restarts) | `GET …/login-actions/{session}/{registration,reset-credentials,authenticate}` (`LoginService::switch`): shows the current page when the session runs that flow, else starts the flow over for the session (progress, user, pending actions and notes reset); forms of every flow post to `POST …/login-actions/{session}/{step}` (see [m7-browser-login.md](m7-browser-login.md)) |
| `realm.isRegistrationAllowed()`, `realm.isResetPasswordAllowed()` | `LoginFlow::allowed`: switching to a flow the realm does not offer shows the invalid-request page; the login pages link to the offered flows only |
| Auth session's flow path (client note) | session note `flow` (`browser`, `registration`, `reset-credentials`); the client's browser flow override applies to the browser flow only |

## Sending (`kc-server`)

- The login service returns `Login::mails` (`kc_login::Mail`: recipient, the user's `locale`
  attribute, link, lifespan, kind) next to its events. Before the commit the server renders
  them with `EmailRenderer` in the user's locale when the realm supports it, else in the page's
  locale, with the realm's texts for that locale, and queues them in the outbox within the
  request's transaction. After the commit it wakes the outbox job.
- A realm without mail settings drops its e-mails with a warning; the user still sees the
  "check your e-mail" pages. Keycloak sends inside the request and shows an error page when
  sending fails; here the page never depends on the mail server.

## Outbox (decision 11)

| Keycloak | Kikkuroku |
|----------|-------------|
| Sends inside the request, once; a failure is an error page or an `*_ERROR` event | `OutgoingEmail` queued in the request's transaction, sent by a job with retries |
| `SEND_VERIFY_EMAIL_ERROR`, `SEND_RESET_PASSWORD_ERROR`, `EXECUTE_ACTIONS_ERROR` (error `email_send_failed`) | one `send_email` login event with the error `email_send_failed` and the details `email`, `attempts` and `reason`, recorded when the job gives an e-mail up |

- **Model and storage:** `OutgoingEmail` holds the recipient and the rendered subject, text and
  HTML, plus `attempts`, `next_attempt_at`, `last_error` and a `version`.
  - Sender, reply-to and the SMTP settings are not stored. The job takes them from the realm
    when it sends, so fixed settings apply to e-mails already queued.
  - `OutgoingEmailRepository`: `enqueue`, `get`, `due(now, limit)` across the tenant's realms
    (earliest first), a versioned `update`, and `delete`.
  - Deleting a realm deletes its queued e-mails.
  - In PostgreSQL the table `outgoing_emails` is under row-level security, with an index on
    `(tenant_id, next_attempt_at, id)`.
- **Queueing:** nothing is queued for work that rolls back. Login pages queue their e-mails;
  so do the admin API's invitations and user e-mails, through `InvitationDelivery::queue` and
  `UserMailDelivery::queue`, whose `flush` wakes the job after the commit. The admin test
  e-mail is not queued: it is sent at once, so that the answer can report the mail server's
  reply.
- **Job** (`jobs::OutboxJob`, started by `serve`):
  - It runs a round every `jobs.outbox.interval_secs` (30 s) and whenever a request that
    queued e-mails commits (`AppState::outbox().wake()`). It also runs once at startup, which
    sends what an earlier process left behind.
  - Per tenant, it takes up to `batch` (100) due e-mails. It claims each one with a versioned
    update to `attempts + 1` and `next_attempt_at = now + backoff`, and commits the claims
    before anything is sent. On PostgreSQL concurrent instances take different e-mails (see
    m21-ha.md, "Periodic jobs"); of claims that still meet, one commits and the others are
    claimed again.
  - Tenants do not wait for each other: a round serves 8 tenants at a time, and a tenant's
    share of a round ends with the time between two rounds (`interval_secs`). Sends already
    started then end on their own (within the mail timeouts); the claimed e-mails not yet
    started wait for their claimed retry time, having used that attempt. A tenant whose mail
    server is slow therefore holds one of the 8 places for about one interval plus one send,
    whatever the length of its queue, and a round wakened meanwhile starts after that. More
    than 8 slow tenants at once still delay the others by that much per 8 of them.
  - It sends with up to `concurrency` (4) e-mails of a tenant at once, then settles each e-mail
    in a transaction of its own:
    - sent: the e-mail is deleted;
    - a transient failure (`EmailError::is_transient`: unreachable, timeout) with attempts
      left: `last_error` is kept and the e-mail waits for its claimed retry time;
    - otherwise: the e-mail is deleted and a `send_email` event is recorded. This covers
      permanent failures, the last of `attempts` (8), and a realm that lost its mail settings.
  - **Back-off:** `backoff_secs` (60) doubles with every attempt up to `max_backoff_secs`
    (3600). The first back-off must be longer than one send can take (connect 10 s + 30 s), or
    an e-mail still being sent becomes due again.
  - **Delivery guarantee:** at least once. A process that stops between sending and settling
    sends that e-mail again after its back-off.
- **Metric:** `kc_outbox_emails_total{outcome="sent|retried|given_up"}`.

## Pages (`kc-theme`)

`register.html` (errors next to their fields, `autocomplete` tokens), `reset-credentials.html`,
`email-sent.html`, `verify-email.html` (address and resend form), `update-email.html` (the
address field and, while a link is out, the address it went to), `info.html` (message and a
link back to the application), `confirm-link.html`; login, username and password pages link to
the offered flows (`View::Flow::links`), registration and reset pages back to the login form.
Texts in English and Polish, using Keycloak's message keys where they exist; profile errors
render their key with the attribute's label as `{0}` (`fill` filter, single pass).

## Event e-mails (`kc-server`)

| Keycloak | Kikkuroku |
|----------|-------------|
| `EmailEventListenerProvider` (`email`), after the transaction, in a transaction of its own; sends inside it | the built-in listener `email` (`EMAIL_LISTENER`), named in a realm's `events.listeners`. It renders the e-mail and queues it in the outbox in the transaction that records the event (`EventListener::within`), so nothing goes out for work that rolled back. After the commit it wakes the outbox job. A user is told of failed logins once per 15 minutes (a single-use entry `email-notice-login-error:<user>`, shared by the instances), since anyone who knows a username can fail logins; Keycloak mails every one. All notices together, one address gets at most 5 per hour from a realm (`RecipientLimit`, counted in the same store); further ones are dropped with a log line |
| `include-events` / `exclude-events` (default `LOGIN_ERROR`, `UPDATE_PASSWORD`, `REMOVE_TOTP`, `UPDATE_TOTP`, `UPDATE_CREDENTIAL`, `REMOVE_CREDENTIAL`) | a fixed set: failed `login`s, and successful `update_password`, `update_totp`, `remove_totp`, `update_credential` and `remove_credential`. The lockouts `user_disabled_by_temporary_lockout` and `user_disabled_by_permanent_lockout` are added, for which Keycloak has templates but sends nothing by default. There is no setting to change the set |
| `event-*.ftl`, `event*Subject` / `event*Body` messages | one template `event`; `EventNotice` picks Keycloak's subject and body keys (`eventLoginErrorSubject`, …, `eventUserDisabledByPermanentLockoutBody`), filled in Keycloak's argument order |
| `event.date` (Java's date text), `event.ipAddress` | `2026-10-25 14:03 UTC`; the address, or `eventUnknownAddress` ("an unknown address") when the event has none |

- Only events naming a user are mailed, and only to the user's verified address, in the
  language they chose.
- Rendering failures are logged and nothing is queued. Storage failures fail the transaction,
  as for any work done within it.
- Like Keycloak, every failed login is mailed: someone guessing passwords fills the user's
  inbox until brute-force protection locks the account.

## Admin API

See [m8-admin-api.md](m8-admin-api.md) for the endpoints.
- **Mail settings:** `/settings/email`. Secrets are write-only and are kept only for the same
  destination.
- **User e-mails:** execute-actions and verification e-mails go through
  `kc_admin_api::user_mail::UserMailDelivery`, queued in the outbox like invitations. The
  execute-actions e-mail lists the actions by their names.
- **Test e-mail:** sent at once through the stored settings, so that the answer can report the
  mail server's reply.

## Not done yet

- `XOAUTH2` against a real server: Mailpit offers `PLAIN`, `LOGIN` and `CRAM-MD5` only.
- A single runner for the outbox job across instances. Claims keep e-mails from going out
  twice, but every instance polls.

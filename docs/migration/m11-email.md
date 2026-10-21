# M11 — e-mail (`kc-email`)

| Keycloak | keycloak-rs |
|----------|-------------|
| `EmailSenderProvider` / `DefaultEmailSenderProvider` on Jakarta Mail (blocking) | `EmailSender` async port; `SmtpSender` on `lettre` (tokio, rustls on `aws-lc-rs`) |
| `smtpServer` string map (`host`, `port`, `ssl`, `starttls`, `auth`, `user`, `password`, `from`, `fromDisplayName`, `replyTo`, `envelopeFrom`) | typed `SmtpSettings`: `SmtpEncryption::{Tls, StartTls, None}`, `Option<SmtpAuth>`, validated addresses |
| `ssl=true` / `starttls=true` | `Tls` = implicit TLS; `StartTls` = STARTTLS required, never a plaintext fallback |
| Password authentication over a plaintext connection allowed | refused: credentials need `Tls` or `StartTls` (`EmailErrorKind::Configuration`) |
| Java truststore (`TruststoreProvider`) | Mozilla root store (`webpki-roots`, no file I/O); custom trust anchors not yet |
| `connectionTimeout`, `timeout`, `writeTimeout` (10 s each) | `Timeouts`: TCP connect 10 s, deadline for the whole exchange 30 s |
| `EmailException` | opaque `EmailError` with `kind()` and `is_transient()` (4xx, network and timeouts) for retries |
| "Test connection" sends a test e-mail | `SmtpSender::test_connection` (connect, TLS, AUTH, `NOOP`) without a message; `Notice::TestConnection` renders the test e-mail |
| `EmailTemplateProvider` / `FreeMarkerEmailTemplateProvider`, `email` theme (`html/*.ftl`, `text/*.ftl`, `messages_*.properties`) | `EmailRenderer` port; `EmailTemplates` with embedded minijinja templates per notice (`subject.txt`, `body.txt`, `body.html`) and JSON bundles `en`, `pl` |
| `email-verification.ftl`, `password-reset.ftl`, `email-test.ftl` | `Notice::VerifyEmail`, `Notice::PasswordReset`, `Notice::TestConnection` |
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
- `RecordingSender` (feature `testkit`) records e-mails for tests of code that sends them.

Not done yet: outbox, action tokens, the remaining notices (execute actions, update e-mail,
organization invite, event notifications), templates shared with the login theme, XOAUTH2,
custom trust anchors, tests against a real SMTP server with TLS (Mailpit).

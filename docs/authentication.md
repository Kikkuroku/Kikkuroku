---
title: "Authentication"
---

Every way people and clients authenticate to the server, what protects each, and how strong each can be (OWASP ASVS 6.1.1, 6.1.3, 6.3.4). The milestone documents in `docs/migration/` hold the details; this page is the list. Pathways not listed here do not exist.

## Controls

**Brute-force protection** (per realm, `/settings/brute-force`, off by default):
- **What counts:** failed passwords, OTP and recovery codes, passkeys and security keys, LDAP binds, and wrong answers to step components. They count per user.
- **Lockouts:** temporary with growing waits (by default 1 minute per 30 failures, at most 15 minutes, a minute after failures less than a second apart). Alternatively permanent, at once or after N temporary lockouts. A permanent lockout disables the user.
- **Second factor:** a limit on second-factor failures, when set, also disables the user.
- **Reset:** failures reset 12 hours after the last one, at a successful login, or when an admin clears them (`DELETE /users/{id}/login-failures`). The purge job deletes records that no longer count.
- **Not revealed:** a locked user sees what a wrong answer shows, at the same Argon2 cost. Unknown users cost one Argon2 check too.
- Details: [m5](migration/m5-sessions-events.md#brute-force) and [m7](migration/m7-browser-login.md).

**Request rates** (per tenant and instance, unlimited unless set):
- the realm class covers logins, protocol endpoints and the account API;
- the admin class covers the admin API, where unauthenticated requests count per address.

Refusals answer 429 with `Retry-After` ([m21](migration/m21-ha.md)).

**Human checks:**
- The steps `human-check` and `registration-human-check` are in the reset-credentials and registration flows, disabled until a realm turns them on.
- A vendor comes from an extension ([m11](migration/m11-email.md)).

**Security events:** every 401, 403 and 429 answer, forged form tokens, answers from other origins and sessions continued by another browser are logged under the target `security` ([m10](migration/m10-observability.md)).

## People, in the browser

| Pathway | Proves | Brute force | Strength |
|---|---|---|---|
| Username and password (`auth-username-password-form`, `auth-password-form`, identity-first) | Password, against local or LDAP credentials | Counted; locked before any bind | `amr` `pwd`, level per flow |
| OTP, recovery codes (`auth-otp-form`, `auth-recovery-code-form`) | Second factor | Counted as second factor | `amr` `otp` |
| Passkeys, security keys | First or second factor | Counted | `amr` `hwk` |
| X.509 client certificate | Certificate chain and mapping | Not counted: nothing to guess | No `amr` |
| Step components (WebAssembly) | What the component checks | Wrong answers count as second-factor failures | No `amr` |
| Single sign-on cookie | An earlier login in this browser | - | That login's levels, while within `max_age` |
| Identity providers (OIDC, OAuth 2, SAML, social presets) | The provider's login | The provider's; linking an existing account asks for its password (counted) | Level 1; the provider's `acr` and `amr` are not carried, its `auth_time` is, and a client's `max_age` goes on to it |
| Registration (off by default) | Nothing yet | Optional human check | Starts at level 1 |
| Credential reset (off by default) | The e-mail link, then the user's second factor if they have one | Second factor counted; optional human check | New password; the login continues |
| Action links (e-mail) | The signed, single-use link | - | Execute-actions links sign nobody in |

**Levels:**
- **Where they come from:** `conditional-level-of-authentication` sub-flows grant them.
- **How clients ask:** with `acr_values`, the `acr` claim, `prompt=login` or `max_age`. An essential level the flow cannot reach fails with `unmet_authentication_requirements` ([m7-step-up](migration/m7-step-up.md)).
- **SAML service providers:** they ask with `ForceAuthn`, `IsPassive` and `RequestedAuthnContext`, and the same flows answer ([m19](migration/m19-saml.md)).

**Headless login** (first-party apps, off per client):
- It runs the same flows over JSON, so brute force applies.
- Pages that need a browser (human checks, passkeys, recovery codes, components) answer `browser_required`.

## Clients and grants

| Pathway | Proves | Limits | Strength |
|---|---|---|---|
| `authorization_code` | The login above, PKCE S256 | Code single-use, minutes | The login's `acr` |
| `refresh_token` | A refresh token of the client | Rotation with token families; replay ends the family | The stored `acr` |
| `client_credentials` | The client alone | Client authentication | No user, no `acr` |
| Device grant | A login in a browser approving the user code | `slow_down` for fast polling; codes expire | No `acr` |
| CIBA | An external authentication channel | Confidential clients; single-use callback | No `acr` |
| JWT bearer (RFC 7523) | A trusted provider's assertion | Single-use unless the provider allows replays; linked, enabled users only | No `acr` |
| Token exchange | An internal token of the realm | Confidential clients | The subject token's `acr` |
| Impersonation | An admin with `impersonation` | Off unless the client allows it; the impersonation endpoint is off too | No assurance |
| UMA ticket | A permission ticket and the caller's token | - | The caller's |

Not implemented, so not a way in:
- the password grant;
- implicit and hybrid flows;
- direct grant flows;
- legacy token exchange;
- Kerberos;
- SAML artifact binding, SOAP and ECP;
- `client_secret_jwt`.

**Client authentication:**
- the methods: `client_secret_basic` and `client_secret_post` (hashed, rotatable), `private_key_jwt` (single-use assertions, a minute after `iat`), `tls_client_auth`, `self_signed_tls_client_auth`, or none for public clients with PKCE;
- dynamic registration with registration tokens; anonymous only from trusted hosts, none by default.

## APIs and operators

- **Admin API:** bearer tokens with the `admin-api` audience whose client is bound to the realm's `admin-api` scope ([m8](migration/m8-admin-api.md)).
  - People get them through `admin-cli` with the device grant, or through `admin-ui` from a browser admin UI at the redirect URIs the server's configuration names (`admin.ui`), so the admin realm's flows and brute-force settings apply.
  - Automation uses client credentials.
  - A realm may ask its administrators for a recent authentication, and a level, before every change (`settings/admin`, `stepUp`). A token of an older session gets 401 with an `insufficient_user_authentication` challenge (RFC 9470), and only a login of this server counts. Reading needs nothing more, and service accounts are never asked. Off by default.
- **Account API:** bearer tokens with the `account` audience, of users, not service accounts ([m12](migration/m12-account-api.md)).
  - Sensitive operations need a recent authentication, and the realm's level when one is set: removing credentials, unlinking identity providers, deleting the account, a new e-mail address, ending other sessions. Only a login of this server counts: sessions of JWT bearer, CIBA, impersonation and token exchange never pass.
- **Bootstrap:** `KC_BOOTSTRAP__ADMIN_USERNAME`/`PASSWORD` create a realm admin of the system tenant's `master` realm. They do so only while that realm has no holder of `realm-admin`, and the account must change the password at its first login (migration/m8-admin-api.md). The bootstrap admin client needs a secret of at least 32 characters.
- **Tenant administrators:** they are created with the tenant. Their password is checked against the realm's policy and is temporary by default.
- **`kc-server` commands** (`import`, `export`, `migrate`, `rekey`, …): they act with the operator's configuration and credentials to storage, not through the server.
- **Component routes** (`…/ext/{name}`): a request may carry any active access token of the realm. The component gets its subject and decides.

## Open

- **Device user codes:** 8 letters from 20, about 35 bits. Wrong codes are limited only by the tenant's request rate, not counted.
- **Locked users elsewhere:** a temporarily locked user still signs in with a single sign-on session made before, through an identity provider, an X.509 certificate, CIBA or JWT bearer.
- **Client authentication** has no failure counter; only the request rate limits guessing, which secrets of 256 bits make pointless.
- **Admin step-up** is off by default, and service accounts are exempt: automation with client credentials changes anything its roles allow without anyone signing in.
- **Lockouts as denial of service:** anyone who knows a username can lock its account, and disable it under permanent lockout or the second-factor limit. Temporary lockout, the default mode, caps the wait at 15 minutes.
- **Enumeration that remains:**
  - registration reports taken names;
  - linking a brokered account names the existing one;
  - CIBA answers `unknown_user_id`;
  - imported and federated hashes take other times.

  These are listed in the [threat model](threat-model.md).

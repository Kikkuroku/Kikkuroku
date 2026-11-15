---
title: "Sessions"
---

This page covers three things (OWASP ASVS 7.1.1-7.1.3, 7.6.1):
- how long sessions and the tokens that stand for them last;
- how many sessions a user may hold;
- how sessions here and at the systems this server federates with end together.

The milestone documents in `docs/migration/` hold the details.

## Lifetimes

Each realm sets these (admin API `/settings/sessions`, `/settings/tokens`, `/settings/account`). The defaults are those of a new realm:

| What | Ends after | Default |
|---|---|---|
| Single sign-on session (`sessions.sso`) | inactivity; absolute lifetime | 30 minutes; 10 hours |
| Remembered session (`sessions.remember_me`) | its own inactivity and lifetime | off |
| Client session (`sessions.client`) | the user session's limits, or shorter ones; never longer | the user session's |
| Offline session (`sessions.offline`, `sessions.client_offline`) | inactivity; absolute lifetime when set | 30 days; none |
| Login in progress | its timeout; each step it waits for the user | 30 minutes; 5 minutes |
| Access token | its lifespan | 5 minutes |
| Authorization code | its lifespan, or its use | 1 minute |
| Action link (e-mail) | issued by an administrator; by the user | 12 hours; 5 minutes |
| Recent login for sensitive account operations (`account.reauthentication`) | - | 5 minutes |
| Recent login for administrators' changes (`admin.step_up.reauthentication`) | - | none (not asked) |

Rules that apply to every row:
- **Expiry on every read:** a session's expiry is stored and checked whenever it is read. The purge job only deletes what has already expired ([m5](migration/m5-sessions-events.md)).
- **Client sessions:** they end with their user session.
- **Refreshing:**
  - a refresh renews a session's inactivity, never its absolute lifetime;
  - a refresh token stops working once its session has ended;
  - refresh tokens are reusable by default; rotation with reuse detection is a realm setting ([m6](migration/m6-oidc.md)).

### Against NIST SP 800-63B

SP 800-63B-4 asks for reauthentication after an overall timeout and an inactivity timeout:

| Level | Overall timeout | Inactivity timeout |
|---|---|---|
| AAL1 | 30 days (should) | optional |
| AAL2 | 24 hours (should) | 1 hour (should) |
| AAL3 | 12 hours (shall) | 15 minutes (should) |

The single sign-on defaults, 10 hours and 30 minutes, meet AAL2. They also meet the stricter AAL2 of revision 3: 12 hours and 30 minutes.

Deviations, and why:
- **One set of limits per realm, not per level.** A realm whose flows reach AAL3 sets `sessions.sso.idle` to 15 minutes or less itself. Keycloak has the same per-realm limits.
- **Remembered sessions.** They are off by default; a realm that turns them on chooses their limits. Applications that need AAL2 or more should not use realms that remember sessions.
- **Offline sessions** have no absolute lifetime by default.
  - Why this is acceptable: they sign no browser in. They back offline tokens, which let a client act while the user is away.
  - What ends them: inactivity, the user (account API `DELETE /applications/{clientId}/consent`), an administrator, or revocation.
  - A realm whose clients do not need tokens indefinitely sets `sessions.offline.max_lifespan`.
- **Access tokens** stay valid at resource servers that verify them alone until they expire, up to 5 minutes after the session ended. Introspection, the userinfo endpoint and the account API check the session on every request.
- **Sensitive operations** need a login within the last 5 minutes and, when the realm sets one, a level ([m12](migration/m12-account-api.md)). Sessions that grants started never count as recent logins.

## Concurrent sessions

Each browser or device that signs in holds its own session. Like Keycloak, a realm allows any number per user by default.

The `user-session-limits` step in a flow limits them ([m7](migration/m7-authenticators.md#user-session-limits)):
- **Limits:**
  - `user_realm_limit`: the user's online sessions in the realm;
  - `user_client_limit`: those with the client signing in.
- **At the limit**, `behavior` decides:
  - `deny-new-session` (the default): the login fails with `error_message`, by default `sessionLimitExceeded`;
  - `terminate-oldest-session`: the oldest sessions end, and their clients are told as in a logout.
- **Concurrency:** concurrent logins of the user count in turn; the second is asked to retry (503) and then sees the first's session. A login that shows a required action or consent page after the count opens its session later, outside that turn.

Users see their sessions, with address and browser, in the account API, and can end one or every other one. A new password or authentication factor offers to end the others. Administrators can end:
- one session;
- every session of a user;
- every session of the realm, with `revokedBefore`.

## Federated sessions

This server is an identity provider for its clients (OpenID Connect relying parties, SAML service providers). It is also a relying party of upstream identity providers. LDAP federation keeps no sessions.

Sessions live in the shared PostgreSQL store, not in a cache. When one ends, every instance sees it on its next request ([m21](migration/m21-ha.md)).

### Clients

- **Forcing a new login:** clients ask for one with `max_age` or `prompt=login`, and step up with `acr_values` or the `acr` claim. ID tokens carry `auth_time` and `acr`, so clients can check what they got.
- **Client sessions** live within the user session and end with it, whatever ends it: logout, a timeout, an administrator, a revocation, a password change that signs out elsewhere, or a session limit.
- **Telling clients:** when a session ends, every client with a part in it is told ([m7-logout](migration/m7-logout.md)):
  - OpenID Connect clients get a logout token over the back channel after the commit, or the front-channel page loads their logout URL;
  - SAML service providers get a signed `LogoutRequest` through the browser, over HTTP-Redirect or HTTP-POST ([m19](migration/m19-saml.md)).

  A logout that a client starts reaches the other clients the same way. SAML single logout over SOAP is not supported.
- **Offline sessions** survive the logout of the online session, as in Keycloak. They end as described under Lifetimes.

### Upstream identity providers

- **Separate limits:** a brokered login starts a session here, with this realm's limits. The provider's session does not bound it.
- **Login time and level:** the provider's `auth_time`, `acr` and `amr` are not carried over (ASVS 6.8.4). A client's `max_age` and requested level are checked against the login here.
- **When the provider ends the session:**
  - an OpenID Connect provider sends a back-channel logout token to `…/broker/{alias}/backchannel-logout` ([m14](migration/m14-brokering.md));
  - a SAML provider sends a logout request to its broker endpoint ([m19](migration/m19-saml.md)).

  Either one ends the sessions it signed in here, and their clients are told.
- **When the user logs out here:**
  - an OpenID Connect provider with `logout: browser` gets the browser at its end-session endpoint;
  - a SAML provider with a single logout service gets a `LogoutRequest`.

  An OpenID Connect provider left at the default, `logout: kept`, keeps its session: the user signed in there, not here, and other applications may rely on it. No server-to-server logout reaches upstream providers.

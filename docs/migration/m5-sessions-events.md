---
title: "M5 - sessions, state & events"
sidebar:
  label: "M5 - Sessions, state & events"
  order: 5
---

| Keycloak | Kikkuroku |
|----------|-------------|
| `UserSessionModel` (online), offline user session | `UserSession` with `SessionKind::Online` / `Offline` |
| `AuthenticatedClientSessionModel` | `ClientSession`, at most one per (user session, client) |
| Persistent user sessions (`persistent-user-sessions`, default since 26.0) | sessions always live in storage; there is no separate in-memory session store |
| `SingleUseObjectProvider` (codes, PAR, device codes, action tokens) | `SingleUseEntry` + `put_if_absent` / `take` |
| `UserLoginFailureModel` | `LoginFailures` |
| `BruteForceProtector` | `kc_core::record_failure` - pure: (record, policy, factor, ip, now) → (record, `Verdict`) |
| `Event` / `EventType` | `LoginEvent` / `EventKind` (no `*_ERROR` twins; the error is `LoginEvent::error`) |
| `AdminEvent` / `OperationType` / `ResourceType` | `AdminEvent` / `AdminOperation` / `AdminResource` |
| `EventListenerProvider` | `kc_core::EventListener` (async), selected per realm by `EventSettings::listeners`; `within(tx, realm, event)` runs in the transaction that records a login event (default: nothing), e.g. to queue e-mails that go out only with it |
| `EventStoreProvider` | `EventRepository` |
| `ClearExpiredEvents`, `ClearExpiredUserSessions` tasks | `jobs::spawn_purge` |

## Sessions

- Expiry is stored (`expires_at`) instead of being computed from `lastSessionRefresh` on every
  read. `kc_core::user_session_expiry` / `client_session_expiry` derive it from the realm's
  `SessionSettings`; refreshing a session is `session.refreshed(now, expiry)`.
- Repositories treat a session past `expires_at` as missing whether or not the purge job has
  run, so correctness does not depend on the job's interval.
- Client sessions never outlive their user session (`client_session_expiry` clamps to it), and
  deleting a user session deletes its client sessions.
- Refresh token rotation state lives on the client session, by token family (newest token and
  last presented one with its use count per family, m6-oidc.md), instead of in notes.
- Deleting a user removes their sessions and login failures; deleting a client removes its
  client sessions.

## Single-use entries

- `put_if_absent` returns `false` while an unexpired entry with the key exists.
- `take` removes and returns the entry; two transactions taking the same entry cannot both
  commit - the second fails with a retryable `ErrorKind::Conflict` (memory: commit-time check;
  Postgres: `FOR UPDATE NOWAIT` while the first is open, a serialization failure after it
  committed). Callers treat a conflict as "already used".

## Brute force

`record_failure` follows Keycloak's detector: failure counting with reset after
`failure_reset`, multiplicative or linear back-off capped at `max_wait`, quick-login detection
(`min_quick_login_wait`), permanent lockout either immediately or after N temporary lockouts,
and a separate limit for second-factor failures. Applying the verdict (disabling the user,
emitting `UserDisabledBy*Lockout`) is the caller's job; `after_success` gives what a successful
login leaves of the record (see m7-browser-login.md). Counters and waits saturate: a policy
with absurdly long waits locks until the latest representable instant instead of failing.

Answers for one user take turns. With protection on, a step that checks a credential
(password, OTP, recovery code, WebAuthn, a step component's answer) first guards the user's
attempts (`GuardKey::LoginAttempts`, `TenantTransaction::guard`) and only then reads the
failures and checks the answer. Of answers sent at once, the first to commit is checked and
counted; the others fail with a retryable conflict (503 with `Retry-After`, as a saturated
password hashing does) before they are checked, and the retry sees the failure the first
recorded. Without the turn, guesses sent in parallel were all checked against the same
record, and a right one beside them wrote nothing and signed in: a batch of guesses for one
counted failure. The turn is a row in the storage, so it holds across instances. Keycloak
counts failures asynchronously after the answer and has the same window. Two logins of one
user that answer at the same instant can thus see one 503; this is a default the owner may
change.

The purge job deletes records that no longer count (`counted_since`): their last failure is
older than `failure_reset` and they lock nobody. With protection off, every record goes once
its lock is over. Under a lockout that is permanent from the first lock, records are kept,
since their failures never reset. Keycloak keeps a user's failures until a successful login
or an admin clears them, so the address of the last failure stays with the user.

## Events

- `EventPublisher::record_login` / `record_admin` store the event in the caller's transaction
  when the realm stores that kind of event, and return a `Dispatch`. The caller sends the
  dispatch after commit, so listeners never see events of rolled-back work.
- Admin event representations are dropped unless `AdminEventStorage::include_representation`.
- Events reference users, clients and sessions without foreign keys and survive their
  deletion; only realm deletion removes them.
- Retention: `LoginEventStorage::expiration` / `AdminEventStorage::expiration`; `None` keeps
  events forever. The purge job deletes events older than `now - expiration` per realm.

## Deferred

- Authentication sessions (root + tabs) move to M7: their shape follows the flow engine.
- Limits on the number of sessions per user (Keycloak's user session limits authenticator)
  came with the authenticators in M7 (m7-authenticators.md).

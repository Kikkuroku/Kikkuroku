---
title: "Data protection"
---

What the server stores, sends and logs, how sensitive each kind of data is, and what protects it
(OWASP ASVS 14.1.1, 14.1.2, 14.2.4). Every stored row belongs to one tenant: row-level security
keeps tenants apart, and deleting a tenant deletes its rows and its data keys. The server
refuses to start as a database role that bypasses row-level security (a superuser or
`BYPASSRLS`), unless `storage.privileged_role = "warn"` is set for development.

## Levels

| Level | What | Examples |
|---|---|---|
| **Secret** | Grants access, signs or decrypts. | Realm keys, password hashes, OTP seeds, client secrets, identity provider tokens, SMTP, LDAP and identity provider secrets, key encryption keys |
| **Personal** | About a person who can be identified. | Profiles, addresses of clients, sessions, events, consents, links to identity providers, invitations, lockout records |
| **Internal** | How tenants are set up; about no person. | Realm, client, role, group, flow and scope settings |
| **Public** | Published on purpose. | Discovery documents, public keys (JWKS), SAML descriptors, theme files |

## Requirements per level

| | Secret | Personal | Internal |
|---|---|---|---|
| **At rest** | Sealed with AES-256-GCM-SIV under a per-tenant data key that a key encryption key outside the database wraps, for the tenant, column and row holding it, or hashed when only a check is needed; a stored value that is not sealed is refused unless `storage.encryption.accept_unsealed` is on | Plain columns; the database's volume encrypted by the platform. Mails waiting to be sent are sealed | Plain columns |
| **In transit** | TLS, as the realm's `tls` setting requires; codes and tokens in URLs only where a protocol puts them there, used once | TLS | TLS |
| **Access** | Write-only in every API; never answered | Admin roles (`view-users`, `view-events`, organization admins), the person through the account API, clients through the scopes and mappers the person consented to | Admin roles |
| **Logs and traces** | Never; `Debug` output redacted | User ids, not profile fields; addresses only in security events (exceptions below) | Ids and names |
| **Caches** | Realm keys and settings for 5 minutes, opened in memory; no credentials | Users for 30 seconds; no sessions | 5 minutes |
| **Export** | Only with `secrets=true`, which only realm admins may use; realm keys, OTP seeds, passkeys and identity provider tokens never | Only with `users=true` | Always |
| **Retention** | With their owner | Below | Until changed |

## Inventory

### Secret

| Data | Stored as | Leaves the server |
|---|---|---|
| Passwords | Argon2id hashes (19 MiB, 2 passes), rehashed when parameters change; the history as hashes too | Hashes, in exports with `secrets=true` |
| OTP seeds | Sealed (`credentials.data`); during setup, in the authentication session's sealed notes | Never |
| Recovery codes | SHA-256 (136 random bits each) | Never |
| Passkeys | Public keys and counters, plain: they grant nothing without the authenticator | Never |
| Client secrets, initial access tokens | SHA-256; generated ones have 256 random bits and are shown once | Hashes, with `secrets=true` |
| Realm keys, the pairwise identifier secret | Sealed | Never |
| Identity provider tokens of users | Sealed | To confidential clients the provider lists, on request |
| SMTP, LDAP, identity provider and extension secrets | Sealed | Identity provider and extension secrets with `secrets=true` |
| Codes, PAR request URIs, CIBA requests | SHA-256 of the value as the key, until they expire | Never |
| Action tokens (e-mail links) | Not stored; HS512-signed JWTs with the user's id and e-mail; used ids until expiry | In the mail |
| Key encryption keys, webhook secret | Configuration, files or a KMS; not in the database | Never |

Without a key encryption key, the secrets are stored in the open, and the server warns at
startup.

### Personal

| Data | Where | Removed |
|---|---|---|
| Profile: username, e-mail, names, attributes, required actions | `users` | With the user: by an admin, by the person (`delete-account`), when the LDAP entry or the federation provider goes, with a managed organization's membership, with the realm or tenant. Credentials, links, consents, sessions and lockout records go with it |
| User sessions: address, user agent, the browser's hash, notes | `user_sessions` | At expiry, logout, or with the user |
| Login events: user id, session, address, details (an e-mail before and after a change, a deleted account's username) | `login_events`, only when the realm stores them | After the realm's `expiration`; kept without one. Not with the user |
| Admin events: actor and address, resource path, the representation when the realm asks for it | `admin_events`, idem | Idem |
| Consents | `user_consents` | With the user or the client |
| Links to identity providers: subject and username there; the upstream session | `federated_identities`, `user_sessions` | With the user or the link |
| LDAP users | Imported as users with the entry's UUID; no DN, no password | When the entry or the provider goes |
| Lockout records: counts, last failure and its address | `login_failures` | At the next successful login, by an admin, with the user, or by the purge job once they no longer count: the last failure older than the realm's `failure_reset` and no lock left (kept under a lockout that is permanent from the first lock) |
| Invitations: e-mail, names | `organization_invitations` | When accepted, revoked or replaced, with the organization, or by the purge job once expired |
| Mails being sent: recipient; subject and body sealed | `outgoing_emails` | When sent or given up |
| Events being delivered | `outgoing_events` | When delivered or given up |

What leaves the server, to whom:
- **Clients:** the claims of the scopes they were granted (`profile` and `email` by default;
  `address`, `phone` optional), and attributes that mappers name.
- **Webhooks:** whole events, addresses, details and representations included, signed (Standard
  Webhooks).
- **Mail servers:** the recipient and the mail.
- **The `log` listener:** kind, realm, user and client ids, and the error; no address, details
  or representation.
- **Authentication channels (CIBA):** the login hint (a username), the binding message and the
  scope.
- **Pwned Passwords:** five hexadecimal digits of a new password's SHA-1, nothing about the
  person.

Logs and traces:
- **Request spans and metrics:** they carry the route's template, not its path. Tenant and realm
  ids appear in metrics only when the operator turns that on. Spans of admin and account API
  requests name the actor, a user id, and so do exported traces.
- **Security events** (target `security`): refused requests with their path and the client's
  address; forged and foreign login answers. They are what an investigation starts from, so
  they keep the address; their retention is the log collector's.
- **Exceptions:** the bootstrap admin's username at startup, and an LDAP username when its
  import fails.

## Open

- **Events:** kept without limit unless the realm sets an expiration. That is Keycloak's
  default too.

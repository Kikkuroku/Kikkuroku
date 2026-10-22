# M3 — crypto & keys (`kc-crypto`)

| Keycloak | keycloak-rs |
|----------|-------------|
| Key providers as components (`rsa-generated`, `hmac-generated-hs512`, ...) with PEM in component config | typed `RealmKey` aggregate with its own repository (`kid` unique per realm) |
| `active` / `enabled` flags | `KeyStatus::{Active, Passive, Disabled}` |
| Random `kid` | RFC 7638 thumbprint for asymmetric keys |
| PBKDF2 / Argon2 password hashing providers | Argon2id only (OWASP parameters), PHC strings, `needs_rehash` |
| Client secrets stored in plain text | SHA-256 hash, shown once; rotation keeps the previous hash until it expires |
| `HmacOTP` / `TimeBasedOTP`, single-use codes via a cache | pure `otp::verify` returning the updated credential (`last_used_step` / counter) |
| Nimbus / Keycloak `JWSBuilder` | own JWS compact implementation on `aws-lc-rs` |

Decisions:

- **`aws-lc-rs`** (with `argon2` for passwords): ring-compatible API, FIPS-capable build, one
  dependency for RSA, ECDSA, Ed25519, HMAC, digests and randomness.
- Verification always requires the token's `alg` to match the key (own keys and JWKs), rejects
  `none` and `crit` headers — no algorithm confusion.
- `KeyRing` loads a realm's keys once: the highest-priority active key per algorithm signs,
  active and passive keys verify, the JWKS lists active and passive asymmetric keys.
- An HOTP counter at `u64::MAX` accepts no further code instead of wrapping to zero, which
  would make every earlier code valid again.
- New realms get RS256 and HS512 keys (`kc_core::default_keys`); generation is impure and
  happens at the edge, the realm blueprint stays pure.

Not done yet: encryption of key material at rest (envelope encryption / KMS), X.509
certificates (`x5c`), JWE, key import.

## Password rehashing

After a successful password login, a hash made with other Argon2 parameters than the current
ones is replaced in the same transaction (Keycloak: `PasswordHashProvider.policyCheck` on login).
When two logins race, the first update wins; the other one's write conflict (a stale version or
a serialization failure) is ignored and its login goes on.

## Password verification

Argon2id is the only algorithm new passwords are hashed with. Verification goes through the
`HashVerifier` trait and the `HashVerifiers` registry (Keycloak: `PasswordHashProvider` per
algorithm): Argon2 with any parameters, and PBKDF2-HMAC-SHA-256/512 as Keycloak stores it.
`KeycloakPassword::to_phc` turns a Keycloak credential (`algorithm`, `hashIterations`,
`additionalParameters`, base64 `salt` and `value`) into a PHC string for imports:
`$pbkdf2-sha512$i=27500$…$…`, or `$argon2id$v=19$m=7168,t=5,p=1$…$…` from Keycloak's `argon2`
(`type`, `version`, `memory`, `parallelism`). The result must pass `HashVerifiers::accepts`;
the first successful login rehashes anything but current Argon2id parameters. Keycloak's plain
`pbkdf2` (HMAC-SHA-1) is not supported.
Hashes with more than 10 000 000 iterations are refused, so an imported hash cannot stall logins.

## Password history and expiry

`kc_core::change_password` is the one way a password changes (update-password action, admin
API): it checks the realm's policy, refuses the current password and the previous
`history - 1` (`invalidPasswordHistoryMessage` with the history size), stores the new Argon2id
hash with `created_at` set to now, and keeps the replaced hashes, newest first, in a
`PasswordHistory` credential (Keycloak: a `password-history` credential per entry). The history
credential never signs anyone in and is not listed by the admin API.
`expire_after` counts from the password credential's `created_at`; a login with an expired
password adds `update-password` to the user's required actions. The validate-only admin endpoint
checks the static rules only, so it cannot be used to test guesses against previous passwords.


---
title: "Cryptography"
---

This is the inventory of the server's keys and secrets (OWASP ASVS 11.1.1, 11.1.2). For each it gives:
- the algorithm and size;
- where it is kept and what it is used for;
- how long it should be used (its cryptoperiod) and how it is replaced.

Primitives come from `aws-lc-rs` (RSA, ECDSA, Ed25519, HMAC, AES, digests and randomness) and RustCrypto's `argon2`. TLS is the proxy's in front of the server, or `rustls` for outbound connections. How keys are loaded, rotated and sealed is described in [m3-crypto.md](migration/m3-crypto.md).

The cryptoperiods are what this server recommends, after NIST SP 800-57 part 1. Nothing rotates on a schedule: operators rotate, and the server makes each rotation safe.

## Keys

| Key | Algorithm and size | Kept | Used for | Cryptoperiod |
|---|---|---|---|---|
| Realm signing key | RS256 with RSA 3072 by default; RS256, PS256, RS384 and PS384 use 3072 bits, RS512 and PS512 4096, ES256 to ES512 their curves, EdDSA Ed25519 | `realm_keys`, sealed | Access, ID and logout tokens, SAML signatures, and the realm's certificate in metadata | 1 year of signing |
| Realm HMAC key | HS512, 512 bits | `realm_keys`, sealed | Tokens only the realm reads: refresh tokens, action tokens in e-mails, login state sent to identity providers | 1 year |
| Realm encryption key | RSA-OAEP with RSA 3072 | `realm_keys`, sealed | Request objects and SAML assertions encrypted for the realm | 2 years of encryption; it decrypts as long as senders may use it |
| Realm identifier secret | 256 random bits | The realm, sealed | Persistent SAML `NameID`s | The realm's life: changing it changes every identifier |
| Data keys | AES-256-GCM-SIV, one per tenant | `data_keys`, wrapped | Sealing secrets at rest | 1 year, and at once when a key encryption key may be exposed |
| Key encryption keys | AES-256 key files, or keys of a Transit engine or a cloud KMS | Outside the database | Wrapping data keys | 1 to 2 years, or the KMS's rotation policy |
| Webhook secret | HMAC-SHA256 (Standard Webhooks) | Configuration | Signing event deliveries | 1 year |

**Realm keys** rotate without downtime:
1. Add a key of the same algorithm with a higher priority (`POST /keys`); it signs from then on.
2. Make the old key passive. It still verifies (or decrypts) and stays in the JWKS while tokens it signed live: at least the realm's longest session or offline token lifetime.
3. Disable or delete it.

The admin API refuses to leave an algorithm without an active key.

**Data keys and key encryption keys** rotate with `kc-server rekey` (m3, "Rekeying"):
- `--rotate-data-keys` adds a data key that seals from then on, and reseals what older ones sealed;
- a new key encryption key goes in as `key`, with the old one in `previous`, until `rekey` has rewrapped the data keys.

**The webhook secret** is replaced in the configuration and at the receivers together.

## Secrets of users and clients

| Secret | Strength | Stored as |
|---|---|---|
| Passwords | The realm's policy; common and, optionally, breached ones are refused | Argon2id (19 MiB, 2 passes, 1 lane, 16-byte salt), rehashed when the parameters change |
| Client secrets | 256 random bits when generated | SHA-256, shown once; a rotation keeps the previous one valid until its grace period ends |
| Initial access tokens | 256 random bits | SHA-256 |
| Recovery codes | 136 random bits | SHA-256 |
| OTP seeds | 160 random bits; TOTP with HMAC-SHA1 by default, SHA-256 or SHA-512 by the realm's policy | Sealed |
| Passkeys | The authenticator's key pair | The public key only |

Users' secrets live as long as their users; client secrets until rotated, which the admin API does on request.

## Values of one login or session

| Value | Strength | Lives |
|---|---|---|
| Authorization codes, device codes, PAR request URIs, CIBA request ids | 256 random bits, stored as SHA-256 | Once, within minutes |
| Single sign-on secret | 256 random bits; the session keeps its hash | The session; replaced at every authentication in it |
| Browser binding secret | 256 random bits; the login keeps its hash. Form tokens are HMACs keyed by it | The login |
| State, nonce and PKCE verifier sent to identity providers | 256 random bits each | The login |
| Token ids (`jti`) | UUIDv7 | The token |

## Algorithms accepted from others

- **JWS:** a token's `alg` must match the key. `none` and `crit` are refused; RSA keys under 2048 bits are refused.
- **JWE:** `RSA-OAEP` and `RSA-OAEP-256`, with `A128CBC-HS256`, `A256CBC-HS512`, `A128GCM` or `A256GCM`. `RSA1_5` and compression are refused.
- **SAML:** RSA-SHA256 or stronger; RSA-SHA1 and unexpected transforms are refused.
- **Passwords imported from Keycloak:** PBKDF2 hashes are accepted and replaced by Argon2id at the first login.
- **Imported password hashes are bounded:** Argon2 up to 64 MiB, 16 passes and 16 lanes, PBKDF2 up to 10,000,000 iterations, so an imported hash cannot make a login exhaust the server.

## Not done

- **No schedule:** nothing reminds operators of the cryptoperiods, and no key rotates on a schedule.
- **Key strength below 128 bits:** the realm generates RSA keys of 3072 bits (128-bit strength), Keycloak 2048. Keys realms had before, and keys imported, keep their size until they are rotated; the server accepts RSA keys of 2048 bits and more.
- **SHA-1 remains where interoperability needs it:**
  - TOTP's default HMAC;
  - `RSA-OAEP`;
  - XML Encryption's OAEP.

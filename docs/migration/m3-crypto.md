---
title: "M3 - crypto & keys (kc-crypto)"
sidebar:
  label: "M3 - Crypto & keys"
  order: 3
---

| Keycloak | Kikkuroku |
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
  `none` and `crit` headers - no algorithm confusion.
- `KeyRing` loads a realm's keys once: the highest-priority active key per algorithm signs,
  active and passive keys verify, the JWKS lists active and passive asymmetric keys, so a
  rotated-out key stays published while its tokens live (tested after a rotation).
- An HOTP counter at `u64::MAX` accepts no further code instead of wrapping to zero, which
  would make every earlier code valid again.
- New realms get RS256 and HS512 keys (`kc_core::default_keys`); generation is impure and
  happens at the edge, the realm blueprint stays pure. Generated RSA keys have 3072 bits
  (128-bit strength, OWASP ASVS 11.2.3) for RS256, PS256, RS384 and PS384, 4096 for RS512
  and PS512; Keycloak generates 2048. Keys of 2048 bits are still accepted on import and keep
  working until rotated.

Encryption keys arrived with M19. Key material and the other secrets are sealed at rest since
M22, with key encryption keys in files or in the Transit engine of OpenBao or Vault; see below.
X.509 certificates arrived with M17 and realm key certificates with M19, see below. Every key
and secret with its cryptoperiod: [cryptography.md](../cryptography.md).

## Realm key certificates (M19)

SAML metadata and signatures carry the realm's signing keys as X.509 certificates, so every
asymmetric realm key now has one: `RealmKey::certificate`, the standard base64 of the DER,
immutable once stored like the material (Keycloak: the `certificate` entry of the key
provider's component config).

| Keycloak | Kikkuroku |
|----------|-------------|
| `CertificateUtils.generateV1SelfSignedCertificate`: v1, `CN=<realm name>`, serial from the clock, valid from 100 s before now for 10 years, signed with SHA-256 | v3 (rcgen), `CN=<kid>`, serial derived from the public key, valid from the key's `created_at` for 10 years, signed with SHA-256 (RSA, P-256), SHA-384 (P-384), SHA-512 (P-521) or Ed25519, key usage `digitalSignature` |
| RSA keys always, ECDSA keys with `ecGenerateCertificate`, EdDSA keys never | every generated asymmetric key; HMAC keys never |
| JWKS: `x5c` and `x5t`/`x5t#S256` for keys with a certificate | JWKS: `x5c` for keys with a certificate |
| `KeysMetadataRepresentation.certificate` | `KeyRepresentation.certificate`, and `x5c` in its `publicKey` |

Decisions:

- **`CN=<kid>`.** The kid is unique, names the same key in JWKS and metadata, and stays right
  when the realm is renamed; realm names repeat across tenants.
- **Loading checks the certificate.** `SigningKey::load` refuses a certificate that does not
  parse or holds another key (`InvalidKey`); `SigningKey::certificate` gives it to SAML.
- **No backfill.** Keys stored before the certificate column have none; rotating the algorithm
  gives one.

## Key import

Keys made elsewhere (by an HSM ceremony, another installation, an earlier system) are imported
with `POST /keys/imports`, `kc_crypto::import_key`:

| Keycloak | Kikkuroku |
|----------|-------------|
| `rsa` and `rsa-enc` key providers with `privateKey` (PEM) and `certificate` (PEM) in the component config; `java-keystore` reading a keystore file | `{"algorithm", "material": {"privateKey": {"pem", "certificate"?}}, "priority"?, "status"?}` for every asymmetric algorithm (RSA, RSA-PSS, ECDSA P-256/384/521, Ed25519, RSA-OAEP); keystores are not read |
| `hmac-generated` given a `secret` in its config | `{"algorithm": "HS256"…, "material": {"secret": {"base64"}}}` |
| Without a certificate, Keycloak makes a self-signed one for RSA keys | a self-signed certificate as for generated keys (`CN=<kid>`) |
| `kid` from the provider config or the key | the RFC 7638 thumbprint for asymmetric keys, a random one for HMAC keys |

- The private key is PKCS #8 (`PRIVATE KEY`); it has to fit the algorithm, its certificate has
  to hold its public key, and an HMAC secret has at least as many bytes as the hash puts out
  (RFC 7518 section 3.2). Anything else is a 400 with code `error-unusable-key`.
- The same key imported twice has the same kid: a 409.
- The imported key is stored like a generated one (sealed at rest when storage encryption is
  configured); key representations hold no private part.

## Realm encryption keys (M19)

Identity providers encrypt SAML assertions for the realm, so realms have encryption keys
besides signing keys: `RealmKey::algorithm` is a `RealmKeyAlgorithm`, either
`Signing(KeyAlgorithm)` (the JWS algorithms, unchanged) or `Encryption(EncryptionAlgorithm)`
with `RsaOaep` (`"RSA-OAEP"`). Both serialize as the plain JOSE name, so stored algorithms keep
their values. New realms get an RSA-OAEP key besides RS256 and HS512 (Keycloak:
`rsa-enc-generated`, use `ENC`).

| Keycloak | Kikkuroku |
|----------|-------------|
| `rsa-enc-generated` key provider, `KeyUse.ENC`, algorithm `RSA-OAEP` (or `RSA-OAEP-256`) | `EncryptionAlgorithm::RsaOaep`: an RSA key of 3072 bits (Keycloak: 2048); the OAEP digest is the encrypting party's to name |
| encryption keys in the JWKS with `use: enc` | in the JWKS with `use: enc` since request objects may be encrypted for the realm (JWE, see below) |
| `KeysMetadataRepresentation` lists them with `use` | `GET /keys` lists them with algorithm `RSA-OAEP`, their public key with `use: enc` |

Decisions:

- **Separate keys.** A key decrypts or signs, never both: `SigningKey::load` refuses
  encryption keys and `kc_crypto::DecryptionKey::load` refuses signing keys. `KeyRing` loads
  both kinds; `decryption()` gives the active and passive encryption keys, `encrypted_for()`
  the preferred active one, whose certificate SAML metadata publishes. `DecryptionKey` moved
  from `kc-xmlsec` to `kc-crypto`.
- **Certificates.** Encryption keys get a self-signed certificate like signing keys, signed by
  the key itself with SHA-256; `DecryptionKey::load` checks it holds the key.
- **Rotation and status** work as for signing keys: an active key is encrypted for and
  decrypts, a passive one only decrypts; the admin API refuses to leave an algorithm, RSA-OAEP
  included, without an active key (`kc_core::active_keys_lost`, formerly `signers_lost`).
- **No backfill.** Realms created before have no encryption key; `POST /keys` with
  `"algorithm": "RSA-OAEP"` adds one.

## JWE (M22)

`kc_crypto::jwe` writes and reads JSON Web Encryption in compact serialization (RFC 7516):

| Keycloak | Kikkuroku |
|----------|-------------|
| `alg`: `RSA-OAEP`, `RSA-OAEP-256`, `RSA1_5`, `ECDH-ES` (also with `A128KW`, `A192KW`, `A256KW`), `A128KW`, `dir` | `RSA-OAEP`, `RSA-OAEP-256` (`KeyManagementAlgorithm`) |
| `enc`: `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512`, `A128GCM`, `A192GCM`, `A256GCM` | `A128CBC-HS256`, `A256CBC-HS512`, `A128GCM`, `A256GCM` (`ContentEncryptionAlgorithm`) |
| `zip: DEF` | refused |

- **Reading:** five parts, no `crit` and no `zip`; the content encryption key is decrypted with
  the realm key the header's `kid` names, or without a `kid` with the first two keys in turn
  (`MAX_UNNAMED_KEY_ATTEMPTS`; Keycloak tries every key), and has to have the length of
  `enc`. Anyone may send a JWE, so one costs a bounded number of private key operations however
  many passive keys rotations left behind; senders name the `kid` from the realm's JWKS; CBC-HMAC checks its tag in constant time before decrypting.
- **Writing:** a fresh key and IV per JWE; RSA keys content is encrypted for have at least 2048
  bits (`EncryptionKey::from_jwk`).
- **Tested** against RFC 7518 appendix B.1 (CBC-HMAC) and RFC 7516 appendix A.1 (RSA-OAEP with
  A256GCM, made by another implementation), and by round trips of every combination.
- **Used for** request objects encrypted for the realm (m17-registration-policies.md), and ID
  tokens and user info encrypted for clients (m6-oidc.md). The JWKS lists the realm's
  encryption keys with `use: enc`.

## Password hashing load

An Argon2id hash or verification holds its memory cost (19 MiB with the default parameters)
for its duration and runs on tokio's blocking thread pool, which grows to 512 threads; a burst of
logins could take gigabytes and starve the pool's other work (file reads, key generation).
Every hash and verification therefore goes through `kc_core::password_work`, which runs at
most `password_hashing.concurrency` of them at once in the process (unset: the CPUs the process
may use, cgroup quotas included); the others wait for their turn, but not without bound: a
waiting request keeps what it holds, a database transaction above all, so at most twice as many
callers as permits wait, and none longer than five seconds. A caller beyond that is refused at
once (`CryptoErrorKind::Busy`) and answered `503` with `Retry-After: 5`, by the login pages and
the admin API alike; its transaction rolls back. Hashing callers therefore
hold at most three times `password_hashing.concurrency` database connections, which should stay
below the pool's `max_connections` (40 by default). The line is shared by all tenants; a tenant's
request rate (`limits`) is what keeps one tenant from filling it. Imports, which hash every
plain password of a document in one request, are bulk work (`kc_core::bulk_password_work`,
`ChosenBy::Import`): they hold at most half of the permits at once (at least one), waiting for
their turn at most five seconds, so logins never wait behind more than that many import hashes.
A permit is held until the
hash ends, also when the request that wanted it went away, and a hash that panics fails its
request with an internal error instead of taking the process down. `kc_password_hashes`
(`running`, `waiting`) and `kc_password_hashes_max` show the load. Keycloak's
`Argon2PasswordHashProvider` limits the same way: a semaphore of `cpuCores` permits
(`spi-password-hashing--argon2--cpu-cores`, default the available processors) around each hash,
on the request's worker thread, with no metric of the queue. Rejecting logins beyond a rate is
for the rate limits (M21), not for this queue.

## Password rehashing

After a successful password login, a hash that is weaker than the current parameters make one
(another algorithm or Argon2 version, less memory or fewer iterations) is replaced in the same
transaction (Keycloak: `PasswordHashProvider.policyCheck` on login, which replaces any hash
whose parameters differ). An imported Argon2id hash that costs at least as much stays as it is.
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
the first successful login rehashes anything weaker than the current Argon2id parameters. Keycloak's plain
`pbkdf2` (HMAC-SHA-1) is not supported.
Hashes with more than 10 000 000 iterations are refused, so an imported hash cannot stall logins.

- **Further verifiers:** an extension adds one with `Extensions::with_password_verifier`, e.g.
  for the salted hashes another system handed over; `kc_crypto::PasswordHash` is the parsed PHC
  string it receives. The built-in verifiers come first, so an extension's checks only the
  algorithms they do not handle. The server's registry reaches logins (`FlowContext`), the
  password history of `change_password` (`PasswordChange::verifiers`), the admin API's hash
  import and realm imports (`plan`), so a hash any of them accepts the others check too; the
  first login replaces it with Argon2id. Keycloak adds a `PasswordHashProvider` per algorithm the
  same way.
- **Metric:** `kc_password_verifications_total{algorithm}` counts the passwords checked against
  stored hashes by the hash's algorithm, so the hashes still waiting for a login show
  (`MeasuredVerifier` wraps every verifier of the server).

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

## X.509 certificates (M17)

`kc_crypto::x509` reads certificates and validates chains, the groundwork for mutual TLS
(RFC 8705) and the X.509 user authenticator.

| Keycloak | Kikkuroku |
|----------|-------------|
| `X509Certificate` from `CertificateFactory`, `PemUtils.decodeCertificate` | `Certificate::from_der` / `from_pem` / `from_base64` (the `x5c` and RFC 9440 `Client-Cert` encoding): parsed once into owned fields, trailing bytes refused; `CertificateChain::from_pem` and `TrustAnchors::from_pem` read bundles, ignoring text around the blocks |
| `getSubjectX500Principal().getName(RFC2253, CUSTOM_OIDS)`, `CertificateValidator.checkSubjectDNExact` | `DistinguishedName`: `Display` and `FromStr` in RFC 4514 syntax with the keywords `CN`, `L`, `ST`, `O`, `OU`, `C`, `STREET`, `DC`, `UID` and Keycloak's extra ones `SERIALNUMBER`, `BUSINESSCATEGORY`, `JURISDICTIONCOUNTRYNAME`, `EMAILADDRESS` (`E` is accepted when parsing); other types as dotted OIDs. Equality is structural: types by OID, values exactly, multi-valued RDNs as sets. `common_name()`, `email_address()` |
| `getSubjectAlternativeNames()` | `alt_names()`: `SubjectAltName::{Dns, Uri, Email, Ip}`, the kinds RFC 8705 matches by; `otherName` (UPN), `directoryName` and `registeredID` are skipped |
| `getNotBefore` / `getNotAfter`, `checkValidity()` (clock) | `Validity` with `contains(at)`; no clock is read anywhere |
| `getBasicConstraints()` (`-1` or the path length) | `BasicConstraints::{EndEntity, Authority { max_path_length }}` |
| `getPublicKey()` | `public_jwk()` for RSA, EC P-256/P-384/P-521 and Ed25519 keys (`UnsupportedKey` otherwise); `Certificate` implements `VerificationKey` |
| SHA-256 thumbprint (X.509 authenticator mapping, `cnf.x5t#S256`) | `CertificateThumbprint`: base64url of the SHA-256 of the DER; `FromStr` accepts exactly one SHA-256 digest |
| `CertificateValidator.verifyCertificateTrust`: PKIX `CertPathBuilder` over the truststore's roots and intermediates plus the presented chain | `TrustAnchors::verify(chain, at, purpose)` on `rustls-webpki`: the chain's intermediates in any order, every trusted certificate an anchor (no separate set of trusted intermediates), the time passed in. Returns the `TrustedPath` with the anchor, for `validateCASubjectDN` checks |
| `validateTimestamps` | part of `verify`, for every certificate on the path |
| `validateExtendedKeyUsage` | `KeyPurpose::ClientAuth`: every certificate on the path with an extended key usage extension lists `id-kp-clientAuth`; `KeyPurpose::Any` skips the check |
| JWK `x5c` (`String[]`, not checked) | `Jwk::x5c: Option<CertificateChain>`: parsed when the JWK is, and its first certificate must hold the JWK's key (RFC 7517 section 4.7), also for `with_x5c`. A broken `x5c` fails the whole JWK set, as an unknown `kty` already does |

Decisions:

- **Crates.** `x509-parser` reads certificates (pure Rust, no crypto features; it was already in
  the lockfile through `rcgen`). `rustls-webpki`, already used for WebAuthn attestation, builds
  and checks paths with the `aws-lc-rs` backend. No OpenSSL.
- **Path validation follows `rustls-webpki`.** v3 certificates on the path (v1 certificates only
  as anchors), at most six intermediates, RSA PKCS #1 v1.5 and PSS with SHA-2 and at least
  2048 bits, ECDSA P-256/P-384/P-521 and Ed25519; SHA-1 and MD5 signatures are refused. Name
  constraints are enforced, unknown critical extensions refused. Beyond RFC 5280's path
  validation, the path length constraint of the anchor itself is applied (as RFC 5937 allows);
  the anchor's validity is not checked, as in RFC 5280.
- **Self-signed certificates** are trusted by thumbprint: a leaf equal to a trusted certificate
  stands for itself and only its validity is checked (no extended key usage check). This is the
  basis for `self_signed_tls_client_auth` (RFC 8705 section 2.2), which Keycloak lacks.
- **Errors** are opaque `X509Error`s with `kind()`: `Malformed`, `UnsupportedKey`,
  `KeyMismatch`, `Expired`, `NotYetValid`, `UntrustedIssuer`, `InvalidSignature`,
  `ConstraintViolated`, `PurposeNotAllowed`.
- **Name values.** UTF8String, PrintableString, IA5String and NumericString values are text;
  any other encoding (BMPString, TeletexString, non-string values) is kept as `#` and the hex
  of its DER, where Java decodes some of them, such as BMPString, to text.
- **PEM.** Text around encapsulation boundaries is ignored (RFC 7468 section 2), now also by
  `pkcs8_from_pem`.

Not done yet: key usage bits, certificate policies and revocation (CRL, OCSP) of Keycloak's
`CertificateValidator`; they come with the X.509 authenticator and mutual TLS, revocation
sources as ports for their I/O.

## Secrets at rest (M22)

Keycloak stores secrets in its database as they are (SMTP and LDAP bind passwords, identity
provider client secrets, realm private keys, OTP seeds, stored brokered tokens); the Vault SPI
only lets some of them be references. Here the PostgreSQL adapter seals every `Secret` it
writes, transparently to the core and the other backends:

| Aspect | Kikkuroku |
|--------|-------------|
| Sealed | every `kc_model::Secret` a row holds: the realm's SMTP password and `XOAUTH2` client secret, its identifier secret, identity provider client secrets and private keys, LDAP bind passwords, OTP seeds, realm key material, stored brokered tokens, the subject and bodies of queued e-mails (action links, codes), and the secret notes of logins |
| Cipher | AES-256-GCM-SIV (RFC 8452) with a random 96-bit nonce per value (`kc_crypto::SealingKey`); a repeated nonce reveals no more than that two values were equal |
| Data keys | one per tenant, versioned (`data_keys`), made on the tenant's first transaction and stored only wrapped |
| Key encryption keys | outside the database, behind the `kc_storage::KeyEncryptionKey` port: key files the server reads, or keys of a Transit engine (OpenBao, Vault), AWS KMS, Google Cloud KMS or Azure Key Vault that never leave them |
| Stored form | `$kc-sealed$v2$<data key version>$<base64url(nonce, ciphertext, tag)>`; `v1` values, written before the column was bound, are still read |
| Binding | a sealed value opens only for `kc-sealed$v2$<tenant id>$<data key version>$<table>.<column>$<row key>` (`v1`: without column and row), a wrapped data key unwraps only for `kc-data-key$v1$<tenant id>$<version>`: values copied into another tenant's rows, or into another column or row of the same tenant, do not open |

Behaviour:

- **Without key encryption keys** secrets are stored as they are and the server warns at
  startup. Sealed values then fail to read with `ErrorKind::Encryption`, as do values that were
  changed or sealed for another tenant, and data keys whose key encryption key is not
  configured; the APIs answer such failures as internal errors and log them.
- **Values in the open** are refused once encryption is configured: reading one fails with
  `ErrorKind::Encryption`, so whoever can write rows cannot swap a sealed secret for a known
  one. An installation that held secrets before it got a key encryption key sets
  `storage.encryption.accept_unsealed = true` (`UnsealedSecrets::Accepted`) for the change:
  such values are then read with a warning each time and sealed when their row is written
  next, or by rekeying (below, which reads them under the same setting). Turn the setting off
  again once `kc-server rekey` reports nothing left. A store without key encryption keys
  refuses to write a secret starting with `$kc-sealed$`, which would not read back.
- **The column and the row are part of what a value is sealed for** (format `v2`): the
  repositories name the table, the column and the row's key of every secret they serialize
  (`sealing::Purpose`, `RowKey`; the key columns per table are `SecretTable::ROW_KEY`, the
  row's id, or user and provider alias for brokered tokens), and the rekeying pages read the
  key with each row. A value copied into another secret column, or into the same column of
  another row of its tenant, fails to open there. `v1` values open as before and are written
  as `v2` whenever their row is written next or rekeyed; there is no bulk migration and no
  schema change.
- **No way back without a restore.** Builds before this release cannot read `v2` values: once
  a row is written by this release, an older build fails to read it with
  `ErrorKind::Encryption`. A rollback to an older build therefore needs the
  database restored from a backup taken before the upgrade, and during a rolling upgrade old
  instances fail on rows new instances wrote: finish it quickly.
- **Data keys** are unwrapped once per tenant and kept for five minutes (at most 10 000
  tenants). Every tenant transaction checks within itself that the kept data key is still the
  tenant's newest stored one, so a tenant deleted and created anew under the same id, or a
  restored database, does not get secrets sealed with a data key that is gone. A tenant exists
  while its data keys do, so this check replaces the tenant check of unsealed stores.
- Deleting a tenant deletes its data keys. Transactions bound to no tenant neither seal nor
  open, and nothing seals outside a storage operation.
- The memory store keeps nothing at rest and seals nothing.

Configuration (`storage.kind = "postgres"`):

```toml
[storage.encryption.key]
id = "2026-10"
file = "/run/secrets/kek-2026-10"   # openssl rand -base64 32

[[storage.encryption.previous]]
id = "2026-01"
file = "/run/secrets/kek-2026-01"
```

or `KC_STORAGE__ENCRYPTION__KEY__ID`, `KC_STORAGE__ENCRYPTION__KEY__FILE` and
`KC_STORAGE__ENCRYPTION__PREVIOUS='[{id="2026-01",file="/run/secrets/kek-2026-01"}]'`. A key
file holds the base64 (standard alphabet) of 32 bytes, whitespace around it ignored; the server
reads it at startup and warns when others than the file's owner may access it; as with
PostgreSQL's key files, a root-owned file may be readable by its group, which is how Kubernetes
mounts a secret for a pod's `fsGroup`. A key's id is
stored next to every data key it wraps, so a key keeps its id: up to 128 printable ASCII
characters other than space, unique among the configured keys. An id that looks like a number
is refused, since the environment hands it over as a number (`007` would become 7): give it a
letter (`kek-1`) or quote it (`KC_STORAGE__ENCRYPTION__KEY__ID='"1"'`). New data keys are wrapped with
`key`; `previous` keys still unwrap the data keys they wrapped. At startup the current key wraps
and unwraps a random key, and the server does not start when it cannot.

### Keys in a Transit engine

A key of the Transit secrets engine of OpenBao or Vault wraps data keys without ever leaving the
engine. Keycloak has nothing like it: its Vault SPI reads single secrets from a vault, while its
database stays unencrypted.

```toml
[storage.encryption.key]
id = "openbao-1"

[storage.encryption.key.transit]
address = "https://openbao.example.com:8200"
key = "kikkuroku"                # an aes256-gcm96 (the default) or chacha20-poly1305 key
# mount = "transit"              # where the engine is mounted
# namespace = "iam"              # X-Vault-Namespace, on servers with namespaces
# ca_file = "/run/secrets/openbao-ca.pem"
# timeout_secs = 5
auth = { method = "jwt", mount = "kubernetes", role = "kikkuroku", jwt_file = "/var/run/secrets/openbao/token" }
# or: auth = { method = "token", token_file = "/vault/secrets/token" }
```

- **Wrapping** is the engine's `encrypt` with the data key as plaintext and the context
  (`kc-data-key$v1$<tenant id>$<version>`) as associated data, so a wrapped data key unwraps
  only for its tenant and version; the stored form is the engine's ciphertext
  (`vault:v<key version>:…`). Unwrapping is `decrypt` with the same context. The policy needs
  `update` on `<mount>/encrypt/<key>` and `<mount>/decrypt/<key>`, nothing else; the key must
  not be `derived`.
- **Auth.** `token` reads `token_file` for every request, so an OpenBao or Vault agent (or the
  CSI provider) may renew it. `jwt` logs in at the `jwt` or `kubernetes` auth method mounted at
  `mount` as `role`, with the JWT in `jwt_file` read anew at every login (a projected service
  account token rotates), keeps the token until two thirds of its lease passed, and logs in
  again once when the server refuses the token (revoked, or lost to a restart).
- **Failures.** The server not reached, a timeout, a 5xx or 429 answer (a sealed or overloaded
  server) are `ErrorKind::Unavailable` (503, retryable); refusals (403 after the one new login,
  a ciphertext that does not open for the context) are `ErrorKind::Encryption`. Data keys stay
  unwrapped in memory for five minutes, so a short outage of the engine only stops new tenants
  and tenants not used for that long. A plain `http` address is allowed (a sidecar on the pod's
  loopback) and warned about.
- **Rotation.** Rotating the key in the engine needs nothing here: new data keys are wrapped
  with its newest version, older versions still unwrap theirs (`--rotate-data-keys` gives every
  tenant a data key wrapped with the newest version). Raising the key's
  `min_decryption_version` would lock out data keys wrapped with older versions, which stay
  until deleting unused data keys exists. Moving to another engine or key is the same as for key
  files: configure it as `key`, the old one in `previous`, run `kc-server rekey`, then drop the
  old one.
- **Several instances** use the same key and log in on their own; nothing is shared between
  them but the engine.

### Keys in AWS KMS

A key of AWS KMS wraps data keys without ever leaving KMS.

```toml
[storage.encryption.key]
id = "aws-1"

[storage.encryption.key.aws_kms]
key = "alias/kikkuroku"          # a symmetric key: its id or ARN, an alias or its ARN
region = "eu-central-1"
# endpoint = "https://vpce-0123.kms.eu-central-1.vpce.amazonaws.com"   # default: kms.<region>.amazonaws.com
# ca_file = "/run/secrets/proxy-ca.pem"
# timeout_secs = 5
credentials = { method = "web_identity", role_arn = "arn:aws:iam::111122223333:role/kikkuroku", token_file = "/var/run/secrets/eks.amazonaws.com/serviceaccount/token" }
# or: credentials = { method = "keys", access_key_id = "env:AWS_ACCESS_KEY_ID", secret_access_key = "file:/run/secrets/aws-secret-key" }
```

- **Wrapping** is KMS's `Encrypt` with the data key as plaintext and the context
  (`kc-data-key$v1$<tenant id>$<version>`, as base64url) as the encryption context entry
  `kikkuroku`, so a wrapped data key unwraps only for its tenant and version (KMS binds the
  encryption context as associated data and logs it in CloudTrail); the stored form is KMS's
  ciphertext blob. Unwrapping is `Decrypt` with the same context and the configured key. The
  role or user needs `kms:Encrypt` and `kms:Decrypt` on the key, nothing else; a key policy may
  require the entry with the `kms:EncryptionContextKeys` condition.
- **Requests** are signed with Signature Version 4 by the server itself (no AWS SDK), checked
  against the vectors AWS publishes.
- **Credentials.** `keys` takes an access key (and `session_token` for temporary ones), like
  every secret setting as a value or an `env:`/`file:` reference. `web_identity` assumes
  `role_arn` with the token in `token_file` through STS's `AssumeRoleWithWebIdentity`
  (`sts_endpoint` defaults to `sts.<region>.amazonaws.com`; `session_name` to `kikkuroku`), as
  IAM roles for service accounts of EKS do: the token file is read at every renewal, the
  temporary keys are renewed once two thirds of their life passed, and once more when KMS
  refuses them (`ExpiredTokenException` and the like). The instance metadata service and EKS
  Pod Identity are not read.
- **Failures.** KMS not reached, a timeout, throttling (`ThrottlingException`), a 5xx answer or
  a key that is unavailable for now are `ErrorKind::Unavailable` (503, retryable); refusals
  (`AccessDeniedException`, a ciphertext that does not open for the context, a disabled key) are
  `ErrorKind::Encryption`. As with Transit keys, data keys stay unwrapped in memory for five
  minutes.
- **Rotation.** KMS's automatic rotation needs nothing here: the key keeps its id and older
  key material still decrypts. Moving to another key: configure it as `key`, the old one in
  `previous`, run `kc-server rekey`, then drop the old one.

The Helm chart sets a key up with `encryption.awsKms` (`key`, `region`, `roleArn`, optionally
`endpoint`): the pods present a projected service account token with the audience
`sts.amazonaws.com`, which works on EKS without its pod identity webhook and on any cluster
whose OIDC issuer IAM trusts.

Keycloak has nothing like it.

### Keys in Google Cloud KMS

A symmetric key of Google Cloud KMS wraps data keys without ever leaving KMS.

```toml
[storage.encryption.key]
id = "gcp-1"

[storage.encryption.key.gcp_kms]
key = "projects/acme-iam/locations/europe-west3/keyRings/kikkuroku/cryptoKeys/kek"
# endpoint = "https://cloudkms-europe-west3.p.googleapis.com"   # default: cloudkms.googleapis.com
# ca_file = "/run/secrets/proxy-ca.pem"
# timeout_secs = 5
credentials = { method = "metadata" }   # GKE Workload Identity, Compute Engine
# or: credentials = { method = "service_account", key_file = "/run/secrets/kek-sa.json" }
```

- **Wrapping** is KMS's `encrypt` on the key (its primary version) with the data key as
  plaintext and the context (`kc-data-key$v1$<tenant id>$<version>`) as additional authenticated
  data, so a wrapped data key unwraps only for its tenant and version; the stored form is KMS's
  ciphertext, which names the key version. Unwrapping is `decrypt` with the same data. The
  caller needs `roles/cloudkms.cryptoKeyEncrypterDecrypter` on the key, nothing else.
- **Credentials.** `metadata` takes the access tokens of the metadata server
  (`http://metadata.google.internal`, or `endpoint`), as Compute Engine and GKE Workload Identity
  give them. `service_account` reads a service account's JSON key file at startup and exchanges
  assertions signed with its key (RS256, `kid` the key's id, the `cloudkms` scope) for access
  tokens at the file's `token_uri` (RFC 7523), signing off the async threads. Tokens are kept
  until two thirds of their life passed, and replaced once when KMS refuses one (401).
  Workload identity federation outside Google Cloud (`external_account` files) is not read.
- **Failures.** KMS not reached, a timeout, a 5xx or 429 answer, or a status of
  `UNAVAILABLE`, `RESOURCE_EXHAUSTED`, `DEADLINE_EXCEEDED` or `INTERNAL` are
  `ErrorKind::Unavailable` (503, retryable); refusals (`PERMISSION_DENIED`, a ciphertext that
  does not open for the data, a disabled key version) are `ErrorKind::Encryption`.
- **Rotation.** Rotating the key in KMS needs nothing here: new data keys are wrapped with the
  new primary version, older versions still decrypt theirs while enabled. Moving to another key
  works as for the other sources, with `previous` and `kc-server rekey`.

The Helm chart sets a key up with `encryption.gcpKms` (`key`, optionally `endpoint`), taking
tokens from the metadata server: the release's service account is bound to a Google service
account (Workload Identity) or granted the role itself.

Keycloak has nothing like it.

### Keys in Azure Key Vault

An RSA key of an Azure key vault or managed HSM wraps data keys without ever leaving the vault.

```toml
[storage.encryption.key]
id = "azure-1"

[storage.encryption.key.azure_key_vault]
vault = "https://acme-iam.vault.azure.net"
key = "kikkuroku"                 # an RSA key (2048 bits or more)
# resource = "https://vault.azure.net"   # default: the vault's host without its name
# authority = "https://login.microsoftonline.us"   # default: login.microsoftonline.com
# ca_file = "/run/secrets/proxy-ca.pem"
# timeout_secs = 5
credentials = { method = "workload_identity", tenant_id = "acme.onmicrosoft.com", client_id = "0b1c2d3e-…", token_file = "/var/run/secrets/azure/tokens/azure-identity-token" }
# or: credentials = { method = "managed_identity" }   # optionally client_id of a user-assigned one
# or: credentials = { method = "client_secret", tenant_id = "…", client_id = "…", client_secret = "file:/run/secrets/kek-client-secret" }
```

- **Wrapping** is the vault's `wrapkey` with RSA-OAEP-256. RSA-OAEP takes no associated data,
  so what is wrapped is the SHA-256 of the context (`kc-data-key$v1$<tenant id>$<version>`)
  followed by the data key; unwrapping (`unwrapkey` on the key version that wrapped it) checks
  the digest in constant time, so a wrapped data key unwraps only for its tenant and version.
  The stored form is `<key version>:<ciphertext>`, as the vault answers them. The caller needs
  `wrapKey` and `unwrapKey` on the key (the role `Key Vault Crypto User`), nothing else.
- **Credentials.** `workload_identity` presents the federated token in `token_file` (read at
  every renewal) as the client assertion of `client_id`, as AKS workload identities do;
  `client_secret` an application's secret; both at Microsoft Entra ID's v2.0 token endpoint of
  `tenant_id`, for the scope `<resource>/.default`. `managed_identity` takes the tokens of the
  instance metadata service (`http://169.254.169.254`, or `endpoint`) for `resource`. Tokens are
  kept until two thirds of their life passed, and replaced once when the vault refuses one (401).
  `resource` is needed when the vault's host does not tell it, e.g. behind a private endpoint.
- **Failures.** The vault or Entra ID not reached, a timeout, a 5xx or 429 answer are
  `ErrorKind::Unavailable` (503, retryable); refusals (403, a disabled key, a ciphertext the key
  does not open, a digest of another context) are `ErrorKind::Encryption`.
- **Rotation.** A new key version wraps new data keys; data keys keep the version that wrapped
  them, which unwraps them while it is enabled. Moving to another key works as for the other
  sources, with `previous` and `kc-server rekey`.

The Helm chart sets a key up with `encryption.azureKeyVault` (`vault`, `key`, `tenantId`,
`clientId`, optionally `resource`): the pods present a projected service account token with the
audience `api://AzureADTokenExchange` as the application's client assertion, which needs a
federated credential for the release's service account and no webhook.

Keycloak has nothing like it.

### Rekeying

`kc-server rekey [--tenant <name>] [--rotate-data-keys]` (the `kc_storage::Rekeying` port, with
the server's configuration) goes through every tenant, or the one named, and prints what it did
to each:

1. Wraps the tenant's data keys wrapped by a previous key encryption key with the current one.
2. With `--rotate-data-keys`, adds a data key with the next version, which seals from then on.
3. Seals with the newest data key every stored secret that is in the open (where accepted),
   sealed with an older data key, or sealed in the earlier format: page by page (500 rows per `REPEATABLE READ` transaction, by `ctid`),
   without changing the rows' versions. The columns that hold secrets are listed next to their
   repositories (`repos::secret_columns`); a typed read tells which values are stale.

It runs next to serving instances. When a transaction writes a row of the page rekeying works
on, whichever writes second fails with a retryable `Conflict`: rekeying tries a page up to
three times.
Rows written meanwhile are sealed with the newest data key already, and instances that kept an
older data key unwrapped notice the change in their next transaction. Older data keys stay, as
transactions that began before a rotation may still seal with them; running `rekey` again
reseals what they wrote.

Rotating the key encryption key: add the new key file, configure it as `key` with the old one in
`previous` on every instance, run `kc-server rekey`, then drop the old key. Rotating data keys:
`kc-server rekey --rotate-data-keys`. Encryption for an existing database: configure `key`, then
run `kc-server rekey` to seal the secrets stored before.

Not done yet: deleting data keys nothing is sealed with any more, rekeying on a schedule. Not
sealed yet: settings of custom components (string maps of extensions).

Logins keep secrets apart from their other notes (`AuthenticationSession::secret_notes`): the
seed of a code generator being set up (Keycloak's `totpSecret` note) and the nonce and PKCE
verifier of a login sent to an identity provider. Their other notes hold no secrets.

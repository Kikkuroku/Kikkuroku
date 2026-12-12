---
title: "M13 - WebAuthn, passkeys and recovery codes (kc-crypto, kc-authn, kc-theme)"
sidebar:
  label: "M13 - WebAuthn, passkeys and recovery codes"
  order: 13
---

## Implementation (decision 12)

Keycloak verifies WebAuthn with webauthn4j. The Rust candidate, `webauthn-rs-core` (0.5), links
OpenSSL unconditionally (`openssl`, `openssl-sys`) and parses CBOR and X.509 with its own stack;
the project's crypto is aws-lc-rs and rustls only. The ceremonies are therefore our own code in
`kc_crypto::webauthn`:

| Part | Kikkuroku |
|------|-------------|
| CBOR | strict decoder for the WebAuthn subset: definite lengths, no tags or floats, unique map keys, nesting ≤ 16, ≤ 256 entries per container, no trailing bytes |
| COSE keys | EC2 P-256/P-384/P-521 (`ES256`/`ES384`/`ES512`, DER signatures), OKP Ed25519 (`EdDSA`), RSA (`RS256`, `PS256`); the key type, curve and algorithm must fit together; verification on aws-lc-rs |
| Attestation | `none`; `packed` with self attestation or an `x5c` chain; `fido-u2f`. Certificates are parsed and their signatures checked with `rustls-webpki` (aws-lc-rs backend, already in the tree through rustls) |
| Port | `CeremonyVerifier` (`register`, `authenticate`); `NativeVerifier` is the built-in one. Authenticators and required actions take a `kc_authn::Verifier`; `builtin::built_in_with` and `RequiredActions::built_in_with` wire another implementation |

The verifier is checked against the registration and authentication examples of the WebAuthn
Level 3 specification ("Test Vectors": none, packed self, packed with ES256/ES384/ES512/RS256/
Ed25519 certificates, FIDO U2F; TPM, Android Key, Apple and Ed448 are refused), kept in
`kc-crypto/tests/fixtures/webauthn-test-vectors.json`; flows are tested with the software
authenticator of the `testkit` feature (`SoftwareAuthenticator`, ES256, `none` or `packed` self
attestation), and the `webauthn` fuzz target reads arbitrary bytes as COSE key, attestation
object and authenticator data. Signature verification is cheap compared to Argon2 and runs
inline, not in `spawn_blocking`.

## Mapping

| Keycloak | Kikkuroku |
|----------|-------------|
| `webauthn-authenticator` (`WebAuthnAuthenticator`) | `SecurityKeyForm`: `Page::SecurityKey` with the user's security keys as `allowCredentials`; setup action `webauthn-register` |
| `webauthn-authenticator-passwordless` | `PasskeyForm`: `Page::Passkey`, always discoverable (no `allowCredentials`, so the page is the same for every name an identity-first form took); after an identified user the passkey must be theirs, after a name nobody has no passkey is accepted; setup action `webauthn-register-passwordless` |
| Passkeys on `auth-username-password-form` / `auth-username-form` (`WebAuthnConditionalUIAuthenticator`, realm setting "passkeys enabled") | same: with `CredentialPolicies::passkeys_enabled` the login and username pages carry request options (`Page::Login/Username { passkey }`), the username field gets `autocomplete="username webauthn"` and the forms accept the assertion instead of a username; the password forms are skipped after a passkey, as in Keycloak |
| `webauthn-register`, `webauthn-register-passwordless` (`WebAuthnRegister`, `WebAuthnPasswordlessRegister`) | `RegisterWebAuthn::security_key` / `::passkey`, each under its policy: `credentials.webauthn` and `credentials.passwordless` |
| `auth-recovery-authn-code-form` | `RecoveryCodeForm`, setup action `configure-recovery-codes` |
| `CONFIGURE_RECOVERY_AUTHN_CODES` | `configure-recovery-codes` (`ConfigureRecoveryCodes`) |
| `WEBAUTH_CHALLENGE` authentication note | `webauthn-challenge` session note, set through `Outcome::Challenge { notes }` / `ActionOutcome::Challenge { notes }` |
| `WebAuthnCredentialModel`: credential id, COSE key, AAGUID, counter, transports, attestation statement and format | `WebAuthnCredential`: `credential_id`, `public_key` (the COSE bytes as sent), `aaguid` (`None` for the all-zero AAGUID), `sign_count`, typed `transports`, `backup: BackupState` (single device / not backed up / backed up), `attestation: AttestationFormat`, `passkey`; the attestation statement itself is not kept |
| Credential types `webauthn` / `webauthn-passwordless` | `CredentialKind::WebAuthn` / `CredentialKind::Passkey` (the `passkey` flag) |
| User handle: the user id string | the 16 bytes of the user id (`webauthn::user_handle`); a passkey assertion names its user through it |
| `rpId` from the realm policy, else the request host; `extraOrigins` | `relying_party_id`, else the host of the realm's issuer URL (`LoginRequest::issuer`); origins: the issuer's origin and `extra_origins` |
| `MaliciousCounterValueException` fails the login | `WebAuthnPolicy::sign_count_regression`: `Reject` (default) or `Accept`; both log the regression. Counters that stay at zero on both sides mean "no counter" |
| `avoidSameAuthenticatorRegister` | same (`excludeCredentials` with all of the user's WebAuthn credentials) |
| Registration does not look at other users' credentials (`excludeCredentials` lists the user's own) | refused, as WebAuthn section 7.1 recommends: credential ids are unique within a realm. Storage enforces it (`CredentialRepository`: `Duplicate` on create or update, `find_webauthn` looks a security key or passkey up by its id; PostgreSQL keeps the id in the `webauthn_id` column under a unique index), and registration answers `webauthn-error-api-invalid-state` |
| `acceptableAaguids` | `acceptable_aaguids` together with `attestation_roots` (admin API `attestationRoots`, each root the base64 of its DER; not in Keycloak). An AAGUID is the authenticator's own word unless a certificate vouches for it, so a policy that names acceptable models registers only an authenticator of one of them whose `packed` attestation certificate chains to a configured root, valid at that time. `none`, `packed` self attestation, `fido-u2f` (no AAGUID) and chains that reach no configured root are refused with `webauthn-error-authenticator-not-allowed`; a certificate whose `id-fido-gen-ce-aaguid` extension names another model fails the registration. Saving a policy with acceptable models and no roots, or with roots that are not certificates, is a validation error. A policy stored that way (before 0.1.1, or imported from Keycloak, which has no roots) registers nothing and logs why until roots are added. Policies without acceptable models take any statement, as before. There is no advisory mode |
| `userVerificationRequirement`, `residentKey`, `authenticatorAttachment`, `attestationConveyancePreference`, `createTimeout`, `signatureAlgorithms` | sent in the options; `Required` user verification is also checked in the authenticator data; the algorithm of a new credential must be in the policy (an empty list means ES256 and RS256) |
| `ConditionalCredentialAuthenticator` checks the credential types *used* in the flow (`AUTHN_CREDENTIALS` note) | same, from `FlowProgress::verified`, filled by `Outcome::Verified { kind }`. M7 looked at the credentials the user *has*, which let users who own a passkey skip the second factor after a password login |
| Recovery codes: 12 codes of 12 characters from 34 symbols, SHA-512, entered in order ("code #N") | 12 codes of 136 random bits, base32 in seven dash-separated groups of four; stored as SHA-256 PHC hashes (`hash_secret`: from 112 bits on a plain hash is enough, OWASP ASVS 6.5.2; codes of 80 bits made before stay valid until used); any unused code works once; case, dashes and spaces do not matter |
| The configuration page posts the generated codes back | only the hashes stay in the session; a page shown again (reload, missing confirmation) has new codes, so codes are never shown twice |
| Using the last code removes the credential and adds the required action | same |
| `warning_threshold` of `CONFIGURE_RECOVERY_AUTHN_CODES` (default 4): the account console warns below it and shows the codes used of the total | the same configuration key of `configure-recovery-codes` (default 4, `DEFAULT_WARNING_THRESHOLD`); the account API's credential list gives `{"recoveryCodes": {"remaining", "runningLow"}}`. An unset or non-numeric value means the default: the admin API does not validate required action configurations. The total is not kept, only the unused codes |
| Account console: security keys and passkeys under "Signing in", with their labels and dates | the account API's credential list (M12): kinds `web_authn` and `passkey`, each credential with `{"authenticator": {"aaguid"?, "transports", "backup"}}`; renaming and removing as for any credential |
| `webauthn-error.ftl` error page | messages on the page that asked: `webauthn-error-auth-verification`, `webauthn-error-api-get` (browser error or cancel), `webauthn-error-register-verification`, `webauthn-error-api-invalid-state`, `webauthn-error-registration-not-allowed` |

## Verification

- Client data: `type` of the ceremony, the stored challenge, an allowed origin; `crossOrigin:
  true` is refused (no ceremonies in foreign frames, so `topOrigin` never applies).
- Authenticator data: the SHA-256 of the relying party id, user presence always, user
  verification when the policy requires it, backed up only together with backup eligible, no
  trailing bytes, credential ids of at most 1023 bytes. Extensions are not requested and are
  ignored.
- Assertions: the credential must be one of the user's credentials of the step's kind; backup
  eligibility must not change since registration (the backup state may).
- Unknown credentials, unknown user handles, locked-out users and failed checks get the same
  message; disabled users are told so only after their passkey verified (as with passwords).
  Failed passkeys count as first-factor failures of the named user, failed security keys and
  recovery codes as second-factor failures; a passkey sign-in resets the failures like a
  password does.

## Pages

- One static script, `kc-theme/static/webauthn.js`, inlined into the security key, passkey,
  registration and passkey-autofill pages and allowed, like every inline script of the theme,
  by the response's CSP nonce (see [m7-browser-login.md](m7-browser-login.md)). Every other
  page stays script-free.
- Options travel as JSON in an HTML-escaped `data-options` attribute; the script fills hidden
  fields (`clientDataJSON`, `attestationObject`, `authenticatorData`, `signature`,
  `credentialId`, `userHandle`, `transports`, `error`) with Keycloak's names and posts the
  form. Without JavaScript the pages say that security keys and passkeys need it.
- Registration pages ask for an optional label (`authenticatorLabel`) in the form instead of a
  JavaScript prompt.
- Texts in English and Polish.

## Not ported yet

- Attestation trust beyond the roots a policy lists: no FIDO metadata service, no revocation
  check of attestation certificates. Without acceptable models certificate chains are checked
  for the statement signature only. TPM, Android Key, Android SafetyNet and Apple attestations
  are refused.
- Server-side checks of resident keys (`credProps`), extensions in general.
- A modal "sign in with a passkey" button on the login page (the autofill and the
  `webauthn-authenticator-passwordless` step cover it).

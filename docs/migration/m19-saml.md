---
title: "M19 - SAML 2.0"
sidebar:
  label: "M19 - SAML 2.0"
  order: 19
---

The realm is a SAML 2.0 identity provider for service providers (SAML clients), and a service
provider of the SAML identity providers it brokers to. Both sides use Web Browser SSO and
single logout over the HTTP-Redirect and HTTP-POST bindings, on an XML security layer of its
own.

| Crate | Part |
|-------|------|
| `kc-xmlsec` | strict XML parsing, exclusive canonicalization, enveloped signatures, element encryption |
| `kc-saml` | protocol messages, bindings, metadata, name IDs and attributes |
| `kc-model` | `SamlSettings` of clients, SAML mappers, `SamlProviderConfig` of identity providers, the `SamlAuthnRequest` of a login |
| `kc-login` | logins and logouts of SAML messages (`authorize_saml`, `authorize_unsolicited`, `log_out_saml`, `saml_provider_logout`) |
| `kc-broker` | `SamlConnector` |
| `kc-server` | the endpoints below |

| Endpoint | Keycloak | For |
|----------|----------|-----|
| `GET`, `POST /realms/{realm}/protocol/saml` | the same | authentication and logout requests of service providers, and their logout responses |
| `GET /realms/{realm}/protocol/saml/descriptor` | the same | the realm's identity provider metadata |
| `GET /realms/{realm}/protocol/saml/clients/{name}` | the same | IdP-initiated SSO for the provider of that name |
| `GET`, `POST /realms/{realm}/broker/{alias}/endpoint` | the same | responses, logout requests and logout responses of SAML identity providers |
| `GET /realms/{realm}/broker/{alias}/endpoint/descriptor` | the same | the realm's service provider metadata for one identity provider |
| `POST /admin/v1/…/realms/{realm}/clients/saml-metadata` | `client-description-converter` | service provider metadata, answered as a client to create |

**Not ported**, on either side: the artifact binding; SOAP (back-channel single logout, ECP);
SHA-1 and DSA signatures; AES-CBC, 3DES and RSA PKCS #1 v1.5 encryption; encrypted name IDs;
unsolicited responses to the broker; signed or cached metadata and metadata URLs fetched again;
attribute consuming services. The sections below list their own differences.

**Not done yet:** realm documents carrying the identifier secret of persistent name IDs;
uniqueness of IdP-initiated SSO names in documents.

### Interoperability

`crates/kc-server/tests/integration/saml_interop.rs` runs SimpleSAMLphp 1.19
(`kenchan0130/simplesamlphp`, pinned) as the reference implementation, in a container per test.
The test plays the browser between the two, following redirects and posted forms with each
side's cookies, so the container never reaches the server:

- **The realm as service provider.** SimpleSAMLphp's identity provider answers a signed
  HTTP-Redirect authentication request with a signed assertion posted back. The user is
  identified by the `uid` attribute (its name IDs are transient), and `email`, `givenName` and
  `sn` fill the new account's profile. An answer signed by another key than the configured
  certificate is refused.
- **The realm as identity provider.** SimpleSAMLphp's service provider signs its
  authentication and logout requests, and the client requires its certificate. The realm's
  signed response carries the e-mail address as `mail` to the service provider's
  assertion consumer. A logout started there ends the realm's session (the next login asks for
  the password again) and is answered at its logout endpoint.

SimpleSAMLphp's certificate expired in 2020; both sides take it. A configured certificate only
carries the key the realm trusts: its validity period is not checked, as in Keycloak.

## XML security (`kc-xmlsec`)

| Keycloak | Kikkuroku |
|----------|-------------|
| JAXP DOM (`DocumentUtil`, `disallow-doctype-decl`, no external entities) and StAX (`StaxParserUtil`) | `kc_xmlsec::parse` on `quick-xml`: one strict parser into an immutable tree |
| Apache Santuario canonicalization (`http://www.w3.org/2001/10/xml-exc-c14n#`) | `kc_xmlsec::canonicalize`: exclusive canonicalization without comments |

Decision 13: an own strict subset on `quick-xml` (and, for signatures, `aws-lc-rs`) in place
of bindings to libxml2/xmlsec1, fuzzed (the `xml`, `saml_binding` and `saml_metadata` targets,
see [testing](../testing.md#fuzzing)).

### Parsing

- **Accepted:** XML 1.0 in UTF-8 (a leading byte order mark is skipped); an XML declaration
  only first, naming version `1.0` and, when it names one, the encoding `UTF-8`.
- **Refused as forbidden:** document type declarations (so no internal subset, no entity
  declarations and no attribute defaults), entity references besides `&lt;`, `&gt;`, `&amp;`,
  `&apos;` and `&quot;`, processing instructions, other XML versions and encodings.
  Keycloak refuses document type declarations and external entities too, through JAXP
  features.
- **Refused as malformed:** anything not well-formed, characters outside XML's `Char` (also
  through character references), names that are not qualified names, text outside the
  document element, a second document element.
- **Namespaces:** every prefix must be declared; `xmlns` cannot be bound, `xml` only to its own
  namespace, nothing to the `xml` or `xmlns` namespaces, and prefixes cannot be undeclared
  (`xmlns:p=""`, not allowed in Namespaces in XML 1.0). Two attributes with one expanded name
  are refused.
- **Limits** (`Limits`, defaults): 1 MiB, 64 levels of nesting, 10 000 elements, 64
  attributes and namespace declarations per element, 32 namespace prefixes in scope at an
  element. Every element that declares a namespace keeps its scope, so the last limit bounds
  the memory a document of many small elements takes; an element that only repeats inherited
  declarations shares its parent's scope. Keycloak bounds nothing besides the JAXP
  secure-processing defaults.
- **The tree:** elements carry their name with its resolved namespace, every namespace in scope
  (inherited ones shared), their attributes besides namespace declarations (values normalized
  as XML 1.0 section 3.3.3 asks) and their children. Text is kept with references resolved and
  line ends normalized; adjacent text, references and CDATA sections are one text node.
  Comments, the XML declaration and whitespace outside the document element are dropped.

### Canonicalization

- Exclusive XML Canonicalization 1.0 without comments of an element and its descendants, the
  form SAML signatures use. Namespace declarations are rendered where a prefix is visibly used
  (by the element or its attributes) and not already rendered by an output ancestor with the
  same namespace; `xmlns=""` where an output ancestor rendered a default namespace the element
  is out of. The `InclusiveNamespaces` `PrefixList` prefixes are rendered wherever they are in
  scope (the empty prefix stands for `#default`).
- Attributes are sorted by namespace, then local name; values escape `&`, `<`, `"`, tab, line
  feed and carriage return, text escapes `&`, `<`, `>` and carriage returns; empty elements are
  written with start and end tags. `xml:` attributes are not inherited, as exclusive
  canonicalization asks.
- Inclusive canonicalization (`http://www.w3.org/TR/2001/REC-xml-c14n-20010315`) and
  canonicalization with comments are not ported: SAML profiles use the exclusive form.

### Signatures

| Keycloak | Kikkuroku |
|----------|-------------|
| `XMLSignatureUtil.sign` / `validateSingleNode` (Santuario `XMLSignature`) | `kc_xmlsec::sign_enveloped` / `verify_enveloped` → `Verified` |
| algorithm URIs as strings (`SignatureAlgorithm`) | `SignatureMethod`, `DigestMethod` enums with `uri()` and `parse()` |

- **Profile:** enveloped signatures only, as SAML uses them: the `ds:Signature` is a child of
  the element it signs, with one `ds:Reference` to that element's `ID` through exactly the
  enveloped-signature transform and exclusive canonicalization (an `InclusiveNamespaces`
  `PrefixList` allowed), and exclusive canonicalization of `ds:SignedInfo`. A `ds:Signature`
  holds `ds:SignedInfo`, `ds:SignatureValue` and at most a `ds:KeyInfo`, nothing else
  (no `ds:Object`).
- **Algorithms:** RSA PKCS #1 v1.5 and RSA-PSS (RFC 6931 `sha*-rsa-MGF1`), ECDSA and Ed25519
  (RFC 9231) with SHA-256, SHA-384 or SHA-512; digests SHA-256, SHA-384 and SHA-512. SHA-1
  (`rsa-sha1`, `dsa-sha1`, `xmldsig#sha1`), HMAC and inclusive canonicalization are refused
  (`UnsupportedAlgorithm`). Keycloak still verifies SHA-1 signatures. Signatures are written
  with the method of the realm key's algorithm and the digest of its hash size.
- **Signature wrapping:** verification is bound to the element the caller consumes and
  returns it as `Verified`: the signature must be that element's own child, its reference must
  name that element's `ID`, the `ID` must be unique among the document's elements, and the
  element must belong to the document verified. A signed element moved elsewhere, a copied
  signature, or an evil element sharing the `ID` fail; Santuario resolves the reference by ID
  and leaves the binding to the caller. The broker's response checks are tested against the
  attacks XSW1 to XSW8 of "On Breaking SAML" (Somorovsky et al., 2012) on responses with a
  signed response or a signed assertion, under every `ProviderSignatures` setting
  (`kc-saml/tests/integration/wrapping.rs`): each is refused for its signature or for carrying
  more than one assertion.
- **Keys:** only the keys the caller trusts (certificates and keys from metadata); a
  `ds:KeyInfo` in the message is ignored for trust. Signing can add the signing certificate as
  `ds:X509Certificate`.
- **Placement:** SAML wants the signature right after `Issuer`; `Placement::AfterFirst`
  inserts it after the first child element when it has that name, else first.
- **Wire form:** a signed element is written in its canonical form, which parses back to the
  same tree, so its signature verifies again.
- Interoperability is checked against a response Keycloak signed with Santuario (RSA-SHA256).

### Encryption

| Keycloak | Kikkuroku |
|----------|-------------|
| `XMLEncryptionUtil.encryptElement` / `decryptElementInDocument` (Santuario `XMLCipher`) | `kc_xmlsec::encrypt_element` / `decrypt_element` |
| `DecryptionKeyLocator` (realm keys with use `enc`) | the caller's `kc_crypto::DecryptionKey`s: the realm's RSA-OAEP keys (`KeyRing::decryption`), or RSA keys given as PKCS #8 |

- **Algorithms:** data is encrypted with AES-GCM (`xmlenc11#aes128-gcm`, `aes192-gcm`,
  `aes256-gcm`; `DataEncryption`, default AES-256-GCM as in Keycloak), the data key with
  RSA-OAEP (`xmlenc#rsa-oaep-mgf1p`, or `xmlenc11#rsa-oaep` with `ds:DigestMethod` and
  `xenc11:MGF`). AES-CBC (open to padding-oracle attacks on XML encryption), 3DES and RSA
  PKCS #1 v1.5 are refused (`UnsupportedAlgorithm`); Keycloak still decrypts them.
- **RSA-OAEP hashes:** the digest and the mask function must use the same hash (SHA-1, SHA-256,
  SHA-384 or SHA-512; SHA-1 when not named); combinations such as `rsa-oaep-mgf1p` with a
  SHA-256 digest are refused. Keys are encrypted with `xmlenc11#rsa-oaep`, SHA-256 and MGF1
  with SHA-256, Keycloak's default.
- **Encrypting:** `encrypt_element` gives an `xenc:EncryptedData` of type Element with the
  encrypted key in its `ds:KeyInfo`, for an RSA certificate; the caller wraps it (SAML's
  `EncryptedAssertion`). The plaintext is the element's canonical form with every namespace in
  scope declared on it, so prefixes used in values (`xsi:type="xs:string"`) stay bound when
  it is decrypted alone.
- **Decrypting:** `decrypt_element` takes the wrapper (`EncryptedAssertion`, `EncryptedID`,
  `EncryptedAttribute`) with exactly one `xenc:EncryptedData`; the key may be in its
  `ds:KeyInfo` or an `xenc:EncryptedKey` beside it, as SAML allows. At most four encrypted
  keys are taken (`MAX_ENCRYPTED_KEYS`; more are refused as `TooLarge` before any is tried,
  as each costs an RSA private-key operation per given key, and one per recipient is the
  norm; Keycloak has no such limit). Every encrypted key is
  tried with every given key; the plaintext is parsed with the same strict parser and limits.
  `CipherReference`, OAEP parameters (`OAEPparams`) and encrypted content (type Content) are
  refused. Every failure to decrypt gives the same `Decryption` error, so failures tell
  nothing about which step failed.
- **Users:** responses to service providers encrypt assertions as the client's
  `AssertionEncryption` says; the broker decrypts assertions of identity providers with the
  realm's encryption keys.

## Bindings

`kc_saml::Received` takes messages of the HTTP-Redirect binding from the raw query string
(`from_redirect`) and of the HTTP-POST binding from the form fields (`from_post`); SOAP and the
artifact binding are not supported.

| Keycloak (`SAMLRequestParser`, `SamlProtocolUtils.verifyRedirectSignature`) | Kikkuroku |
|----------|-------------|
| Redirect messages inflated to at most 128 KiB (`DeflateUtil`) | inflated to at most the parse limit the caller passes (`Limits::max_bytes`), then parsed strictly |
| messages parsed on the request thread | decoded, inflated and parsed on the blocking pool (`routes::saml_message::received` for both endpoints, the broker connector for the posted response), as up to 1 MiB of XML is CPU work; signature verification and decryption of a provider's response still run on the async worker |
| `SigAlg` any of Keycloak's signature algorithms, SHA-1 and DSA included | one of the `SignatureMethod`s (RSA, RSA-PSS, ECDSA with SHA-2, Ed25519); others are `Unsupported` |
| POST signatures checked against the document | the enveloped signature of the document element, by `verify_enveloped` (signature-wrapping defences) |

As in Keycloak, the signed octets of a Redirect query are its parameters as sent (SAML
Bindings 3.4.4.1), in the order message, `RelayState`, `SigAlg`, whatever order they came in.

Messages with one of `SAMLRequest` and `SAMLResponse` exactly, each parameter at most once;
`SigAlg` and `Signature` together or not at all. A signature in the XML of a Redirect message is
not checked: the binding signs the query. The `saml_binding` fuzz harness reads arbitrary input
both ways and checks that nothing verifies with a key it never signed with, is taken as a
response of a provider signing with it, or passes as that provider's logout request; the
`saml_metadata` harness feeds the service provider metadata import.

## Realm keys

Metadata and signatures name the realm's signing keys by X.509 certificates: every generated
asymmetric realm key carries a self-signed one (`RealmKey::certificate`, `CN=<kid>`), see
[M3](m3-crypto.md#realm-key-certificates-m19). Identity providers encrypt assertions for the
realm's RSA-OAEP keys, see [M3](m3-crypto.md#realm-encryption-keys-m19).

## The realm as identity provider

### SAML clients

| Keycloak | Kikkuroku |
|----------|-------------|
| client `protocol: saml` with `saml*` attributes (`SamlClient`, `SamlConfigAttributes`) | `ClientProtocol::Saml(SamlSettings)`; admin API `saml` |
| `saml_assertion_consumer_url_post` / `_redirect`, `saml_single_logout_service_url_post` / `_redirect` | `assertion_consumers` / `logout`: `SamlEndpoints { post, redirect }` |
| `saml_name_id_format` + `saml_force_name_id_format` | `NameIdPolicy::{Requested { default }, Forced { format }}` with `NameIdFormat::{Unspecified, EmailAddress, Persistent, Transient}` |
| `saml.server.signature` + `saml.assertion.signature` | `SignedParts::{Response, Assertions, ResponseAndAssertions}` |
| `saml.signature.algorithm` | `signature_algorithm: Option<SignatureAlgorithm>` (the realm's when absent) |
| `saml.client.signature` + `saml.signing.certificate` | `RequestSigning::{Optional, Required { certificates }}` |
| `saml.encrypt` + `saml.encryption.certificate`, `.algorithm` | `AssertionEncryption::{Disabled, Enabled { certificate, method }}`, `AssertionCipher` (AES-GCM) |
| `saml.force.post.binding` | `ResponseBinding::{Post, Requested}` |
| `saml.authnstatement`, `saml.onetimeuse.condition` | `authn_statement`, `one_time_use` |
| `saml_idp_initiated_sso_url_name`, `_relay_state` | `IdpInitiatedSso::{Disabled, Enabled { name, relay_state }}` |
| `saml.assertion.lifespan` | `assertion_lifespan` |

- The client's `client_id` is the service provider's entity ID, as in Keycloak.
- **Validation:** a service provider needs at least one assertion consumer endpoint and
  authenticates as no client (`ClientAuthentication::None`); Keycloak accepts providers
  without endpoints and takes the ACS URL of requests against the valid redirect URIs.
- **Signing:** something is always signed, the response by default; Keycloak lets both
  switches be off. Requests need a signature only with `RequestSigning::Required`, which
  carries the provider's certificates; Keycloak requires client signatures by default, with
  the certificate a separate attribute.
- **Certificates** are kept as the standard base64 of their DER (`X509Certificate`); the admin
  API parses them on write (`saml.requests.certificates[i]`, `saml.encryption.certificate`,
  which must hold an RSA key). Keycloak's private keys of service providers
  (`saml.signing.private.key`, `saml.encryption.private.key`) are not kept: they are the
  provider's own keys.
- **Not ported:** the artifact binding (`saml.artifact.binding`, artifact resolution),
  SOAP single logout and ECP (`saml.allow.ecp.flow`), canonicalization choice (always
  exclusive), the `KeyInfo` key name transformer and `Extensions` with `KeyInfo`, and
  metadata descriptor URLs (`saml.useMetadataDescriptorUrl`; metadata is imported once, see
  below).
- **Storage:** the settings are part of the client's protocol column; documents (export and
  import) carry `saml` in place of `oidc`.
- The OpenID Connect endpoints refuse SAML clients, which have no OpenID Connect settings
  (`oidc()` is none): the authorization endpoint as unknown clients, the token endpoint as
  clients without the grant type.

### SAML mappers

| Keycloak | Kikkuroku |
|----------|-------------|
| `saml-user-property-mapper`, `saml-user-attribute-mapper` | `SamlValue::User { field }` (admin API `user_property`, `user_attribute`) |
| `saml-role-list-mapper` (`single`) | `SamlValue::Roles`, `AttributeValues::{OneAttribute, AttributePerValue}` |
| `saml-group-membership-mapper` (`full.path`, `single`) | `SamlValue::Groups { full_path }` |
| `saml-hardcode-attribute-mapper` | `SamlValue::Hardcoded { value }` |
| `saml-user-session-note-mapper` | `SamlValue::SessionNote { note }` |
| `saml-organization-membership-mapper` | `SamlValue::Organizations` (aliases) |
| `attribute.name`, `friendly.name`, `attribute.nameformat` | `SamlAttribute { name, friendly_name, name_format: AttributeNameFormat::{Basic, Uri, Unspecified} }` |
| `saml-hardcode-role-mapper`, `saml-role-name-mapper` | the protocol-independent `hardcoded_role` and `role_rename` mappers with the `saml_assertion` target |

- A SAML attribute is `Mapping::SamlAttribute(SamlAttributeMapping { value, attribute })` with
  the new target `TokenTarget::SamlAssertion`; it lives where claim mappers live (clients and
  client scopes), so the realm's default client scopes can carry SAML attributes too.
- **Targets:** SAML attributes target `saml_assertion` alone (the default when `targets` is
  unset), claims every other target, role mappers any (`Mapping::fits`); the admin API refuses
  other combinations at `targets`. Keycloak keeps mappers of each protocol apart by the
  `protocol` member of mappers and client scopes.
- Claims ignore SAML attributes; the subject loads the groups and organizations SAML attributes
  read (`MapperRegistry::needs`).
- Role lists name realm and client roles by their names alone, as Keycloak's role list does.
- **Not ported:** the JavaScript mapper and the audience mappers (assertions name their
  service provider as audience).

### Identity provider metadata

`GET /realms/{realm}/protocol/saml/descriptor` (`kc-saml`, `IdentityProvider::descriptor`)
serves `application/samlmetadata+xml; charset=utf-8`: an `md:EntityDescriptor` with one
`md:IDPSSODescriptor`.

| Keycloak (`SamlService.getDescriptor`, `IDPMetadataDescriptor`) | Kikkuroku |
|----------|-------------|
| `entityID`: the realm URL | the realm's issuer, as in OpenID Connect discovery |
| `KeyDescriptor use="signing"` of RS256 keys, active then passive, with `ds:KeyName` and the certificate | the same for every asymmetric key with a certificate, any algorithm |
| SSO and SLO over HTTP-POST, HTTP-Redirect, SOAP and artifact; artifact resolution service | SSO and SLO over HTTP-POST and HTTP-Redirect, all at `/protocol/saml` |
| `WantAuthnRequestsSigned="true"` whatever the clients require | left out (false): whether requests must be signed is a setting of each provider (`RequestSigning`) |
| NameID formats persistent, transient, unspecified, email | the same four |
| signed when the realm sets `saml.signature.algorithm`; `cacheDuration` from `saml.descriptor.cache.seconds` | unsigned, no `cacheDuration`: served over HTTPS |
| `application/xml` | `application/samlmetadata+xml` |

`kc-xmlsec` writes documents with `ElementBuilder` (names from vocabulary constants, each
element's prefix declared where its namespace changes) and `serialize`, the exclusive
canonical form with the namespaces in scope declared at the top. `key_info` builds
`ds:KeyInfo` with `ds:KeyName` and `ds:X509Data`.

### Service provider metadata import

`POST /admin/v1/…/realms/{realm}/clients/saml-metadata` takes a provider's metadata
(`application/samlmetadata+xml`, `application/xml` or `text/xml`) and answers the client it
describes, unstored, ready for `POST …/clients`; `clientScopes` is unset, so creating it gives
the realm's default scopes. `kc_saml::ServiceProvider::from_metadata` reads it (Keycloak:
`POST client-description-converter`, `EntityDescriptorDescriptionConverter`).

| Metadata | Keycloak | Kikkuroku |
|----------|----------|-------------|
| `EntitiesDescriptor` | exactly one entity | the same |
| `AssertionConsumerService` | the first of each binding (POST, Redirect, artifact; SOAP and PAOS as redirect URIs) | the default one of HTTP-POST and of HTTP-Redirect (`isDefault`, SAML Metadata 2.0 section 2.2.3); others ignored, none of the two refused |
| `SingleLogoutService` | the first of each binding (POST, Redirect, SOAP) | the first of HTTP-POST and of HTTP-Redirect; `ResponseLocation` ignored, as in Keycloak |
| `NameIDFormat` | the first known one | the first supported one, as the requested default |
| `WantAssertionsSigned` | assertion signatures on | `SignedParts::ResponseAndAssertions` |
| `KeyDescriptor use="signing"` | client signatures required with that certificate | the certificates of signing keys (`use` absent or `signing`) are required for requests when `AuthnRequestsSigned` is true; otherwise requests may be unsigned |
| `KeyDescriptor use="encryption"` | encryption on with that certificate | encryption on for the first such key, refused unless RSA; the first AES-GCM `EncryptionMethod`, else AES-256-GCM |
| `KeyDescriptor` without `use` | ignored | a signing key |
| `AttributeConsumingService` | a user attribute mapper per requested attribute, without a user attribute | not imported: which user data fills an attribute is the realm's choice |
| `mdui:UIInfo` logo and privacy statement | client attributes | not imported |

Refusals (400): metadata of more or less than one entity, no entity ID or one that is not a
client ID, no SAML 2.0 `SPSSODescriptor`, endpoint locations that are not URLs, certificates
that do not parse, keys given other than as X.509 certificates, signed requests without
signing keys, a non-RSA encryption key, and no assertion consumer over HTTP-POST or
HTTP-Redirect.

### Authentication requests

`kc_saml::AuthnRequest::read` reads the request a binding carried without trusting it (the
server finds the client by its `Issuer`); `validate` checks it against the provider's settings
and gives the `SamlAuthnRequest` the login answers (`kc-model`). Refusals are `SamlError`s
(`Malformed`, `Unsupported`, `Signature`), shown to the user rather than sent to the provider,
as Keycloak does for these.

| Keycloak (`SamlService.loginRequest`) | Kikkuroku |
|----------|-------------|
| signature checked when the client requires signed requests | the same, with the provider's certificates; a signed request of a provider that does not require signatures is not checked |
| `Destination` checked when present; required when the client requires signatures | checked when present; required when the request is signed (SAML Bindings 3.4.5.2, 3.5.5.2) |
| `AssertionConsumerServiceURL` checked against the valid redirect URIs (wildcards); else the client's URL of the binding, then its management URL | must be one of the provider's assertion consumers; else the provider's of the response binding, then its other one |
| `AssertionConsumerServiceIndex` ignored | ignored |
| `ProtocolBinding` artifact or anything else taken as Redirect | HTTP-POST or HTTP-Redirect; others refused as `Unsupported` |
| forced POST binding | `ResponseBinding::Post`; `Requested` takes binding and consumer as one registered pair: the named consumer must be registered for the requested binding (else the request is refused), a consumer named alone gives its own binding, and a binding asked for without a consumer registered for it falls back to POST with the POST consumer, so an assertion never goes by HTTP-Redirect to a consumer registered for HTTP-POST |
| `NameIDPolicy` format unsupported: error page; forced format wins | the same; the unspecified format means the provider's default; `AllowCreate` ignored |
| `Subject`'s `NameID` as login hint | the same (`login_hint`) |
| `ForceAuthn`, `IsPassive` | carried as `force_authn`, `is_passive` for the login |
| `RequestedAuthnContext` class references mapped to levels (step-up feature) | comparison and class references carried as `RequestedAuthnContext` for the login; declaration references refused as `Unsupported` |
| Version, `ID`, `IssueInstant` checked by the parser | the same; only SAML 2.0 |

### Logins of SAML requests

An authentication session holds its client's request as an `AuthorizationRequest`: what the
login asks of the user (`prompt`, `max_age`, `login_hint`, `acr`, `ui_locales`, `idp_hint`,
`action`, `id_token_subject`) and, in `protocol`, what the answer needs:
`ProtocolRequest::OpenIdConnect(OidcRequest)` (redirect URI, scope, state, nonce, PKCE,
response mode, DPoP key, JARM) or `ProtocolRequest::Saml(SamlAuthnRequest)`. Keycloak keeps
both in the authentication session's client notes, keyed by protocol. The login reads the
OpenID Connect part only where the OpenID Connect answer needs it (`oidc()`, `scope()`);
`return_url()` is the redirect URI or the assertion consumer. Refusals during a login of a SAML
request are SAML failure responses (see Web Browser SSO).

### Web Browser SSO

`GET` (HTTP-Redirect) and `POST` (HTTP-POST) `/realms/{realm}/protocol/saml` take
authentication requests (Keycloak: `SamlService` at the same path). The server reads the
binding (`Received`), `kc_login::LoginService::authorize_saml` reads and validates the request
against the provider whose entity ID is its `Issuer` (an enabled SAML client) and starts the
same login as OpenID Connect requests:

| SAML request | the login |
|--------------|-----------|
| `ForceAuthn` | `prompt=login`: the user authenticates again |
| `IsPassive` | `prompt=none`: the single sign-on session or nothing |
| `Subject`'s `NameID` | the login hint |
| `RequestedAuthnContext`, `exact` or `minimum` | its class references as essential `acr` values: the login reaches the level of one of them or fails |
| `RequestedAuthnContext`, `better` or `maximum` | its class references as voluntary `acr` values |

Once the user is signed in, the user session and the provider's client session (at the
assertion consumer, with the default client scopes) are created as for OpenID Connect
(`kc_oidc::authorize::sign_in`), and the response goes back by the request's binding: a form
posting `SAMLResponse` and `RelayState`, or a redirect. The assertion names the user in the
format the request validated to, carries the attributes of the SAML mappers of the client and
its default scopes (`SamlAssertion` target; role mappers of that target adjust the roles first), the reached
`acr` as `AuthnContextClassRef`, and is signed with the realm's key of the provider's algorithm
(the realm's default without one), its certificate in `KeyInfo`.

Refusals before the provider is known and trusted (unreadable messages, unknown or disabled
providers, failed validation) show the error page. Refusals during the login answer the
provider: `Responder` with `NoPassive` (a passive request needing the user),
`NoAuthnContext` (an unreachable context), `InvalidNameIDPolicy` (a user the format cannot
name, e.g. without an e-mail address), else `RequestDenied`.

**Known limit:** the browser's cookies are `SameSite=Lax`; a cross-site HTTP-POST request does
not carry the single sign-on cookie, so such requests sign the user in again. HTTP-Redirect
requests, top-level `GET`s, carry it. Keycloak sets `SameSite=None`.

### IdP-initiated SSO

`GET /realms/{realm}/protocol/saml/clients/{name}` signs the user in for the enabled provider
whose `IdpInitiatedSso::Enabled { name, relay_state }` has that name (Keycloak: the same path
and the client attribute `saml_idp_initiated_sso_url_name`). `kc_saml::unsolicited` gives the
login's request: no request `ID`, so neither the response nor the subject confirmation names
one; the HTTP-POST assertion consumer by HTTP-POST, else the HTTP-Redirect one; the query's
`RelayState`, else the provider's; the provider's default or forced name ID format.

Clients are found by `ClientQuery::idp_initiated` (storage contract; PostgreSQL reads the name
from the client settings JSON). The admin API refuses a name another client of the realm has
(`saml.idpInitiated.name`, `duplicate`); Keycloak takes the first client it finds. Documents
are not checked for that yet.

### Name IDs

`kc_saml::Subject::name_id(format)` names the user of a response.

| Format | Keycloak (`SamlProtocol.getNameId`) | Kikkuroku |
|--------|----------|-------------|
| unspecified | the username | the same |
| e-mail address | the e-mail address, `null` without one | the e-mail address; refused (`Unsupported`) without one |
| transient | `G-` and a random UUID | a fresh random value the server passes in |
| persistent | the user attribute `saml.persistent.name.id.for.<client>` (or `.*`), else `G-` and a random UUID stored there | `persistent_name_id`: HMAC-SHA-256 under the realm's identifier secret of the user id and the provider's entity ID, base64url; nothing is stored |

The persistent name ID is pairwise: the same in every response to a provider, unrelated
across providers to anyone without the secret, and independent of the realm's rotating keys.
`Realm::identifier_secret` is created with the realm (`kc_core::create_realm`, 32 random
bytes); a realm brought with one keeps it. Keycloak's persistent IDs are user attributes, so
they travel with exports of users. **Not done yet:** realm documents do not carry the
identifier secret, so a realm moved to another installation names its users anew.

### Responses

`kc_saml::Response::send` builds a response (`ID`, `Version`, `IssueInstant`, `Destination`,
`InResponseTo` unless no request asked, `Issuer`, `Status`) with an optional
`kc_saml::Assertion`, protects it as the provider's settings say (`Protection`) and delivers it
by its binding (`Outgoing::Post { action, fields }` for the form the server renders,
`Outgoing::Redirect { location }`). The parts, in schema order:

- **Assertion:** `Issuer`, its signature, `Subject` (`NameID` with its format; a bearer
  `SubjectConfirmation` whose data names the request, the recipient and when it expires),
  `Conditions` (`NotBefore` the issue instant, `NotOnOrAfter` after the assertion lifespan,
  the provider as `Audience`, `OneTimeUse` when the provider wants it), `AuthnStatement`
  (`AuthnInstant`, the user session as `SessionIndex`, `SessionNotOnOrAfter`, the context
  class reached, by default the unspecified one) unless the provider turns it off, and
  `AttributeStatement` when mappers give values.
- **Protection:** the assertion is signed (after its `Issuer`), then encrypted for the
  provider into `EncryptedAssertion`; the response is signed enveloped over HTTP-POST and in
  the query over HTTP-Redirect, where the XML carries no response signature. Signatures carry
  the key's certificate in `KeyInfo`.
- **Failures:** `Status::Failure { code, detail, message }`: a top-level code (`Requester`,
  `Responder`, `VersionMismatch`), a second-level one (`AuthnFailed`, `NoPassive`,
  `NoAuthnContext`, ...) and a `StatusMessage`; no assertion.

`kc_saml::mapped_attributes` evaluates SAML mappers against the `TokenSubject` the OpenID
Connect side loads (`kc-oidc`): user fields and attributes, role names (each once), groups by
path or name, hardcoded values, session notes, organization aliases; one attribute with every
value or one per value; mappers without values add no attribute.

| Keycloak (`SAML2LoginResponseBuilder`, `BaseWriter`) | Kikkuroku |
|----------|-------------|
| `AttributeValue`s typed `xsi:type="xs:string"`, `xs` and `xsi` declared on each | untyped (`anyType`, SAML Core 2.7.3.1.1): no QName in content for exclusive canonicalization to lose |
| `KeyInfo` with a `KeyName` from a configurable transformer (the kid by default) | `KeyInfo` with the certificate, no `KeyName` |
| encryption key transport and data algorithms configurable | AES-GCM with RSA-OAEP (SHA-256) only (`kc-xmlsec`) |

### Single logout messages

`kc_saml::LogoutRequest::read` reads a provider's logout request (SAML Core 3.7.1): `ID`,
`IssueInstant`, `Issuer`, `Destination`, `NotOnOrAfter`, the `NameID`'s value and the
`SessionIndex`es; `validate` checks it like an authentication request (signature when the
provider's requests must be signed, destination) and refuses it once expired. Encrypted
(`EncryptedID`) and other identifiers are refused as `Unsupported`; Keycloak decrypts
`EncryptedID`s with the realm's encryption keys.

`kc_saml::LogoutNotice::send` is the realm's logout request, with the user's name ID as the
assertions gave it (format and qualifiers included), the ended session as `SessionIndex` and
the `user` logout reason: to a service provider always signed (SAML Profiles 4.4.4.1 requires
it), to an identity provider signed as the realm's requests to it are (see the SAML broker).
`Response::send_logout` answers a provider's logout request (`LogoutResponse`).

### SAML providers in logouts

A SAML login notes the name ID it gave the provider on the provider's client session
(`saml_name_id`, `saml_name_id_format`; Keycloak keeps the same as client session notes). When
a logout ends a user session, `LoggedOut::saml` lists the SAML providers that had a part in it
and have a logout endpoint (`SamlParticipant`). The browser's logout page loads, besides OpenID Connect
front-channel logout URLs, a signed `LogoutRequest` over HTTP-Redirect for each of them
(`kc_login::saml::logout_urls`) in a hidden iframe: the noted name ID, the session as
`SessionIndex`, the realm's key of the provider's algorithm.

| Keycloak | Kikkuroku |
|----------|-------------|
| providers told one after the other, the browser redirected through each and back with its `LogoutResponse` | all providers told at once in iframes; their responses are not awaited |
| HTTP-POST, HTTP-Redirect and SOAP (back-channel) logout endpoints | HTTP-Redirect logout endpoints only; providers with only an HTTP-POST one are not told, SOAP is not supported |

Iframes are cross-site for the providers: a provider whose own session cookie is
`SameSite=Lax` or stricter does not get it there and has to end the session by the request's
`SessionIndex` and name ID.

### Provider-initiated logout

A `LogoutRequest` to `/realms/{realm}/protocol/saml` (either binding) is read and validated
against its enabled provider (`kc_login::LoginService::log_out_saml`). Both bindings reach the
realm as navigations; a request the browser loads into a page (`Sec-Fetch-Dest` other than
`document`) ends nothing and gets the error page. It ends the sessions its
`SessionIndex`es name when the provider's requests must be signed (`RequestSigning::Required`),
else the browser's single sign-on session, of those in which the provider has a part under the
name the request gives (the noted name ID); a request naming someone else ends nothing. A
`SessionIndex` is the user session's id, which every OpenID Connect client sees as `sid`, so an
unsigned request naming one could come from anyone: it reaches only the session of the browser
that carries it. Such a request is also one any site can make the browser send (a link is
enough for HTTP-Redirect), so when the provider need not sign its requests
(`RequestSigning::Optional`, the default) and the request would end the browser's session, the
user is asked first: the logout confirmation page of OpenID Connect logouts, whose signed token
(`LogoutConfirmation.saml`, a `SamlLogoutAsked`) keeps the provider, the request's `ID`, the
name, the binding and the `RelayState`; posting it back ends the session and answers the
provider. The token is stateless, so any instance takes the confirmation. Requests of providers
that must sign end sessions at once. Keycloak ends the session without asking. The identity
cookie is cleared only when the browser's own session ended. The other parts' clients are told as in any logout (OpenID Connect
front- and back-channel, other SAML providers in iframes); the requesting provider is answered
with a signed `LogoutResponse` (Success, its `RelayState`) at its logout endpoint of the
request's binding, else its other one, once the iframes loaded: a redirect, or a form the
logout page posts (`kc_theme::Next::Post`). A provider without a logout endpoint gets the
logged-out page. `LogoutResponse`s providers send back from their iframes get the logged-out
page too, without anything ending: they are not checked, so they leave the browser's identity
cookie alone (a link with a forged one signed browsers out).

| Keycloak (`SamlService` logout, `SamlProtocol.finishBrowserLogout`) | Kikkuroku |
|----------|-------------|
| the browser's session when its identity cookie comes along, else the sessions the `SessionIndex`es name, refused when one is another provider's | the sessions the `SessionIndex`es name in signed requests, else the browser's; only those in which the provider has a part under the request's name ID, the others are left alone |
| `PartialLogout` when a provider did not confirm | Success: the iframes' answers are not awaited |
| the browser walks through the other providers before the response | the other providers are told in iframes on the page that then answers |

## The realm as service provider

### SAML identity providers

Identity providers speaking SAML 2.0 have `IdentityProviderConfig::Saml(SamlProviderConfig)`
(admin API `config.type: saml`); the realm is their service provider.

| Keycloak `SAMLIdentityProviderConfig` | Kikkuroku |
|----------|-------------|
| `idpEntityId` | `entity_id` (the provider's; answers must name it as `Issuer`) |
| `singleSignOnServiceUrl` + `postBindingAuthnRequest` | `single_sign_on: SamlService { url, binding }` |
| `singleLogoutServiceUrl` + `postBindingLogout` | `single_logout: Option<SamlService>` |
| `validateSignature` + `signingCertificate` (comma-separated PEM) | `certificates` (at least one; answers are always checked) |
| `wantAssertionsSigned` | `signatures: ProviderSignatures::{ResponseOrAssertion, Assertion, ResponseAndAssertion}` |
| `wantAuthnRequestsSigned` + `signatureAlgorithm` | `requests: SignedRequests::{Unsigned, Signed { algorithm }}` |
| `wantAssertionsEncrypted` | `encrypted_assertions` |
| `nameIDPolicyFormat` | `name_id: Option<NameIdFormat>` |
| `principalType` + `principalAttribute` | `principal: SamlPrincipal::{NameId, Attribute { name }, FriendlyName { name }}` |
| `forceAuthn`, `allowedClockSkew` | `force_authn`, `clock_skew` |
| `entityId` (the realm's entity ID as service provider) | not configurable: the realm's issuer |
| `postBindingResponse`, `artifactBindingResponse`, `backchannelSupported`, `attributeConsumingServiceIndex`, `authnContextClassRefs`, `xmlSigKeyInfoKeyNameTransformer`, `allowCreate` | not ported |

Unsigned answers are not taken: Keycloak lets `validateSignature` be off.

### SAML broker

`kc_broker::SamlConnector` (`Connectors::with_saml`) signs users in at SAML providers with Web
Browser SSO. Connectors answer `login_request` with how the browser goes to the provider: a
redirect, or a form it posts (`AuthorizationResponse`); `authorization_url` is gone.

- **Request** (`kc_saml::SignOnRequest`): an `AuthnRequest` whose `ID` is `ID_` and the
  login's nonce, `Issuer` the realm's issuer, `Destination` the provider's single sign-on URL,
  `AssertionConsumerServiceURL` the broker endpoint (`/realms/{realm}/broker/{alias}/endpoint`)
  with the HTTP-POST `ProtocolBinding`, a `NameIDPolicy` (`AllowCreate`, the configured format)
  and `ForceAuthn` when configured or the client asked for `prompt=login`. It goes over the
  provider's binding, signed with the realm's key when `requests` says so; the login's `state`
  travels as `RelayState`.
- **Answer** (`kc_saml::ExpectedResponse::asserted`): a SAML 2.0 `Response` posted to the
  broker endpoint, whose `Destination` (required when signed) is the endpoint, `InResponseTo`
  the request, `Issuer` (when present) the provider; status Success, else the login is denied;
  exactly one assertion, plain or encrypted for one of the realm's active or passive
  encryption keys (`EncryptedAssertion`; only encrypted ones with `encrypted_assertions`),
  signed as `signatures` asks, every signature present verified against the provider's
  certificates, an encrypted assertion's own signature within its decrypted form (a provider
  that signs response and assertion gets nothing decrypted for a response without its
  signature); issued by
  the provider, with a bearer
  `SubjectConfirmation` for the endpoint whose `NotOnOrAfter` has not passed and whose
  `InResponseTo` names the request (required, as the Web Browser SSO profile asks of answers
  to an `AuthnRequest`: without it, an assertion the provider signed unasked or for another
  service could be put in an unsigned response naming this login's request), and `Conditions`
  within their times and with an `AudienceRestriction` naming the realm's
  issuer. Times allow the provider's clock skew.
- **Single use:** the request's `ID` derives from the pending login, which the first answer
  takes from the authentication session; a replayed response finds none, and once the login
  ended it only restarts the client's request.
- **Identity:** the principal the configuration names (a transient `NameID` names nobody); the
  e-mail address of an e-mail-format `NameID`; every attribute as a claim under its `Name`, an
  array of its values, which the identity provider mappers read (`ClaimToAttribute` with
  `email`, `firstName`, `lastName` fills the profile); the `SessionIndex` as the provider's
  session.
- **Repost:** the provider's page posts cross-site, without the browser's `SameSite=Lax`
  cookies. A response without the login's binding cookie gets a page that posts it again to
  the endpoint from the realm's origin, marked `kc_reposted`; that post carries the cookies.
- **Logout:** the `NameID` of the assertion (format and qualifiers included) stays in the user
  session's notes (`kc_saml::vocabulary::broker_note`; connectors give notes as
  `BrokeredIdentity::session_notes`). When the user logs out of the realm, a provider with a
  `single_logout` service gets a `LogoutRequest` (`kc_saml::LogoutNotice`) with that name and
  the session's `SessionIndex`, over its binding, signed as login requests are, with the
  logout's `state` (as for OpenID Connect providers) as `RelayState`. Connectors answer
  `logout_request` with a redirect or a form (`logout_url` is gone). The provider's
  `LogoutResponse` comes to the broker endpoint, the realm's single logout service, over either
  binding; its `RelayState` says where the logout goes on to, as `state` does at
  `…/logout-response`.
- **Service URLs:** the admin API refuses a `singleSignOn.url` or `singleLogout.url` with the
  `javascript`, `data`, `vbscript` or `file` scheme (`SamlService::is_navigable`, the rule of
  clients' URLs): with HTTP-POST the URL becomes the action of a form on the realm's origin.
  Keycloak takes any URL there.
- **Logout requests of the provider** (`kc_login::LoginService::saml_provider_logout`) come to
  the broker endpoint over either binding, signed with one of the provider's keys, for the
  endpoint, issued by the provider and not expired (`SamlConnector::logout_requested`). A
  request is taken for five minutes after its `IssueInstant` (`LOGOUT_REQUEST_MAX_AGE_SECS`,
  plus the provider's clock skew, or until its `NotOnOrAfter` when that is earlier) and only
  once: its `ID` is kept per provider as a single-use entry until then
  (`Broker::saml_logout_requested`), in the store all instances share, so a captured request
  cannot be sent again. Keycloak checks neither. They
  end the provider's sessions their `SessionIndex`es name, else those of the user their
  `NameID` names and the browser's, each only when noted with that `NameID`. The sessions'
  other clients are told as in any logout; the provider gets a `LogoutResponse` (Success, its
  `RelayState`) at its logout service, signed as login requests are
  (`SamlConnector::logout_answer`), else the logged-out page.
- **Metadata:** `GET /realms/{realm}/broker/{alias}/endpoint/descriptor` describes the realm
  as the provider's service provider (`kc_saml::RealmServiceProvider`,
  `SamlConnector::descriptor`): the realm's issuer as entity ID, `AuthnRequestsSigned` and
  `WantAssertionsSigned` from the provider's configuration, the realm's signing certificates,
  the broker endpoint as single logout service over HTTP-POST and HTTP-Redirect and as the one
  assertion consumer over HTTP-POST, the configured name ID format, and for a provider with
  `encrypted_assertions` the realm's preferred active encryption key with the AES-GCM methods
  it decrypts. Unknown, disabled and non-SAML providers are not found.

| Keycloak (`SAMLIdentityProvider`, `SAMLEndpoint`) | Kikkuroku |
|----------|-------------|
| the cross-site post is taken directly: the authentication session cookie is `SameSite=None` | the browser posts the response again from the realm's page |
| encrypted assertions, decrypted with the realm's `ENC` keys; AES-CBC and AES-GCM | decrypted with the realm's RSA-OAEP keys (M3 "Realm encryption keys"); AES-GCM only, AES-CBC refused (padding oracles); a provider with `encrypted_assertions` fails at the start of the login when the realm has no encryption key; encrypted name IDs (`EncryptedID`) are not taken |
| unsolicited responses (`/broker/{alias}/endpoint/clients/{client}`) | refused: every response answers a request of the realm |
| `Conditions` and `AudienceRestriction` checked when present; the response's `Destination` counts as an audience too | both required; the audience is the realm's issuer |
| attributes reach users through the SAML attribute importer (by name or friendly name) | attributes are claims by `Name`, read by the generic claim mappers; friendly names only name the principal |
| `InResponseTo` compared with the request ID stored in the authentication session | the same, the ID derived from the pending login's nonce |
| logout `RelayState` is the user session ID; the `LogoutResponse` is checked as configured for signatures | `RelayState` is the signed logout state; the `LogoutResponse` only resumes the logout, nothing in it is taken |
| back-channel (SOAP) logout at the provider | not ported |
| logout requests of the provider: the session of the `SessionIndex`, else the sessions of the broker user the `NameID` names; signatures checked as configured | the same sessions, and without `SessionIndex` also the browser's, each only when noted with the request's `NameID`; always signed |
| service provider metadata: one single logout service, of the configured binding; an encryption key with `wantAssertionsEncrypted`; attribute consuming service | single logout over both bindings; the encryption key with `encrypted_assertions`, its methods AES-GCM; no attribute consuming service |

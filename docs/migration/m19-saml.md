# M19 — SAML 2.0

## XML security (`kc-xmlsec`)

| Keycloak | keycloak-rs |
|----------|-------------|
| JAXP DOM (`DocumentUtil`, `disallow-doctype-decl`, no external entities) and StAX (`StaxParserUtil`) | `kc_xmlsec::parse` on `quick-xml`: one strict parser into an immutable tree |
| Apache Santuario canonicalization (`http://www.w3.org/2001/10/xml-exc-c14n#`) | `kc_xmlsec::canonicalize`: exclusive canonicalization without comments |

Decision 13: an own strict subset on `quick-xml` (and, for signatures, `aws-lc-rs`) in place
of bindings to libxml2/xmlsec1, fuzzed (`fuzz/fuzz_targets/xml.rs`).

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
  attributes and namespace declarations per element. Keycloak bounds nothing besides the
  JAXP secure-processing defaults.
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

| Keycloak | keycloak-rs |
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
  and leaves the binding to the caller.
- **Keys:** only the keys the caller trusts (certificates and keys from metadata); a
  `ds:KeyInfo` in the message is ignored for trust. Signing can add the signing certificate as
  `ds:X509Certificate`.
- **Placement:** SAML wants the signature right after `Issuer`; `Placement::AfterFirst`
  inserts it after the first child element when it has that name, else first.
- **Wire form:** a signed element is written in its canonical form, which parses back to the
  same tree, so its signature verifies again.
- Interoperability is checked against a response Keycloak signed with Santuario (RSA-SHA256).

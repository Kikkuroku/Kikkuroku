use std::collections::BTreeSet;
use std::sync::Arc;

use kc_crypto::x509::Certificate;
use kc_crypto::{SigningKey, base64};

use super::algorithm::{SignatureMethod, Transform};
use crate::c14n::canonicalize;
use crate::error::{XmlError, XmlResult};
use crate::tree::{Attribute, Element, Name, Namespaces, Node};
use crate::vocabulary::{DSIG_NAMESPACE, SAML_ID, dsig, prefix};

/// Where a signature goes among the children of the element it signs.
#[derive(Debug, Clone, Copy)]
pub enum Placement<'a> {
    First,
    /// After the first child element when it is `local` in `namespace` (SAML's `Issuer`),
    /// else first.
    AfterFirst {
        namespace: &'a str,
        local: &'a str,
    },
}

/// `element` with an enveloped signature by `key`: one reference to the element's `ID`
/// through the enveloped-signature transform and exclusive canonicalization, a SHA-2 digest
/// of the key's hash size, and `certificate` in `KeyInfo` when given. The element needs an
/// `ID`, and `ds` cannot be bound to another namespace at it.
pub fn sign_enveloped(
    element: &Element,
    key: &SigningKey,
    certificate: Option<&Certificate>,
    placement: Placement<'_>,
) -> XmlResult<Element> {
    let id = element
        .attribute(None, SAML_ID)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| XmlError::invalid_signature("the element to sign has no ID"))?;
    if element
        .namespace_of(prefix::DSIG)
        .is_some_and(|bound| bound != DSIG_NAMESPACE)
    {
        return Err(XmlError::namespace(
            "the ds prefix is bound to another namespace",
        ));
    }
    let method = SignatureMethod::of_key(key.algorithm()).ok_or_else(|| {
        XmlError::unsupported_algorithm(format!("signing with {:?} keys", key.algorithm()))
    })?;
    let ds = Signature::new(element);
    let no_prefixes = BTreeSet::new();
    let digest = method.digest();
    let digest_value = base64(&digest.digest(canonicalize(element, &no_prefixes).as_bytes()));
    let signed_info = ds.signed_info(id, method, digest_value);
    let signature_value = key
        .sign(canonicalize(&signed_info, &no_prefixes).as_bytes())
        .map_err(|err| XmlError::invalid_signature(err.to_string()))?;
    let key_info = certificate.map(|certificate| {
        ds.element(
            dsig::KEY_INFO,
            Vec::new(),
            vec![ds.element(
                dsig::X509_DATA,
                Vec::new(),
                vec![ds.text(dsig::X509_CERTIFICATE, base64(certificate.der()))],
            )],
        )
    });
    let signature = ds.plain(
        dsig::SIGNATURE,
        Vec::new(),
        [
            Node::Element(signed_info),
            ds.text(dsig::SIGNATURE_VALUE, base64(&signature_value)),
        ]
        .into_iter()
        .chain(key_info)
        .collect(),
    );
    Ok(element.with_child_at(position(element, placement), signature))
}

/// Builds the elements of a signature, in the namespaces of the element it signs and `ds`.
struct Signature {
    namespaces: Arc<Namespaces>,
}

impl Signature {
    fn new(signed: &Element) -> Self {
        Self {
            namespaces: Arc::new(
                signed
                    .namespaces()
                    .iter()
                    .map(|(bound, namespace)| (bound.clone(), namespace.clone()))
                    .chain([(prefix::DSIG.to_owned(), DSIG_NAMESPACE.to_owned())])
                    .collect(),
            ),
        }
    }

    fn plain(&self, local: &str, attributes: Vec<Attribute>, children: Vec<Node>) -> Element {
        Element::new(
            Name::new(
                Some(DSIG_NAMESPACE.to_owned()),
                Some(prefix::DSIG.to_owned()),
                local.to_owned(),
            ),
            Arc::clone(&self.namespaces),
            attributes,
            children,
        )
    }

    fn element(&self, local: &str, attributes: Vec<Attribute>, children: Vec<Node>) -> Node {
        Node::Element(self.plain(local, attributes, children))
    }

    fn text(&self, local: &str, value: String) -> Node {
        self.element(local, Vec::new(), vec![Node::Text(value)])
    }

    /// An element naming its algorithm `uri`.
    fn algorithm(&self, local: &str, uri: &str) -> Node {
        self.element(
            local,
            vec![Attribute::unqualified(dsig::ALGORITHM, uri)],
            Vec::new(),
        )
    }

    /// `ds:SignedInfo` of a signature by `method` over the element `id`, whose digest is
    /// `digest_value`.
    fn signed_info(&self, id: &str, method: SignatureMethod, digest_value: String) -> Element {
        let transforms = self.element(
            dsig::TRANSFORMS,
            Vec::new(),
            vec![
                self.algorithm(dsig::TRANSFORM, Transform::EnvelopedSignature.uri()),
                self.algorithm(dsig::TRANSFORM, Transform::ExclusiveC14n.uri()),
            ],
        );
        let reference = self.element(
            dsig::REFERENCE,
            vec![Attribute::unqualified(
                dsig::URI,
                &[dsig::FRAGMENT, id].concat(),
            )],
            vec![
                transforms,
                self.algorithm(dsig::DIGEST_METHOD, method.digest().uri()),
                self.text(dsig::DIGEST_VALUE, digest_value),
            ],
        );
        self.plain(
            dsig::SIGNED_INFO,
            Vec::new(),
            vec![
                self.algorithm(
                    dsig::CANONICALIZATION_METHOD,
                    Transform::ExclusiveC14n.uri(),
                ),
                self.algorithm(dsig::SIGNATURE_METHOD, method.uri()),
                reference,
            ],
        )
    }
}

/// The index among `element`'s children the signature goes to.
fn position(element: &Element, placement: Placement<'_>) -> usize {
    let Placement::AfterFirst { namespace, local } = placement else {
        return 0;
    };
    element
        .children()
        .iter()
        .enumerate()
        .find(|(_, node)| matches!(node, Node::Element(_)))
        .filter(|(_, first)| {
            matches!(first, Node::Element(first) if first.name().is(Some(namespace), local))
        })
        .map_or(0, |(index, _)| index.saturating_add(1))
}

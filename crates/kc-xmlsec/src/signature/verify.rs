use std::collections::BTreeSet;

use super::algorithm::{DigestMethod, SignatureMethod, Transform};
use crate::c14n::canonicalize;
use crate::error::{XmlError, XmlResult};
use crate::tree::{Document, Element};
use crate::vocabulary::{DSIG_NAMESPACE, EXC_C14N, SAML_ID, dsig, prefix};
use aws_lc_rs::constant_time;
use kc_crypto::{VerificationKey, from_base64};

/// An element whose enveloped signature verified with a trusted key. Consume this element:
/// it is the one the signature covers.
#[derive(Debug, Clone, Copy)]
pub struct Verified<'a> {
    element: &'a Element,
}

impl<'a> Verified<'a> {
    pub fn element(&self) -> &'a Element {
        self.element
    }
}

/// What a signature says, once its structure is as required.
struct Parts<'a> {
    signed_info: &'a Element,
    signed_info_prefixes: BTreeSet<String>,
    method: SignatureMethod,
    reference: &'a str,
    reference_prefixes: BTreeSet<String>,
    digest: DigestMethod,
    digest_value: Vec<u8>,
    signature_value: Vec<u8>,
}

/// Verifies the enveloped signature of `element`, an element of `document`, with one of
/// `keys`. The signature is the element's only `ds:Signature` child; its one reference names
/// the element's `ID`, which no other element of the document has, through the
/// enveloped-signature transform and exclusive canonicalization; digests are SHA-2 and
/// signatures asymmetric. Keys the signature carries in `KeyInfo` are ignored.
pub fn verify_enveloped<'a>(
    document: &'a Document,
    element: &'a Element,
    keys: &[&dyn VerificationKey],
) -> XmlResult<Verified<'a>> {
    if !document.holds(element) {
        return Err(XmlError::invalid_signature(
            "the element is not one of the document's",
        ));
    }
    let signatures: Vec<&Element> = element
        .child_elements()
        .filter(|child| child.name().is(Some(DSIG_NAMESPACE), dsig::SIGNATURE))
        .collect();
    let signature = match signatures.as_slice() {
        [] => return Err(XmlError::unsigned("the element is not signed")),
        [signature] => *signature,
        _ => {
            return Err(XmlError::invalid_signature(
                "the element has several signatures",
            ));
        }
    };
    let id = element
        .attribute(None, SAML_ID)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| XmlError::invalid_signature("the signed element has no ID"))?;
    let holders = document
        .root()
        .descendants()
        .filter(|candidate| candidate.attribute(None, SAML_ID) == Some(id))
        .count();
    if holders != 1 {
        return Err(XmlError::invalid_signature(
            "the signed element's ID is not unique",
        ));
    }
    let parts = Parts::read(signature)?;
    if parts.reference != [dsig::FRAGMENT, id].concat() {
        return Err(XmlError::invalid_signature(
            "the signature refers to another element",
        ));
    }
    let content = canonicalize(&element.without_child(signature), &parts.reference_prefixes);
    let digest = parts.digest.digest(content.as_bytes());
    constant_time::verify_slices_are_equal(&digest, &parts.digest_value)
        .map_err(|_| XmlError::invalid_signature("the digest does not match the element"))?;
    let signed_info = canonicalize(parts.signed_info, &parts.signed_info_prefixes);
    let verified = keys.iter().any(|key| {
        key.verify_signature(
            parts.method.key_algorithm(),
            signed_info.as_bytes(),
            &parts.signature_value,
        )
        .is_ok()
    });
    if verified {
        Ok(Verified { element })
    } else {
        Err(XmlError::invalid_signature(
            "no trusted key verifies the signature",
        ))
    }
}

impl<'a> Parts<'a> {
    /// `ds:SignedInfo`, `ds:SignatureValue` and an optional `ds:KeyInfo`, nothing else; one
    /// reference with exactly the enveloped-signature and exclusive canonicalization
    /// transforms.
    fn read(signature: &'a Element) -> XmlResult<Self> {
        let children = signature_children(signature, &[dsig::SIGNED_INFO, dsig::SIGNATURE_VALUE])?;
        let (signed_info, signature_value) = match children.as_slice() {
            [signed_info, signature_value] => (*signed_info, *signature_value),
            _ => return Err(malformed(dsig::SIGNATURE)),
        };
        let [canonicalization, method, reference] = exactly(
            signed_info,
            [
                dsig::CANONICALIZATION_METHOD,
                dsig::SIGNATURE_METHOD,
                dsig::REFERENCE,
            ],
        )?;
        let signed_info_prefixes = exclusive_c14n(canonicalization)?;
        if method.child_elements().next().is_some() {
            return Err(malformed(dsig::SIGNATURE_METHOD));
        }
        let method = SignatureMethod::from_uri(algorithm_of(method)?)?;
        let [transforms, digest_method, digest_value] = exactly(
            reference,
            [dsig::TRANSFORMS, dsig::DIGEST_METHOD, dsig::DIGEST_VALUE],
        )?;
        let [enveloped, canonical] = exactly(transforms, [dsig::TRANSFORM, dsig::TRANSFORM])?;
        if algorithm_of(enveloped)? != Transform::EnvelopedSignature.uri()
            || enveloped.child_elements().next().is_some()
        {
            return Err(XmlError::invalid_signature(
                "the first transform is not the enveloped-signature transform",
            ));
        }
        Ok(Self {
            signed_info,
            signed_info_prefixes,
            method,
            reference: reference
                .attribute(None, dsig::URI)
                .ok_or_else(|| malformed(dsig::REFERENCE))?,
            reference_prefixes: exclusive_c14n(canonical)?,
            digest: DigestMethod::from_uri(algorithm_of(digest_method)?)?,
            digest_value: decoded(digest_value)?,
            signature_value: decoded(signature_value)?,
        })
    }
}

/// The children of `ds:Signature`: `expected` and then at most a `ds:KeyInfo`.
fn signature_children<'a>(
    signature: &'a Element,
    expected: &[&str],
) -> XmlResult<Vec<&'a Element>> {
    let children: Vec<&Element> = signature.child_elements().collect();
    let named = |element: &Element, local: &str| element.name().is(Some(DSIG_NAMESPACE), local);
    let leading = children.len() >= expected.len()
        && children
            .iter()
            .zip(expected)
            .all(|(child, local)| named(child, local));
    let rest = children.get(expected.len()..).unwrap_or_default();
    let trailing = match rest {
        [] => true,
        [key_info] => named(key_info, dsig::KEY_INFO),
        _ => false,
    };
    if leading && trailing {
        Ok(children.into_iter().take(expected.len()).collect())
    } else {
        Err(malformed(dsig::SIGNATURE))
    }
}

/// The child elements of `parent`, which must be exactly the signature elements `expected`.
fn exactly<'a, const N: usize>(
    parent: &'a Element,
    expected: [&str; N],
) -> XmlResult<[&'a Element; N]> {
    let children: Vec<&Element> = parent.child_elements().collect();
    let matching = children.len() == N
        && children
            .iter()
            .zip(expected)
            .all(|(child, local)| child.name().is(Some(DSIG_NAMESPACE), local));
    if !matching {
        return Err(malformed(parent.name().local()));
    }
    children
        .try_into()
        .map_err(|_| malformed(parent.name().local()))
}

/// The `PrefixList` of exclusive canonicalization `method`, the empty prefix for `#default`;
/// any other canonicalization is refused.
fn exclusive_c14n(method: &Element) -> XmlResult<BTreeSet<String>> {
    if algorithm_of(method)? != Transform::ExclusiveC14n.uri() {
        return Err(XmlError::unsupported_algorithm(
            "canonicalization other than exclusive canonicalization without comments",
        ));
    }
    let children: Vec<&Element> = method.child_elements().collect();
    match children.as_slice() {
        [] => Ok(BTreeSet::new()),
        [inclusive]
            if inclusive
                .name()
                .is(Some(EXC_C14N), dsig::INCLUSIVE_NAMESPACES) =>
        {
            Ok(inclusive
                .attribute(None, dsig::PREFIX_LIST)
                .unwrap_or_default()
                .split_ascii_whitespace()
                .map(|listed| {
                    if listed == prefix::DEFAULT_TOKEN {
                        prefix::DEFAULT.to_owned()
                    } else {
                        listed.to_owned()
                    }
                })
                .collect())
        }
        _ => Err(malformed(method.name().local())),
    }
}

fn algorithm_of(element: &Element) -> XmlResult<&str> {
    element
        .attribute(None, dsig::ALGORITHM)
        .ok_or_else(|| malformed(element.name().local()))
}

/// The base64 content of `element`, whitespace and line breaks allowed.
fn decoded(element: &Element) -> XmlResult<Vec<u8>> {
    let text: String = element
        .text()
        .chars()
        .filter(|character| !character.is_ascii_whitespace())
        .collect();
    from_base64(&text).map_err(|_| malformed(element.name().local()))
}

fn malformed(local: &str) -> XmlError {
    XmlError::invalid_signature(format!("ds:{local} is not as required"))
}

use std::collections::BTreeSet;
use std::sync::Arc;

use aws_lc_rs::aead::{Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::rsa::{OaepPublicEncryptingKey, PublicEncryptingKey};
use kc_crypto::base64;
use kc_crypto::x509::Certificate;

use super::algorithm::{DataEncryption, KeyTransport, OaepHash};
use crate::c14n::canonicalize;
use crate::error::{XmlError, XmlResult};
use crate::tree::{Attribute, Element, Name, Namespaces, Node};
use crate::vocabulary::{DSIG_NAMESPACE, XENC_NAMESPACE, XENC11_NAMESPACE, dsig, prefix, xenc};

/// The hash of the RSA-OAEP this crate encrypts keys with.
const OAEP_HASH: OaepHash = OaepHash::Sha256;

/// `element` encrypted for the holder of the private key of `recipient`, an RSA certificate:
/// an `xenc:EncryptedData` of type Element, encrypted with `method` under a fresh key, which
/// RSA-OAEP with SHA-256 and MGF1 with SHA-256 encrypts in its `ds:KeyInfo`. The plaintext is
/// the element's canonical form with every namespace in scope declared, so it parses alone.
pub fn encrypt_element(
    element: &Element,
    recipient: &Certificate,
    method: DataEncryption,
) -> XmlResult<Element> {
    let random = SystemRandom::new();
    let failed = |_| XmlError::internal("encryption failed");
    let algorithm = method.algorithm();
    let mut data_key = vec![0; algorithm.key_len()];
    random.fill(&mut data_key).map_err(failed)?;
    let mut nonce = [0; NONCE_LEN];
    random.fill(&mut nonce).map_err(failed)?;
    let in_scope: BTreeSet<String> = element.namespaces().keys().cloned().collect();
    let mut sealed = canonicalize(element, &in_scope).into_bytes();
    LessSafeKey::new(UnboundKey::new(algorithm, &data_key).map_err(failed)?)
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::empty(),
            &mut sealed,
        )
        .map_err(failed)?;
    let cipher_value = [nonce.as_slice(), &sealed].concat();
    let public = PublicEncryptingKey::from_der(recipient.public_key_info())
        .map_err(|_| XmlError::unsupported_algorithm("encrypting for keys other than RSA"))?;
    let oaep = OaepPublicEncryptingKey::new(public).map_err(failed)?;
    let mut wrapped = vec![0; oaep.ciphertext_size()];
    let wrapped = oaep
        .encrypt(OAEP_HASH.algorithm(), &data_key, &mut wrapped, None)
        .map_err(failed)?
        .to_vec();
    Ok(Encrypted::new().data(method, &cipher_value, &wrapped))
}

/// Builds the elements of encrypted data.
struct Encrypted {
    namespaces: Arc<Namespaces>,
}

impl Encrypted {
    fn new() -> Self {
        Self {
            namespaces: Arc::new(
                [
                    (xenc::PREFIX, XENC_NAMESPACE),
                    (xenc::PREFIX_11, XENC11_NAMESPACE),
                    (prefix::DSIG, DSIG_NAMESPACE),
                ]
                .into_iter()
                .map(|(bound, namespace)| (bound.to_owned(), namespace.to_owned()))
                .collect(),
            ),
        }
    }

    fn element(
        &self,
        (namespace, bound): (&str, &str),
        local: &str,
        attributes: Vec<Attribute>,
        children: Vec<Node>,
    ) -> Element {
        Element::new(
            Name::new(
                Some(namespace.to_owned()),
                Some(bound.to_owned()),
                local.to_owned(),
            ),
            Arc::clone(&self.namespaces),
            attributes,
            children,
        )
    }

    fn xenc(&self, local: &str, attributes: Vec<Attribute>, children: Vec<Node>) -> Node {
        Node::Element(self.element((XENC_NAMESPACE, xenc::PREFIX), local, attributes, children))
    }

    fn method(&self, namespace: (&str, &str), local: &str, uri: &str) -> Node {
        Node::Element(self.element(
            namespace,
            local,
            vec![Attribute::unqualified(dsig::ALGORITHM, uri)],
            Vec::new(),
        ))
    }

    /// `xenc:CipherData` holding `value`.
    fn cipher_data(&self, value: &[u8]) -> Node {
        self.xenc(
            xenc::CIPHER_DATA,
            Vec::new(),
            vec![self.xenc(
                xenc::CIPHER_VALUE,
                Vec::new(),
                vec![Node::Text(base64(value))],
            )],
        )
    }

    fn data(&self, method: DataEncryption, cipher_value: &[u8], wrapped_key: &[u8]) -> Element {
        let key_method = self.xenc(
            xenc::ENCRYPTION_METHOD,
            vec![Attribute::unqualified(
                dsig::ALGORITHM,
                KeyTransport::RsaOaep.uri(),
            )],
            vec![
                self.method(
                    (DSIG_NAMESPACE, prefix::DSIG),
                    dsig::DIGEST_METHOD,
                    OAEP_HASH.digest_uri(),
                ),
                self.method(
                    (XENC11_NAMESPACE, xenc::PREFIX_11),
                    xenc::MGF,
                    OAEP_HASH.mgf_uri(),
                ),
            ],
        );
        let key_info = Node::Element(self.element(
            (DSIG_NAMESPACE, prefix::DSIG),
            dsig::KEY_INFO,
            Vec::new(),
            vec![self.xenc(
                xenc::ENCRYPTED_KEY,
                Vec::new(),
                vec![key_method, self.cipher_data(wrapped_key)],
            )],
        ));
        self.element(
            (XENC_NAMESPACE, xenc::PREFIX),
            xenc::ENCRYPTED_DATA,
            vec![Attribute::unqualified(xenc::TYPE, xenc::ELEMENT_TYPE)],
            vec![
                self.method(
                    (XENC_NAMESPACE, xenc::PREFIX),
                    xenc::ENCRYPTION_METHOD,
                    method.uri(),
                ),
                key_info,
                self.cipher_data(cipher_value),
            ],
        )
    }
}

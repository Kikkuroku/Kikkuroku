use std::fmt;

use aws_lc_rs::aead::{Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::rsa::{OaepPrivateDecryptingKey, PrivateDecryptingKey};
use kc_crypto::from_base64;

use super::algorithm::{DataEncryption, KeyTransport, OaepHash};
use crate::error::{XmlError, XmlResult};
use crate::limits::Limits;
use crate::parse::parse;
use crate::tree::{Document, Element};
use crate::vocabulary::{DSIG_NAMESPACE, XENC_NAMESPACE, XENC11_NAMESPACE, dsig, xenc};

/// An RSA private key encrypted keys are decrypted with.
pub struct DecryptionKey(OaepPrivateDecryptingKey);

impl DecryptionKey {
    /// The RSA key in the PKCS #8 DER `pkcs8`.
    pub fn from_pkcs8(pkcs8: &[u8]) -> XmlResult<Self> {
        PrivateDecryptingKey::from_pkcs8(pkcs8)
            .ok()
            .and_then(|key| OaepPrivateDecryptingKey::new(key).ok())
            .map(Self)
            .ok_or_else(|| XmlError::unsupported_algorithm("decrypting with keys other than RSA"))
    }
}

impl fmt::Debug for DecryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptionKey").finish_non_exhaustive()
    }
}

/// A data key encrypted for one recipient.
struct EncryptedKey {
    hash: OaepHash,
    value: Vec<u8>,
}

/// The document the encrypted element in `container` (SAML's `EncryptedAssertion`,
/// `EncryptedID` or `EncryptedAttribute`) decrypts to with one of `keys`, parsed within
/// `limits`. The container holds one `xenc:EncryptedData` of type Element, encrypted with
/// AES-GCM; its key is an `xenc:EncryptedKey` (RSA-OAEP) in the data's `ds:KeyInfo` or beside
/// the data. Every failure to decrypt is one error, whatever failed.
pub fn decrypt_element(
    container: &Element,
    keys: &[DecryptionKey],
    limits: &Limits,
) -> XmlResult<Document> {
    let data: Vec<&Element> = container
        .child_elements()
        .filter(|child| child.name().is(Some(XENC_NAMESPACE), xenc::ENCRYPTED_DATA))
        .collect();
    let [data] = data.as_slice() else {
        return Err(XmlError::decryption("not exactly one xenc:EncryptedData"));
    };
    if data
        .attribute(None, xenc::TYPE)
        .is_some_and(|kind| kind != xenc::ELEMENT_TYPE)
    {
        return Err(XmlError::decryption("the encrypted data is no element"));
    }
    let method = DataEncryption::from_uri(algorithm(only(
        data,
        XENC_NAMESPACE,
        xenc::ENCRYPTION_METHOD,
    )?)?)?;
    let sealed = cipher_value(data)?;
    let inside = data
        .child_elements()
        .filter(|child| child.name().is(Some(DSIG_NAMESPACE), dsig::KEY_INFO))
        .flat_map(Element::child_elements);
    let encrypted_keys = inside
        .chain(container.child_elements())
        .filter(|candidate| {
            candidate
                .name()
                .is(Some(XENC_NAMESPACE), xenc::ENCRYPTED_KEY)
        })
        .map(encrypted_key)
        .collect::<XmlResult<Vec<EncryptedKey>>>()?;
    let plaintext = encrypted_keys
        .iter()
        .flat_map(|encrypted| keys.iter().map(move |key| (encrypted, key)))
        .find_map(|(encrypted, key)| opened(method, &sealed, encrypted, key))
        .ok_or_else(|| XmlError::decryption("none of the keys decrypts the data"))?;
    parse(&plaintext, limits)
}

/// The data `sealed` holds, when `key` decrypts `encrypted` to a data key that opens it.
fn opened(
    method: DataEncryption,
    sealed: &[u8],
    encrypted: &EncryptedKey,
    key: &DecryptionKey,
) -> Option<Vec<u8>> {
    let mut buffer = vec![0; key.0.min_output_size()];
    let data_key = key
        .0
        .decrypt(
            encrypted.hash.algorithm(),
            &encrypted.value,
            &mut buffer,
            None,
        )
        .ok()?;
    let algorithm = method.algorithm();
    if data_key.len() != algorithm.key_len() || sealed.len() < NONCE_LEN {
        return None;
    }
    let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
    let opening = LessSafeKey::new(UnboundKey::new(algorithm, data_key).ok()?);
    let mut in_out = ciphertext.to_vec();
    let plaintext = opening
        .open_in_place(
            Nonce::try_assume_unique_for_key(nonce).ok()?,
            Aad::empty(),
            &mut in_out,
        )
        .ok()?;
    Some(plaintext.to_vec())
}

/// An `xenc:EncryptedKey` encrypted with RSA-OAEP of matching digest and mask function.
fn encrypted_key(element: &Element) -> XmlResult<EncryptedKey> {
    let method = only(element, XENC_NAMESPACE, xenc::ENCRYPTION_METHOD)?;
    let transport = KeyTransport::from_uri(algorithm(method)?)?;
    let named = |namespace: &str, local: &str| {
        method
            .child_elements()
            .find(|child| child.name().is(Some(namespace), local))
            .map(algorithm)
            .transpose()
    };
    let digest = named(DSIG_NAMESPACE, dsig::DIGEST_METHOD)?
        .map(OaepHash::from_digest_uri)
        .transpose()?;
    let mgf = named(XENC11_NAMESPACE, xenc::MGF)?
        .map(OaepHash::from_mgf_uri)
        .transpose()?;
    let unknown = method.child_elements().any(|child| {
        !child.name().is(Some(DSIG_NAMESPACE), dsig::DIGEST_METHOD)
            && !child.name().is(Some(XENC11_NAMESPACE), xenc::MGF)
    });
    if unknown {
        return Err(XmlError::decryption(
            "the key's encryption method has parameters besides digest and mask function",
        ));
    }
    Ok(EncryptedKey {
        hash: transport.hash(digest, mgf)?,
        value: cipher_value(element)?,
    })
}

/// The decoded `xenc:CipherData/xenc:CipherValue` of `element`; cipher references are not
/// followed.
fn cipher_value(element: &Element) -> XmlResult<Vec<u8>> {
    let data = only(element, XENC_NAMESPACE, xenc::CIPHER_DATA)?;
    let value = only(data, XENC_NAMESPACE, xenc::CIPHER_VALUE)?;
    let text: String = value
        .text()
        .chars()
        .filter(|character| !character.is_ascii_whitespace())
        .collect();
    from_base64(&text).map_err(|_| XmlError::decryption("a cipher value is not base64"))
}

/// The one child `local` in `namespace` of `parent`.
fn only<'a>(parent: &'a Element, namespace: &str, local: &str) -> XmlResult<&'a Element> {
    let found: Vec<&Element> = parent
        .child_elements()
        .filter(|child| child.name().is(Some(namespace), local))
        .collect();
    match found.as_slice() {
        [one] => Ok(one),
        _ => Err(XmlError::decryption(format!(
            "{} needs exactly one {local}",
            parent.name().local()
        ))),
    }
}

fn algorithm(element: &Element) -> XmlResult<&str> {
    element.attribute(None, dsig::ALGORITHM).ok_or_else(|| {
        XmlError::decryption(format!("{} names no algorithm", element.name().local()))
    })
}

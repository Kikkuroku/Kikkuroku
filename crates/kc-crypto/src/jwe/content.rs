//! Content encryption (RFC 7518 section 5): AES-CBC with HMAC-SHA-2, and AES-GCM.

use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::cipher::{
    AES_128, AES_256, DecryptionContext, EncryptionContext, PaddedBlockDecryptingKey,
    PaddedBlockEncryptingKey, UnboundCipherKey,
};
use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac;
use aws_lc_rs::iv::FixedLength;
use kc_model::ContentEncryptionAlgorithm;

use crate::error::{CryptoError, CryptoResult};

/// The IV of AES-CBC: one block.
const CBC_IV_LEN: usize = 16;
/// The IV of AES-GCM.
const GCM_IV_LEN: usize = 12;
/// The bits of a byte, for the AAD length of CBC-HMAC.
const BITS_PER_BYTE: u64 = 8;

/// Content encrypted with its initialization vector and authentication tag.
pub(super) struct Sealed {
    pub(super) ciphertext: Vec<u8>,
    pub(super) tag: Vec<u8>,
}

/// The content encryption of one `enc` algorithm.
pub(super) trait ContentCipher {
    /// The bytes of the content encryption key.
    fn key_len(&self) -> usize;
    fn iv_len(&self) -> usize;
    fn seal(&self, cek: &[u8], iv: &[u8], aad: &[u8], plaintext: &[u8]) -> CryptoResult<Sealed>;
    /// The plaintext, when `tag` authenticates `ciphertext` and `aad`.
    fn open(&self, cek: &[u8], iv: &[u8], aad: &[u8], sealed: &Sealed) -> Option<Vec<u8>>;
}

/// The cipher of `enc`.
pub(super) fn cipher(enc: ContentEncryptionAlgorithm) -> Box<dyn ContentCipher> {
    match enc {
        ContentEncryptionAlgorithm::A128CbcHs256 => Box::new(CbcHmac {
            cipher: &AES_128,
            mac: hmac::HMAC_SHA256,
        }),
        ContentEncryptionAlgorithm::A256CbcHs512 => Box::new(CbcHmac {
            cipher: &AES_256,
            mac: hmac::HMAC_SHA512,
        }),
        ContentEncryptionAlgorithm::A128Gcm => Box::new(Gcm(&AES_128_GCM)),
        ContentEncryptionAlgorithm::A256Gcm => Box::new(Gcm(&AES_256_GCM)),
    }
}

/// AES-CBC with PKCS #7 padding, then HMAC over the AAD, IV, ciphertext and AAD length; the
/// key is the MAC key followed by the encryption key, the tag half the MAC (RFC 7518 5.2.2).
struct CbcHmac {
    cipher: &'static aws_lc_rs::cipher::Algorithm,
    mac: hmac::Algorithm,
}

impl CbcHmac {
    fn half(&self) -> usize {
        self.mac.digest_algorithm().output_len() / 2
    }

    /// The MAC key and the encryption key `cek` consists of.
    fn halves<'a>(&self, cek: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
        cek.split_at_checked(self.half())
    }

    /// The tag of `ciphertext`, from the MAC key in the first half of `cek`.
    fn tag(&self, cek: &[u8], iv: &[u8], aad: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
        let (mac_key, _) = self.halves(cek)?;
        let aad_bits = (aad.len() as u64).checked_mul(BITS_PER_BYTE)?.to_be_bytes();
        let mac = hmac::sign(
            &hmac::Key::new(self.mac, mac_key),
            &[aad, iv, ciphertext, &aad_bits].concat(),
        );
        mac.as_ref().get(..self.half()).map(<[u8]>::to_vec)
    }
}

impl ContentCipher for CbcHmac {
    fn key_len(&self) -> usize {
        self.half().saturating_mul(2)
    }

    fn iv_len(&self) -> usize {
        CBC_IV_LEN
    }

    fn seal(&self, cek: &[u8], iv: &[u8], aad: &[u8], plaintext: &[u8]) -> CryptoResult<Sealed> {
        let failed = |_| CryptoError::internal("content encryption failed");
        let (_, enc_key) = self.halves(cek).ok_or_else(|| {
            CryptoError::internal("a CBC-HMAC key has a MAC and an encryption half")
        })?;
        let key = UnboundCipherKey::new(self.cipher, enc_key)
            .and_then(PaddedBlockEncryptingKey::cbc_pkcs7)
            .map_err(failed)?;
        let iv: [u8; CBC_IV_LEN] = iv
            .try_into()
            .map_err(|_| CryptoError::internal("an AES-CBC IV has one block"))?;
        let mut ciphertext = plaintext.to_vec();
        key.less_safe_encrypt(
            &mut ciphertext,
            EncryptionContext::Iv128(FixedLength::from(iv)),
        )
        .map_err(failed)?;
        let tag = self
            .tag(cek, &iv, aad, &ciphertext)
            .ok_or_else(|| CryptoError::internal("content authentication failed"))?;
        Ok(Sealed { ciphertext, tag })
    }

    fn open(&self, cek: &[u8], iv: &[u8], aad: &[u8], sealed: &Sealed) -> Option<Vec<u8>> {
        verify_slices_are_equal(&self.tag(cek, iv, aad, &sealed.ciphertext)?, &sealed.tag).ok()?;
        let (_, enc_key) = self.halves(cek)?;
        let key = UnboundCipherKey::new(self.cipher, enc_key)
            .and_then(PaddedBlockDecryptingKey::cbc_pkcs7)
            .ok()?;
        let iv: [u8; CBC_IV_LEN] = iv.try_into().ok()?;
        let mut plaintext = sealed.ciphertext.clone();
        let len = key
            .decrypt(
                &mut plaintext,
                DecryptionContext::Iv128(FixedLength::from(iv)),
            )
            .ok()?
            .len();
        plaintext.truncate(len);
        Some(plaintext)
    }
}

/// AES-GCM with a 128-bit tag (RFC 7518 5.3).
struct Gcm(&'static aws_lc_rs::aead::Algorithm);

impl Gcm {
    fn key(&self, cek: &[u8]) -> Option<LessSafeKey> {
        UnboundKey::new(self.0, cek).ok().map(LessSafeKey::new)
    }
}

impl ContentCipher for Gcm {
    fn key_len(&self) -> usize {
        self.0.key_len()
    }

    fn iv_len(&self) -> usize {
        GCM_IV_LEN
    }

    fn seal(&self, cek: &[u8], iv: &[u8], aad: &[u8], plaintext: &[u8]) -> CryptoResult<Sealed> {
        let failed = || CryptoError::internal("content encryption failed");
        let key = self.key(cek).ok_or_else(failed)?;
        let nonce = Nonce::try_assume_unique_for_key(iv).map_err(|_| failed())?;
        let mut ciphertext = plaintext.to_vec();
        let tag = key
            .seal_in_place_separate_tag(nonce, Aad::from(aad), &mut ciphertext)
            .map_err(|_| failed())?;
        Ok(Sealed {
            ciphertext,
            tag: tag.as_ref().to_vec(),
        })
    }

    fn open(&self, cek: &[u8], iv: &[u8], aad: &[u8], sealed: &Sealed) -> Option<Vec<u8>> {
        let key = self.key(cek)?;
        let nonce = Nonce::try_assume_unique_for_key(iv).ok()?;
        let mut in_out = [sealed.ciphertext.as_slice(), &sealed.tag].concat();
        let len = key
            .open_in_place(nonce, Aad::from(aad), &mut in_out)
            .ok()?
            .len();
        in_out.truncate(len);
        Some(in_out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7518 appendix B.1: `AES_128_CBC_HMAC_SHA_256`.
    const KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const PLAINTEXT: &str = "A cipher system must not be required to be secret, and it must be able to fall into the hands of the enemy without inconvenience";
    const IV: &str = "1af38c2dc2b96ffdd86694092341bc04";
    const AAD: &str = "The second principle of Auguste Kerckhoffs";
    const CIPHERTEXT: &str = "c80edfa32ddf39d5ef00c0b468834279a2e46a1b8049f792f76bfe54b903a9c9\
        a94ac9b47ad2655c5f10f9aef71427e2fc6f9b3f399a221489f16362c7032336\
        09d45ac69864e3321cf82935ac4096c86e133314c54019e8ca7980dfa4b9cf1b\
        384c486f3a54c51078158ee5d79de59fbd34d848b3d69550a67646344427ade5\
        4b8851ffb598f7f80074b9473c82e2db";
    const TAG: &str = "652c3fa36b0a7c5b3219fab3a30bc1c4";

    fn decoded(hex: &str) -> Vec<u8> {
        let digits: Vec<char> = hex.chars().filter(char::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(&pair.iter().collect::<String>(), 16).unwrap())
            .collect()
    }

    #[test]
    fn cbc_hmac_matches_the_rfc_vector() {
        let cipher = cipher(ContentEncryptionAlgorithm::A128CbcHs256);
        let sealed = cipher
            .seal(
                &decoded(KEY),
                &decoded(IV),
                AAD.as_bytes(),
                PLAINTEXT.as_bytes(),
            )
            .unwrap();
        assert_eq!(sealed.ciphertext, decoded(CIPHERTEXT));
        assert_eq!(sealed.tag, decoded(TAG));
        assert_eq!(
            cipher.open(&decoded(KEY), &decoded(IV), AAD.as_bytes(), &sealed),
            Some(PLAINTEXT.as_bytes().to_vec())
        );
        let changed = Sealed {
            tag: [&sealed.tag[1..], &[0]].concat(),
            ..sealed
        };
        assert_eq!(
            cipher.open(&decoded(KEY), &decoded(IV), AAD.as_bytes(), &changed),
            None
        );
    }

    #[test]
    fn every_cipher_opens_what_it_sealed_for_the_same_aad_only() {
        for enc in ContentEncryptionAlgorithm::ALL {
            let cipher = cipher(enc);
            let cek = vec![3; cipher.key_len()];
            let iv = vec![5; cipher.iv_len()];
            let sealed = cipher.seal(&cek, &iv, b"aad", b"content").unwrap();
            assert_eq!(
                cipher.open(&cek, &iv, b"aad", &sealed),
                Some(b"content".to_vec()),
                "{enc:?}"
            );
            assert_eq!(cipher.open(&cek, &iv, b"other", &sealed), None, "{enc:?}");
        }
    }
}

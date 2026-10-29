use kc_model::AssertionCipher;
use kc_xmlsec::DataEncryption;

pub(crate) const fn assertion_cipher(method: DataEncryption) -> AssertionCipher {
    match method {
        DataEncryption::Aes128Gcm => AssertionCipher::Aes128Gcm,
        DataEncryption::Aes192Gcm => AssertionCipher::Aes192Gcm,
        DataEncryption::Aes256Gcm => AssertionCipher::Aes256Gcm,
    }
}

pub(crate) const fn data_encryption(cipher: AssertionCipher) -> DataEncryption {
    match cipher {
        AssertionCipher::Aes128Gcm => DataEncryption::Aes128Gcm,
        AssertionCipher::Aes192Gcm => DataEncryption::Aes192Gcm,
        AssertionCipher::Aes256Gcm => DataEncryption::Aes256Gcm,
    }
}

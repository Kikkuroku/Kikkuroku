use kc_crypto::base64;
use kc_crypto::x509::Certificate;

use crate::build::ElementBuilder;
use crate::vocabulary::{DSIG_NAMESPACE, dsig, prefix};

/// `ds:KeyInfo` naming a key `name` when given, with its `certificate`.
pub fn key_info(name: Option<&str>, certificate: &Certificate) -> ElementBuilder {
    let ds = |local| ElementBuilder::new(DSIG_NAMESPACE, prefix::DSIG, local);
    ElementBuilder::new(DSIG_NAMESPACE, prefix::DSIG, dsig::KEY_INFO)
        .with_children(name.map(|name| ds(dsig::KEY_NAME).with_text(name)))
        .with_child(
            ds(dsig::X509_DATA)
                .with_child(ds(dsig::X509_CERTIFICATE).with_text(base64(certificate.der()))),
        )
}

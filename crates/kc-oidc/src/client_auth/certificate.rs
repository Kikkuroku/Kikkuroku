use async_trait::async_trait;
use kc_crypto::x509::{CertificateChain, DistinguishedName, KeyPurpose, SubjectAltName};
use kc_model::{CertificateIdentity, Client, JwksSource};
use url::Url;

use super::assertion::client_keys;
use super::{AuthContext, ClientCredentials, CredentialCheck};
use crate::error::{OAuthResult, Reason};
use crate::single_use::UsedUp;

/// The request's certificate chain, for a client that names itself by `client_id` alone.
fn presented<'a>(
    presented: &ClientCredentials,
    ctx: &AuthContext<'a>,
) -> OAuthResult<&'a CertificateChain> {
    let ClientCredentials::Identifier(_) = presented else {
        return Err(Reason::ClientCertificateRequired.into());
    };
    ctx.certificate
        .ok_or_else(|| Reason::ClientCertificateRequired.into())
}

/// `tls_client_auth`: a certificate from a trusted authority (when the server trusts some)
/// naming the client.
#[async_trait]
impl CredentialCheck for CertificateIdentity {
    async fn check(
        &self,
        _: &Client,
        credentials: &ClientCredentials,
        ctx: &AuthContext<'_>,
    ) -> OAuthResult<UsedUp> {
        let chain = presented(credentials, ctx)?;
        if let Some(trust) = ctx.trust {
            trust
                .verify(chain, ctx.now, KeyPurpose::ClientAuth)
                .map_err(|_| Reason::UntrustedClientCertificate)?;
        }
        let leaf = chain.leaf();
        let alternatives = leaf.alt_names();
        let matched = match self {
            Self::SubjectDn(subject) => subject
                .parse::<DistinguishedName>()
                .is_ok_and(|subject| subject == *leaf.subject()),
            Self::SanDns(name) => alternatives.contains(&SubjectAltName::Dns(name.clone())),
            Self::SanUri(uri) => alternatives.iter().any(|name| {
                matches!(name, SubjectAltName::Uri(value) if Url::parse(value).is_ok_and(|value| value == *uri))
            }),
            Self::SanIp(address) => alternatives.contains(&SubjectAltName::Ip(*address)),
            Self::SanEmail(email) => alternatives.contains(&SubjectAltName::Email(email.clone())),
        };
        if matched && leaf.validity().contains(ctx.now) {
            Ok(UsedUp::default())
        } else {
            Err(Reason::ClientCertificateMismatch.into())
        }
    }
}

/// `self_signed_tls_client_auth`: a certificate valid now and registered in the `x5c` of one
/// of the client's keys.
pub(crate) struct SelfSigned<'a>(pub(crate) &'a JwksSource);

#[async_trait]
impl CredentialCheck for SelfSigned<'_> {
    async fn check(
        &self,
        _: &Client,
        credentials: &ClientCredentials,
        ctx: &AuthContext<'_>,
    ) -> OAuthResult<UsedUp> {
        let leaf = presented(credentials, ctx)?.leaf();
        let registered = client_keys(self.0, ctx.jwks, |keys| {
            keys.keys
                .iter()
                .filter_map(|key| key.x5c.as_ref())
                .any(|chain| chain.leaf().thumbprint() == leaf.thumbprint())
        })
        .await?;
        if registered && leaf.validity().contains(ctx.now) {
            Ok(UsedUp::default())
        } else {
            Err(Reason::ClientCertificateMismatch.into())
        }
    }
}

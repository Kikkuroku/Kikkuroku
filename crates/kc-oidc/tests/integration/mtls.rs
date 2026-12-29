use kc_core::{default_keys, provision_tenant};
use kc_crypto::JwkSet;
use kc_crypto::x509::{Certificate, CertificateChain, TrustAnchors};
use kc_model::{
    CertificateIdentity, Client, ClientAuthentication, ClientId, JwksSource, Realm, RealmId,
    Tenant, TenantId, Timestamp,
};
use kc_oidc::client_auth::{AuthContext, ClientCredentials, NoRemoteJwks, authenticate_client};
use kc_oidc::vocabulary::param;
use kc_oidc::{OAuthResult, Params, Reason};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    SanType,
};

const ROOT: &str = "Example Root CA";
const OTHER_ROOT: &str = "Other Root CA";
const CLIENT_HOST: &str = "client.example.com";
const OTHER_HOST: &str = "other.example.com";
const CLIENT_SUBJECT: &str = "CN=client.example.com";
const BANK: &str = "bank";

/// A key with its certificate, which can issue others when it is an authority.
struct Issued {
    params: CertificateParams,
    key: KeyPair,
    certificate: Certificate,
}

impl Issued {
    fn self_signed(params: CertificateParams) -> Self {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let issued = params.self_signed(&key).unwrap();
        Self {
            certificate: Certificate::from_der(issued.der()).unwrap(),
            params,
            key,
        }
    }

    fn issue(&self, params: CertificateParams) -> Self {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let issued = params
            .signed_by(&key, &Issuer::from_params(&self.params, &self.key))
            .unwrap();
        Self {
            certificate: Certificate::from_der(issued.der()).unwrap(),
            params,
            key,
        }
    }
}

fn named(common_name: &str, is_ca: IsCa) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.is_ca = is_ca;
    params
}

fn authority(common_name: &str) -> Issued {
    Issued::self_signed(named(
        common_name,
        IsCa::Ca(BasicConstraints::Unconstrained),
    ))
}

fn client_params() -> CertificateParams {
    let mut params = named(CLIENT_HOST, IsCa::ExplicitNoCa);
    params.subject_alt_names = vec![SanType::DnsName(CLIENT_HOST.try_into().unwrap())];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params
}

struct Fixture {
    store: MemoryStore,
    tenant: Tenant,
    realm: Realm,
}

impl Fixture {
    async fn new() -> Self {
        let store = MemoryStore::new();
        let now = Timestamp::now();
        let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
        let realm_id = RealmId::generate();
        let keys = default_keys(tenant.context().realm(realm_id), now)
            .await
            .unwrap();
        let (tenant, realm) =
            provision_tenant(&store, tenant, realm_id, "main".parse().unwrap(), keys)
                .await
                .unwrap();
        Self {
            store,
            tenant,
            realm,
        }
    }

    /// The client `bank`, authenticating as `authentication` says.
    async fn client(&self, authentication: ClientAuthentication) {
        let client = Client::new(
            ClientId::generate(),
            self.realm.context(),
            BANK.parse().unwrap(),
        )
        .with_authentication(authentication);
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        tx.clients().create(client).await.unwrap();
        tx.commit().await.unwrap();
    }

    async fn authenticate(
        &self,
        credentials: &[(&str, &str)],
        certificate: Option<&CertificateChain>,
        trust: Option<&TrustAnchors>,
    ) -> OAuthResult<Client> {
        let params = Params::parse(
            credentials
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        )?;
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let ctx = AuthContext {
            tx: tx.as_ref(),
            realm: self.realm.context(),
            audiences: &[],
            jwks: &NoRemoteJwks,
            now: Timestamp::now(),
            certificate,
            trust,
        };
        let authenticated =
            authenticate_client(&ClientCredentials::extract(None, &params)?, &ctx).await;
        tx.rollback().await.unwrap();
        authenticated
    }
}

fn refused(result: OAuthResult<Client>) -> Reason {
    result.unwrap_err().reason().clone()
}

#[tokio::test]
async fn tls_client_auth_certificates_name_the_client() {
    let f = Fixture::new().await;
    let root = authority(ROOT);
    let other_root = authority(OTHER_ROOT);
    let chain = CertificateChain::from(root.issue(client_params()).certificate);
    let trusted = TrustAnchors::new(vec![root.certificate.clone()]).unwrap();
    let foreign = TrustAnchors::new(vec![other_root.certificate.clone()]).unwrap();
    let identifying = [(param::CLIENT_ID, BANK)];

    f.client(ClientAuthentication::TlsClientAuth(
        CertificateIdentity::SubjectDn(CLIENT_SUBJECT.to_owned()),
    ))
    .await;
    assert!(
        f.authenticate(&identifying, Some(&chain), Some(&trusted))
            .await
            .is_ok()
    );
    assert!(
        f.authenticate(&identifying, Some(&chain), None)
            .await
            .is_ok()
    );
    assert_eq!(
        refused(
            f.authenticate(&identifying, Some(&chain), Some(&foreign))
                .await
        ),
        Reason::UntrustedClientCertificate
    );
    assert_eq!(
        refused(f.authenticate(&identifying, None, Some(&trusted)).await),
        Reason::ClientCertificateRequired
    );
}

#[tokio::test]
async fn tls_client_auth_matches_subject_alternative_names() {
    for (host, accepted) in [(CLIENT_HOST, true), (OTHER_HOST, false)] {
        let f = Fixture::new().await;
        let root = authority(ROOT);
        let chain = CertificateChain::from(root.issue(client_params()).certificate);
        f.client(ClientAuthentication::TlsClientAuth(
            CertificateIdentity::SanDns(host.to_owned()),
        ))
        .await;
        let outcome = f
            .authenticate(&[(param::CLIENT_ID, BANK)], Some(&chain), None)
            .await;
        if accepted {
            assert!(outcome.is_ok());
        } else {
            assert_eq!(refused(outcome), Reason::ClientCertificateMismatch);
        }
    }
}

#[tokio::test]
async fn self_signed_certificates_are_found_in_the_client_keys() {
    let f = Fixture::new().await;
    let registered = Issued::self_signed(client_params()).certificate;
    let stranger = Issued::self_signed(client_params()).certificate;
    let key = registered
        .public_jwk()
        .unwrap()
        .with_x5c(CertificateChain::from(registered.clone()))
        .unwrap();
    let keys = serde_json::to_string(&JwkSet { keys: vec![key] }).unwrap();
    f.client(ClientAuthentication::SelfSignedTlsClientAuth(
        JwksSource::Inline(keys),
    ))
    .await;
    let identifying = [(param::CLIENT_ID, BANK)];
    let presented = CertificateChain::from(registered);
    assert!(
        f.authenticate(&identifying, Some(&presented), None)
            .await
            .is_ok()
    );
    assert_eq!(
        refused(
            f.authenticate(&identifying, Some(&CertificateChain::from(stranger)), None)
                .await
        ),
        Reason::ClientCertificateMismatch
    );
}

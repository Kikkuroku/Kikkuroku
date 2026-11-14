mod address;
mod failure;
mod mime;
mod trust;

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use kc_model::duration::seconds;
use kc_model::realm::{SmtpAuth, SmtpEncryption, SmtpSettings, SmtpTokenGrant};
use kc_net::Destinations;
use lettre::address::Address;
use lettre::transport::smtp::authentication::{Credentials, Mechanism};
use lettre::transport::smtp::client::{CertificateStore, Tls, TlsParameters};
use lettre::transport::smtp::{AsyncSmtpTransportBuilder, Error as SmtpError};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use crate::error::{EmailError, EmailErrorKind, EmailResult};
use crate::message::Email;
use crate::sender::{EmailSender, SenderSource};
use crate::token::{NoSmtpTokens, Renewal, SmtpTokens};

pub use self::trust::TrustAnchors;

const CONNECT_TIMEOUT: Duration = seconds(10);

/// Sends every realm's e-mails through the SMTP server of its mail settings.
#[derive(Clone)]
pub struct SmtpSenders {
    pub timeouts: Timeouts,
    /// Where `XOAUTH2` access tokens come from.
    pub tokens: Arc<dyn SmtpTokens>,
    pub trust: TrustAnchors,
    /// The addresses servers may have.
    pub destinations: Destinations,
}

impl Default for SmtpSenders {
    fn default() -> Self {
        Self {
            timeouts: Timeouts::default(),
            tokens: Arc::new(NoSmtpTokens),
            trust: TrustAnchors::default(),
            destinations: Destinations::default(),
        }
    }
}

impl fmt::Debug for SmtpSenders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpSenders")
            .field("timeouts", &self.timeouts)
            .field("trust", &self.trust)
            .field("destinations", &self.destinations)
            .finish_non_exhaustive()
    }
}

impl SenderSource for SmtpSenders {
    fn sender(&self, settings: &SmtpSettings) -> EmailResult<Arc<dyn EmailSender>> {
        SmtpSender::configured(settings, self)
            .map(|sender| Arc::new(sender) as Arc<dyn EmailSender>)
    }
}
const DELIVERY_TIMEOUT: Duration = seconds(30);

/// Time limits of one exchange with the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// Opening the TCP connection.
    pub connect: Duration,
    /// The whole exchange: connecting, TLS, authentication and the mail transaction.
    pub delivery: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: CONNECT_TIMEOUT,
            delivery: DELIVERY_TIMEOUT,
        }
    }
}

/// Sends through the SMTP server of one realm's mail settings, one connection per e-mail.
///
/// The connection goes to an address the senders' destinations allow; server certificates are
/// verified for the host against the Mozilla root store and the senders' trust anchors.
/// Credentials are only
/// accepted together with an encrypted connection; `Debug` output never contains them. An
/// `XOAUTH2` login the server refuses is tried once more with a fresh token.
pub struct SmtpSender {
    host: String,
    port: u16,
    encryption: SmtpEncryption,
    tls: Tls,
    login: Login,
    envelope_from: Option<Address>,
    timeouts: Timeouts,
    destinations: Destinations,
}

/// How the sender authenticates.
enum Login {
    Anonymous,
    Password(Credentials),
    OAuth2 {
        username: String,
        grant: SmtpTokenGrant,
        tokens: Arc<dyn SmtpTokens>,
    },
}

/// The credentials of one connection.
enum Authentication {
    Password(Credentials),
    Bearer(Credentials),
}

impl SmtpSender {
    pub fn new(settings: &SmtpSettings) -> EmailResult<Self> {
        Self::configured(settings, &SmtpSenders::default())
    }

    /// The sender for `settings` with the time limits, token source, trust anchors and
    /// destinations of `senders`; refused without encryption when the destinations refuse it.
    pub fn configured(settings: &SmtpSettings, senders: &SmtpSenders) -> EmailResult<Self> {
        senders
            .destinations
            .admit(&settings.host, settings.encryption != SmtpEncryption::None)
            .map_err(address::unreachable)?;
        let envelope_from = settings
            .envelope_from
            .as_ref()
            .map(mime::address)
            .transpose()?;
        Ok(Self {
            host: settings.host.clone(),
            port: settings.port,
            encryption: settings.encryption,
            tls: tls(settings, &senders.trust)?,
            login: login(settings, senders)?,
            envelope_from,
            timeouts: senders.timeouts,
            destinations: senders.destinations.clone(),
        })
    }

    /// Connects, negotiates TLS, authenticates and checks that the server answers `NOOP`,
    /// without sending an e-mail.
    pub async fn test_connection(&self) -> EmailResult<()> {
        self.exchange(|transport| async move { transport.test_connection().await })
            .await?
            .then_some(())
            .ok_or_else(|| EmailError::new(EmailErrorKind::Protocol, "the server ignored NOOP"))
    }

    /// Runs `exchange` on a connection authenticated as the settings say, again with a fresh
    /// token when the server refused an `XOAUTH2` login.
    async fn exchange<T, F, Fut>(&self, exchange: F) -> EmailResult<T>
    where
        F: Fn(AsyncSmtpTransport<Tokio1Executor>) -> Fut,
        Fut: Future<Output = Result<T, SmtpError>>,
    {
        let server = address::address(
            &self.destinations,
            &self.host,
            self.port,
            self.timeouts.connect,
        )
        .await?;
        let first = self.login.authentication(Renewal::Cached).await?;
        match within(
            self.timeouts.delivery,
            exchange(self.transport(server, first)),
        )
        .await
        {
            Err(err) if self.login.renews_after(&err) => {
                let fresh = self.login.authentication(Renewal::Fresh).await?;
                within(
                    self.timeouts.delivery,
                    exchange(self.transport(server, fresh)),
                )
                .await
            }
            result => result,
        }
    }

    fn transport(
        &self,
        server: IpAddr,
        authentication: Option<Authentication>,
    ) -> AsyncSmtpTransport<Tokio1Executor> {
        let builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(server.to_string())
            .port(self.port)
            .tls(self.tls.clone())
            .timeout(Some(self.timeouts.connect));
        match authentication {
            Some(authentication) => authentication.apply(builder),
            None => builder,
        }
        .build()
    }
}

#[async_trait]
impl EmailSender for SmtpSender {
    async fn send(&self, email: &Email) -> EmailResult<()> {
        let message = &mime::message(email, self.envelope_from.as_ref())?;
        self.exchange(|transport| deliver(transport, message.clone()))
            .await
    }
}

async fn deliver(
    transport: AsyncSmtpTransport<Tokio1Executor>,
    message: Message,
) -> Result<(), SmtpError> {
    transport.send(message).await.map(|_| ())
}

impl Login {
    async fn authentication(&self, renewal: Renewal) -> EmailResult<Option<Authentication>> {
        Ok(match self {
            Self::Anonymous => None,
            Self::Password(credentials) => Some(Authentication::Password(credentials.clone())),
            Self::OAuth2 {
                username,
                grant,
                tokens,
            } => {
                let token = tokens.token(grant, renewal).await?;
                Some(Authentication::Bearer(Credentials::new(
                    username.clone(),
                    token.expose().to_owned(),
                )))
            }
        })
    }

    /// Whether `err` may pass with a fresh token: the server refused the `XOAUTH2` login.
    fn renews_after(&self, err: &EmailError) -> bool {
        matches!(self, Self::OAuth2 { .. }) && err.kind() == EmailErrorKind::Unauthenticated
    }
}

impl Authentication {
    fn apply(self, builder: AsyncSmtpTransportBuilder) -> AsyncSmtpTransportBuilder {
        match self {
            Self::Password(credentials) => builder.credentials(credentials),
            Self::Bearer(credentials) => builder
                .credentials(credentials)
                .authentication(vec![Mechanism::Xoauth2]),
        }
    }
}

impl fmt::Debug for SmtpSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpSender")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("encryption", &self.encryption)
            .field("timeouts", &self.timeouts)
            .finish_non_exhaustive()
    }
}

fn tls(settings: &SmtpSettings, trust: &TrustAnchors) -> EmailResult<Tls> {
    let parameters = || {
        trust
            .apply(
                TlsParameters::builder(settings.host.clone())
                    .certificate_store(CertificateStore::WebpkiRoots),
            )
            .build_rustls()
            .map_err(|err| EmailError::new(EmailErrorKind::Configuration, err))
    };
    match settings.encryption {
        SmtpEncryption::Tls => parameters().map(Tls::Wrapper),
        SmtpEncryption::StartTls => parameters().map(Tls::Required),
        SmtpEncryption::None => Ok(Tls::None),
    }
}

fn login(settings: &SmtpSettings, senders: &SmtpSenders) -> EmailResult<Login> {
    match (&settings.auth, settings.encryption) {
        (None, _) => Ok(Login::Anonymous),
        (Some(_), SmtpEncryption::None) => Err(EmailError::new(
            EmailErrorKind::Configuration,
            "credentials are only sent over an encrypted connection",
        )),
        (Some(SmtpAuth::Password { username, password }), _) => Ok(Login::Password(
            Credentials::new(username.clone(), password.expose().to_owned()),
        )),
        (Some(SmtpAuth::OAuth2 { username, grant }), _) => Ok(Login::OAuth2 {
            username: username.clone(),
            grant: grant.clone(),
            tokens: Arc::clone(&senders.tokens),
        }),
    }
}

async fn within<T>(
    limit: Duration,
    exchange: impl Future<Output = Result<T, SmtpError>>,
) -> EmailResult<T> {
    tokio::time::timeout(limit, exchange)
        .await
        .map_err(|elapsed| EmailError::new(EmailErrorKind::Timeout, elapsed))?
        .map_err(failure::classify)
}

#[cfg(test)]
mod tests {
    use kc_model::Secret;
    use kc_net::Plaintext;

    use super::*;

    const TOKEN: &str = "token";

    /// Answers with one token and remembers the last renewal it was asked for.
    #[derive(Default)]
    struct LastRenewal(std::sync::Mutex<Option<Renewal>>);

    #[async_trait]
    impl SmtpTokens for LastRenewal {
        async fn token(&self, _: &SmtpTokenGrant, renewal: Renewal) -> EmailResult<Secret> {
            *self.0.lock().unwrap() = Some(renewal);
            Ok(Secret::new(TOKEN))
        }
    }

    fn oauth2(tokens: Arc<dyn SmtpTokens>) -> Login {
        Login::OAuth2 {
            username: "mailer".to_owned(),
            grant: SmtpTokenGrant {
                token_url: "https://login.example.com/token".parse().unwrap(),
                client_id: "mailer".to_owned(),
                client_secret: Secret::new("secret"),
                scope: None,
            },
            tokens,
        }
    }

    fn error(kind: EmailErrorKind) -> EmailError {
        EmailError::new(kind, "refused")
    }

    #[test]
    fn servers_without_encryption_are_refused_where_the_destinations_refuse_them() {
        let settings = |encryption| SmtpSettings {
            host: "mail.example.com".to_owned(),
            port: 587,
            encryption,
            auth: None,
            from: "noreply@example.com".parse().unwrap(),
            from_display_name: None,
            reply_to: None,
            envelope_from: None,
        };
        let refusing = SmtpSenders {
            destinations: Destinations::default().with_plaintext(Plaintext::Refused),
            ..SmtpSenders::default()
        };
        let refused = SmtpSender::configured(&settings(SmtpEncryption::None), &refusing)
            .err()
            .map(|error| error.kind());
        assert_eq!(refused, Some(EmailErrorKind::Configuration));
        for encryption in [SmtpEncryption::Tls, SmtpEncryption::StartTls] {
            assert!(SmtpSender::configured(&settings(encryption), &refusing).is_ok());
        }
        assert!(
            SmtpSender::configured(&settings(SmtpEncryption::None), &SmtpSenders::default())
                .is_ok()
        );
    }

    #[test]
    fn only_refused_oauth2_logins_are_retried() {
        let oauth2 = oauth2(Arc::new(NoSmtpTokens));
        let password = Login::Password(Credentials::new("mailer".to_owned(), "pw".to_owned()));
        assert!(oauth2.renews_after(&error(EmailErrorKind::Unauthenticated)));
        assert!(!oauth2.renews_after(&error(EmailErrorKind::Rejected)));
        assert!(!oauth2.renews_after(&error(EmailErrorKind::Unsupported)));
        assert!(!password.renews_after(&error(EmailErrorKind::Unauthenticated)));
    }

    #[tokio::test]
    async fn oauth2_logins_authenticate_with_a_bearer_token_of_the_asked_renewal() {
        let tokens = Arc::new(LastRenewal::default());
        let login = oauth2(tokens.clone());

        let authentication = login.authentication(Renewal::Fresh).await.unwrap();

        assert!(matches!(
            authentication,
            Some(Authentication::Bearer(credentials))
                if credentials == Credentials::new("mailer".to_owned(), TOKEN.to_owned())
        ));
        assert_eq!(*tokens.0.lock().unwrap(), Some(Renewal::Fresh));
    }
}

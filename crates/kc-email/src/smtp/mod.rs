mod failure;
mod mime;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use kc_model::duration::seconds;
use kc_model::realm::{SmtpEncryption, SmtpSettings};
use lettre::address::Address;
use lettre::transport::smtp::Error as SmtpError;
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{CertificateStore, Tls, TlsParameters};
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};

use crate::error::{EmailError, EmailErrorKind, EmailResult};
use crate::message::Email;
use crate::sender::{EmailSender, SenderSource};

const CONNECT_TIMEOUT: Duration = seconds(10);

/// Sends every realm's e-mails through the SMTP server of its mail settings.
#[derive(Debug, Clone, Copy, Default)]
pub struct SmtpSenders {
    pub timeouts: Timeouts,
}

impl SenderSource for SmtpSenders {
    fn sender(&self, settings: &SmtpSettings) -> EmailResult<Arc<dyn EmailSender>> {
        SmtpSender::with_timeouts(settings, self.timeouts)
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
/// Server certificates are verified against the Mozilla root store. Credentials are only
/// accepted together with an encrypted connection; `Debug` output never contains them.
pub struct SmtpSender {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    envelope_from: Option<Address>,
    timeouts: Timeouts,
    host: String,
    port: u16,
    encryption: SmtpEncryption,
}

impl SmtpSender {
    pub fn new(settings: &SmtpSettings) -> EmailResult<Self> {
        Self::with_timeouts(settings, Timeouts::default())
    }

    pub fn with_timeouts(settings: &SmtpSettings, timeouts: Timeouts) -> EmailResult<Self> {
        let builder =
            AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(settings.host.as_str())
                .port(settings.port)
                .tls(tls(settings)?)
                .timeout(Some(timeouts.connect));
        let transport = match credentials(settings)? {
            Some(credentials) => builder.credentials(credentials),
            None => builder,
        }
        .build();
        let envelope_from = settings
            .envelope_from
            .as_ref()
            .map(mime::address)
            .transpose()?;
        Ok(Self {
            transport,
            envelope_from,
            timeouts,
            host: settings.host.clone(),
            port: settings.port,
            encryption: settings.encryption,
        })
    }

    /// Connects, negotiates TLS, authenticates and checks that the server answers `NOOP`,
    /// without sending an e-mail.
    pub async fn test_connection(&self) -> EmailResult<()> {
        within(self.timeouts.delivery, self.transport.test_connection())
            .await?
            .then_some(())
            .ok_or_else(|| EmailError::new(EmailErrorKind::Protocol, "the server ignored NOOP"))
    }
}

#[async_trait]
impl EmailSender for SmtpSender {
    async fn send(&self, email: &Email) -> EmailResult<()> {
        let message = mime::message(email, self.envelope_from.as_ref())?;
        within(self.timeouts.delivery, self.transport.send(message))
            .await
            .map(|_| ())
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

fn tls(settings: &SmtpSettings) -> EmailResult<Tls> {
    let parameters = || {
        TlsParameters::builder(settings.host.clone())
            .certificate_store(CertificateStore::WebpkiRoots)
            .build_rustls()
            .map_err(|err| EmailError::new(EmailErrorKind::Configuration, err))
    };
    match settings.encryption {
        SmtpEncryption::Tls => parameters().map(Tls::Wrapper),
        SmtpEncryption::StartTls => parameters().map(Tls::Required),
        SmtpEncryption::None => Ok(Tls::None),
    }
}

fn credentials(settings: &SmtpSettings) -> EmailResult<Option<Credentials>> {
    match (&settings.auth, settings.encryption) {
        (None, _) => Ok(None),
        (Some(_), SmtpEncryption::None) => Err(EmailError::new(
            EmailErrorKind::Configuration,
            "credentials are only sent over an encrypted connection",
        )),
        (Some(auth), SmtpEncryption::Tls | SmtpEncryption::StartTls) => Ok(Some(Credentials::new(
            auth.username.clone(),
            auth.password.expose().to_owned(),
        ))),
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

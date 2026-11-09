//! The SMTP adapter against a real server: Mailpit in a container, read back through its API.

use std::time::Duration;

use kc_email::{
    Content, Email, EmailErrorKind, EmailSender, HeaderText, Mailbox, SmtpSender, SmtpSenders,
    TrustAnchors,
};
use kc_model::Secret;
use kc_model::realm::{SmtpAuth, SmtpEncryption, SmtpSettings};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use serde_json::Value;
use testcontainers_modules::testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers_modules::testcontainers::runners::AsyncRunner;
use testcontainers_modules::testcontainers::{ContainerAsync, GenericImage, ImageExt};
use tokio::io::AsyncBufReadExt;

use crate::local;

const IMAGE: &str = "axllent/mailpit";
const TAG: &str = "v1.27";
const READY: &str = "accessible via";
const SMTP_PORT: u16 = 1025;
const API_PORT: u16 = 8025;
const MESSAGES: &str = "/api/v1/messages";
const MESSAGE: &str = "/api/v1/message/";
const CERT_PATH: &str = "/certs/cert.pem";
const KEY_PATH: &str = "/certs/key.pem";
const SERVER_NAME: &str = "localhost";
const STARTUP: Duration = Duration::from_secs(60);
/// What an SMTP server greets with.
const GREETING: &str = "220";
/// How long a held connection shows a TLS listener waiting for the client's hello.
const HELD: Duration = Duration::from_millis(200);
const POLL: Duration = Duration::from_millis(100);

const FROM: &str = "noreply@example.com";
const FROM_NAME: &str = "ACME";
const TO: &str = "user@example.com";
const REPLY_TO: &str = "support@example.com";
const BOUNCES: &str = "bounce@example.com";
const SUBJECT: &str = "Verify your email";
const TEXT: &str = "Open the link to verify your email.";
const HTML: &str = "<p>Open the link to verify your email.</p>";
const USERNAME: &str = "mailer";
const PASSWORD: &str = "hunter2";

/// How the server takes connections.
#[derive(Debug, Clone, Copy)]
enum Security {
    Plain,
    StartTls,
    ImplicitTls,
}

/// A certificate authority and a server certificate for [`SERVER_NAME`] it issued, as PEM.
struct Pki {
    authority: String,
    certificate: String,
    key: String,
}

fn pki() -> Pki {
    let authority_key = KeyPair::generate().unwrap();
    let mut authority = CertificateParams::new(Vec::<String>::new()).unwrap();
    authority.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let authority_certificate = authority.self_signed(&authority_key).unwrap();
    let issuer = Issuer::new(authority, authority_key);
    let key = KeyPair::generate().unwrap();
    let certificate = CertificateParams::new(vec![SERVER_NAME.to_owned()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    Pki {
        authority: authority_certificate.pem(),
        certificate: certificate.pem(),
        key: key.serialize_pem(),
    }
}

/// Mailpit's command-line flags.
mod flag {
    pub(super) const TLS_CERT: &str = "--smtp-tls-cert";
    pub(super) const TLS_KEY: &str = "--smtp-tls-key";
    pub(super) const AUTH_ACCEPT_ANY: &str = "--smtp-auth-accept-any";
    pub(super) const REQUIRE_STARTTLS: &str = "--smtp-require-starttls";
    pub(super) const REQUIRE_TLS: &str = "--smtp-require-tls";
}

/// The flags of a server with the test certificate, accepting any credentials and requiring
/// TLS the way `required` says.
fn tls_args(required: &'static str) -> [&'static str; 6] {
    [
        flag::TLS_CERT,
        CERT_PATH,
        flag::TLS_KEY,
        KEY_PATH,
        flag::AUTH_ACCEPT_ANY,
        required,
    ]
}

struct Mailpit {
    _container: ContainerAsync<GenericImage>,
    host: String,
    smtp: u16,
    api: String,
}

async fn mailpit(security: Security, pki: &Pki) -> Mailpit {
    let image = GenericImage::new(IMAGE, TAG)
        .with_exposed_port(SMTP_PORT.tcp())
        .with_exposed_port(API_PORT.tcp())
        .with_wait_for(WaitFor::message_on_either_std(READY));
    let request = match security {
        Security::Plain => image.with_cmd(Vec::<String>::new()),
        Security::StartTls => image.with_cmd(tls_args(flag::REQUIRE_STARTTLS)),
        Security::ImplicitTls => image.with_cmd(tls_args(flag::REQUIRE_TLS)),
    };
    let container = request
        .with_copy_to(CERT_PATH, pki.certificate.clone().into_bytes())
        .with_copy_to(KEY_PATH, pki.key.clone().into_bytes())
        .with_startup_timeout(STARTUP)
        .start()
        .await
        .expect("start Mailpit");
    let host = container.get_host().await.unwrap().to_string();
    let smtp = container.get_host_port_ipv4(SMTP_PORT).await.unwrap();
    listening(&host, smtp).await;
    let api_port = container.get_host_port_ipv4(API_PORT).await.unwrap();
    Mailpit {
        api: format!("http://{host}:{api_port}"),
        _container: container,
        host,
        smtp,
    }
}

/// Waits until Mailpit's SMTP listener is up: the log line marking it ready can come first, and
/// the container's port accepts connections before anything inside does. It is up once it
/// greets, or, with implicit TLS, holds the connection waiting for the client's hello.
async fn listening(host: &str, port: u16) {
    let deadline = tokio::time::Instant::now() + STARTUP;
    loop {
        let up = match tokio::net::TcpStream::connect((host, port)).await {
            Ok(stream) => {
                let mut line = String::new();
                let mut reader = tokio::io::BufReader::new(stream);
                match tokio::time::timeout(HELD, reader.read_line(&mut line)).await {
                    Ok(Ok(read)) => read > 0 && line.starts_with(GREETING),
                    Ok(Err(_)) => false,
                    Err(_) => true,
                }
            }
            Err(_) => false,
        };
        if up {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Mailpit's SMTP listener did not come up"
        );
        tokio::time::sleep(POLL).await;
    }
}

impl Mailpit {
    fn settings(&self, security: Security) -> SmtpSettings {
        let address = |raw: &str| kc_model::Email::parse(raw).unwrap();
        let (encryption, auth) = match security {
            Security::Plain => (SmtpEncryption::None, None),
            Security::StartTls | Security::ImplicitTls => (
                match security {
                    Security::ImplicitTls => SmtpEncryption::Tls,
                    _ => SmtpEncryption::StartTls,
                },
                Some(SmtpAuth::Password {
                    username: USERNAME.to_owned(),
                    password: Secret::new(PASSWORD),
                }),
            ),
        };
        SmtpSettings {
            host: SERVER_NAME.to_owned(),
            port: self.smtp,
            encryption,
            auth,
            from: address(FROM),
            from_display_name: Some(FROM_NAME.to_owned()),
            reply_to: Some(address(REPLY_TO)),
            envelope_from: Some(address(BOUNCES)),
        }
    }

    /// The messages the server holds, newest first, each as the API details it.
    async fn messages(&self) -> Vec<Value> {
        let http = reqwest::Client::new();
        let get = |path: String| {
            let http = http.clone();
            async move {
                http.get(path)
                    .send()
                    .await
                    .unwrap()
                    .json::<Value>()
                    .await
                    .unwrap()
            }
        };
        let listed = get(format!("{}{MESSAGES}", self.api)).await;
        let mut messages = Vec::new();
        for summary in listed["messages"].as_array().unwrap() {
            let id = summary["ID"].as_str().unwrap();
            messages.push(get(format!("{}{MESSAGE}{id}", self.api)).await);
        }
        messages
    }
}

fn email(settings: &SmtpSettings) -> Email {
    Email::from_realm(
        settings,
        Mailbox::new(kc_model::Email::parse(TO).unwrap()),
        Content {
            subject: HeaderText::new(SUBJECT),
            text: TEXT.to_owned(),
            html: HTML.to_owned(),
        },
    )
}

fn trusting(pki: &Pki) -> SmtpSenders {
    SmtpSenders {
        trust: TrustAnchors::from_pem(pki.authority.as_bytes()).unwrap(),
        ..local()
    }
}

/// Whether `message` is the one [`email`] sends, with its envelope and both bodies.
fn arrived_whole(message: &Value) -> bool {
    message["Subject"] == SUBJECT
        && message["From"]["Address"] == FROM
        && message["From"]["Name"] == FROM_NAME
        && message["To"][0]["Address"] == TO
        && message["ReplyTo"][0]["Address"] == REPLY_TO
        && message["ReturnPath"] == BOUNCES
        && message["Text"]
            .as_str()
            .is_some_and(|text| text.contains(TEXT))
        && message["HTML"]
            .as_str()
            .is_some_and(|html| html.contains(HTML))
}

#[tokio::test]
async fn plain_connections_deliver_the_whole_message() {
    let pki = pki();
    let server = mailpit(Security::Plain, &pki).await;
    let settings = server.settings(Security::Plain);

    SmtpSender::configured(&settings, &local())
        .unwrap()
        .send(&email(&settings))
        .await
        .unwrap();

    let messages = server.messages().await;
    assert_eq!(messages.len(), 1);
    assert!(arrived_whole(&messages[0]), "{:#}", messages[0]);
    assert_eq!(server.host, SERVER_NAME);
}

#[tokio::test]
async fn starttls_servers_are_verified_against_the_trust_anchors() {
    let pki = pki();
    let server = mailpit(Security::StartTls, &pki).await;
    let settings = server.settings(Security::StartTls);

    let untrusted = SmtpSender::configured(&settings, &local())
        .unwrap()
        .send(&email(&settings))
        .await
        .unwrap_err();
    assert_eq!(untrusted.kind(), EmailErrorKind::Tls);
    assert!(!untrusted.is_transient());

    let sender = SmtpSender::configured(&settings, &trusting(&pki)).unwrap();
    sender.test_connection().await.unwrap();
    sender.send(&email(&settings)).await.unwrap();

    let messages = server.messages().await;
    assert_eq!(messages.len(), 1);
    assert!(arrived_whole(&messages[0]), "{:#}", messages[0]);
}

#[tokio::test]
async fn implicit_tls_authenticates_and_delivers() {
    let pki = pki();
    let server = mailpit(Security::ImplicitTls, &pki).await;
    let settings = server.settings(Security::ImplicitTls);
    let untrusted = SmtpSender::configured(&settings, &local())
        .unwrap()
        .send(&email(&settings))
        .await
        .unwrap_err();
    assert_eq!(untrusted.kind(), EmailErrorKind::Tls);
    assert!(!untrusted.is_transient());

    SmtpSender::configured(&settings, &trusting(&pki))
        .unwrap()
        .send(&email(&settings))
        .await
        .unwrap();

    assert_eq!(server.messages().await.len(), 1);
}

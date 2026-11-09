use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt;
use futures::future::ready;
use kc_email::{
    Audience, Content, Email, EmailErrorKind, EmailRenderer, EmailResult, EmailSender,
    EmailTemplates, HeaderText, Mailbox, Notice, Renewal, SmtpSender, SmtpSenders, SmtpTokens,
    Timeouts,
};
use kc_model::realm::{SmtpAuth, SmtpEncryption, SmtpSettings, SmtpTokenGrant};
use kc_model::{Locale, Realm, RealmId, Secret, StringMap, TenantContext, TenantId};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_stream::wrappers::LinesStream;

use crate::local;

const LOOPBACK: &str = "127.0.0.1";
const ANY_PORT: &str = "127.0.0.1:0";

/// A minimal SMTP server: enough of RFC 5321 for one plain-text mail transaction.
mod fake {
    use super::*;

    const GREETING: &str = "220 fake.test ESMTP\r\n";
    const EHLO_PLAIN: &str = "250 fake.test\r\n";
    const OK: &str = "250 2.0.0 OK\r\n";
    pub(super) const NO_SUCH_USER: &str = "550 5.1.1 No such user\r\n";
    pub(super) const AUTHENTICATION_REQUIRED: &str = "530 5.7.0 Authentication required\r\n";
    const START_MAIL_INPUT: &str = "354 End data with <CR><LF>.<CR><LF>\r\n";
    const QUEUED: &str = "250 2.0.0 Queued\r\n";
    const BYE: &str = "221 2.0.0 Bye\r\n";
    const END_OF_DATA: &str = ".";

    const EHLO: &str = "EHLO";
    const MAIL: &str = "MAIL";
    const RCPT: &str = "RCPT";
    const DATA: &str = "DATA";
    const QUIT: &str = "QUIT";
    const VERB_END: char = ' ';

    /// Replies that differ between scenarios.
    #[derive(Debug, Clone, Copy)]
    pub(super) struct Script {
        pub(super) ehlo: &'static str,
        pub(super) mail: &'static str,
        pub(super) rcpt: &'static str,
    }

    pub(super) const ACCEPT_ALL: Script = Script {
        ehlo: EHLO_PLAIN,
        mail: OK,
        rcpt: OK,
    };

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Phase {
        Commands,
        Data,
    }

    fn respond(phase: Phase, line: &str, script: Script) -> (Phase, Option<&'static str>) {
        match phase {
            Phase::Data if line == END_OF_DATA => (Phase::Commands, Some(QUEUED)),
            Phase::Data => (Phase::Data, None),
            Phase::Commands => match line.split(VERB_END).next().unwrap_or_default() {
                EHLO => (Phase::Commands, Some(script.ehlo)),
                MAIL => (Phase::Commands, Some(script.mail)),
                RCPT => (Phase::Commands, Some(script.rcpt)),
                DATA => (Phase::Data, Some(START_MAIL_INPUT)),
                QUIT => (Phase::Commands, Some(BYE)),
                _ => (Phase::Commands, Some(OK)),
            },
        }
    }

    /// Serves one connection and returns every line the client sent.
    pub(super) async fn serve(listener: TcpListener, script: Script) -> Vec<String> {
        let (socket, _) = listener.accept().await.unwrap();
        let (read, write) = socket.into_split();
        let writer = &Mutex::new(write);
        writer
            .lock()
            .await
            .write_all(GREETING.as_bytes())
            .await
            .unwrap();
        LinesStream::new(BufReader::new(read).lines())
            .filter_map(|line| ready(line.ok()))
            .scan(Phase::Commands, |phase, line| {
                let (next, reply) = respond(*phase, &line, script);
                *phase = next;
                ready(Some((line, reply)))
            })
            .then(|(line, reply)| async move {
                if let Some(reply) = reply {
                    // The client may hang up right after QUIT.
                    let _ = writer.lock().await.write_all(reply.as_bytes()).await;
                }
                line
            })
            .collect()
            .await
    }

    /// Accepts one connection and never answers.
    pub(super) async fn stay_silent(listener: TcpListener) -> usize {
        let (socket, _) = listener.accept().await.unwrap();
        LinesStream::new(BufReader::new(socket).lines())
            .count()
            .await
    }
}

async fn listener() -> (TcpListener, u16) {
    let listener = TcpListener::bind(ANY_PORT).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

fn address(raw: &str) -> kc_model::Email {
    kc_model::Email::parse(raw).unwrap()
}

fn settings(port: u16) -> SmtpSettings {
    SmtpSettings {
        host: LOOPBACK.to_owned(),
        port,
        encryption: SmtpEncryption::None,
        auth: None,
        from: address("noreply@example.com"),
        from_display_name: Some("ACME".to_owned()),
        reply_to: Some(address("support@example.com")),
        envelope_from: Some(address("bounce@example.com")),
    }
}

fn email(settings: &SmtpSettings) -> Email {
    Email::from_realm(
        settings,
        Mailbox::new(address("user@example.com")),
        Content {
            subject: HeaderText::new("Verify your email"),
            text: "Open the link to verify your email.".to_owned(),
            html: "<p>Open the link to verify your email.</p>".to_owned(),
        },
    )
}

fn has_line(transcript: &[String], expected: &str) -> bool {
    transcript.iter().any(|line| line == expected)
}

fn has_line_starting(transcript: &[String], prefix: &str) -> bool {
    transcript.iter().any(|line| line.starts_with(prefix))
}

#[tokio::test]
async fn delivers_the_message_with_envelope_headers_and_both_bodies() {
    let (listener, port) = listener().await;
    let server = tokio::spawn(fake::serve(listener, fake::ACCEPT_ALL));
    let settings = settings(port);

    SmtpSender::configured(&settings, &local())
        .unwrap()
        .send(&email(&settings))
        .await
        .unwrap();

    let transcript = server.await.unwrap();
    assert!(has_line_starting(&transcript, "EHLO "));
    assert!(has_line(&transcript, "MAIL FROM:<bounce@example.com>"));
    assert!(has_line(&transcript, "RCPT TO:<user@example.com>"));
    assert!(has_line(&transcript, "From: ACME <noreply@example.com>"));
    assert!(has_line(&transcript, "To: user@example.com"));
    assert!(has_line(&transcript, "Reply-To: support@example.com"));
    assert!(has_line(&transcript, "Subject: Verify your email"));
    assert!(has_line_starting(
        &transcript,
        "Content-Type: multipart/alternative;"
    ));
    assert!(has_line(
        &transcript,
        "Content-Type: text/plain; charset=utf-8"
    ));
    assert!(has_line(
        &transcript,
        "Content-Type: text/html; charset=utf-8"
    ));
    assert!(has_line(&transcript, "Open the link to verify your email."));
    assert!(has_line(
        &transcript,
        "<p>Open the link to verify your email.</p>"
    ));
    assert!(has_line(&transcript, "QUIT"));
}

#[tokio::test]
async fn sends_rendered_templates() {
    let (listener, port) = listener().await;
    let server = tokio::spawn(fake::serve(listener, fake::ACCEPT_ALL));
    let settings = settings(port);
    let realm = Realm::new(
        RealmId::generate(),
        TenantContext::new(TenantId::generate()),
        "main".parse().unwrap(),
    );
    let content = EmailTemplates::built_in()
        .unwrap()
        .render(
            Notice::TestConnection,
            Audience {
                realm: &realm,
                locale: &Locale::parse("en").unwrap(),
                texts: &StringMap::new(),
            },
        )
        .unwrap();
    let email = Email::from_realm(
        &settings,
        Mailbox::new(address("admin@example.com")),
        content,
    );

    SmtpSender::configured(&settings, &local())
        .unwrap()
        .send(&email)
        .await
        .unwrap();

    let transcript = server.await.unwrap();
    assert!(has_line(&transcript, "RCPT TO:<admin@example.com>"));
    assert!(has_line(&transcript, "Subject: [main] SMTP test message"));
    assert!(has_line(
        &transcript,
        "This is a test message from main. The mail settings work."
    ));
}

#[tokio::test]
async fn required_starttls_is_never_downgraded() {
    let (listener, port) = listener().await;
    let server = tokio::spawn(fake::serve(listener, fake::ACCEPT_ALL));
    let settings = SmtpSettings {
        encryption: SmtpEncryption::StartTls,
        auth: Some(SmtpAuth::Password {
            username: "mailer".to_owned(),
            password: Secret::new("hunter2"),
        }),
        ..settings(port)
    };

    let err = SmtpSender::configured(&settings, &local())
        .unwrap()
        .send(&email(&settings))
        .await
        .unwrap_err();

    assert_eq!(err.kind(), EmailErrorKind::Unsupported);
    assert!(!err.is_transient());
    let transcript = server.await.unwrap();
    assert!(has_line_starting(&transcript, "EHLO "));
    assert!(!has_line_starting(&transcript, "AUTH"));
    assert!(!has_line_starting(&transcript, "MAIL"));
    assert!(transcript.iter().all(|line| !line.contains("hunter2")));
}

#[tokio::test]
async fn refused_recipients_are_permanent_failures() {
    let (listener, port) = listener().await;
    let script = fake::Script {
        rcpt: fake::NO_SUCH_USER,
        ..fake::ACCEPT_ALL
    };
    let server = tokio::spawn(fake::serve(listener, script));
    let settings = settings(port);

    let err = SmtpSender::configured(&settings, &local())
        .unwrap()
        .send(&email(&settings))
        .await
        .unwrap_err();

    assert_eq!(err.kind(), EmailErrorKind::Rejected);
    assert!(!err.is_transient());
    assert!(!has_line(&server.await.unwrap(), "DATA"));
}

#[tokio::test]
async fn servers_requiring_authentication_refuse_anonymous_senders() {
    let (listener, port) = listener().await;
    let script = fake::Script {
        mail: fake::AUTHENTICATION_REQUIRED,
        ..fake::ACCEPT_ALL
    };
    let server = tokio::spawn(fake::serve(listener, script));
    let settings = settings(port);

    let err = SmtpSender::configured(&settings, &local())
        .unwrap()
        .send(&email(&settings))
        .await
        .unwrap_err();

    assert_eq!(err.kind(), EmailErrorKind::Unauthenticated);
    assert!(!err.is_transient());
    assert!(!has_line_starting(&server.await.unwrap(), "RCPT"));
}

#[tokio::test]
async fn servers_outside_the_allowed_networks_are_not_connected_to() {
    let (listener, port) = listener().await;
    let settings = settings(port);

    let err = SmtpSender::new(&settings)
        .unwrap()
        .send(&email(&settings))
        .await
        .unwrap_err();

    assert_eq!(err.kind(), EmailErrorKind::Configuration);
    let connected = tokio::time::timeout(Duration::from_millis(100), listener.accept()).await;
    assert!(connected.is_err(), "nothing connected");
}

#[tokio::test]
async fn silent_servers_time_out() {
    let (listener, port) = listener().await;
    let server = tokio::spawn(fake::stay_silent(listener));
    let settings = settings(port);
    let timeouts = Timeouts {
        delivery: Duration::from_millis(200),
        ..Timeouts::default()
    };

    let err = SmtpSender::configured(
        &settings,
        &SmtpSenders {
            timeouts,
            ..local()
        },
    )
    .unwrap()
    .send(&email(&settings))
    .await
    .unwrap_err();

    assert_eq!(err.kind(), EmailErrorKind::Timeout);
    assert!(err.is_transient());
    assert_eq!(server.await.unwrap(), 0);
}

#[tokio::test]
async fn unreachable_servers_are_transient_failures() {
    let (listener, port) = listener().await;
    drop(listener);
    let settings = settings(port);

    let err = SmtpSender::configured(&settings, &local())
        .unwrap()
        .send(&email(&settings))
        .await
        .unwrap_err();

    assert_eq!(err.kind(), EmailErrorKind::Unavailable);
    assert!(err.is_transient());
}

#[tokio::test]
async fn test_connection_checks_the_server_without_sending() {
    let (listener, port) = listener().await;
    let server = tokio::spawn(fake::serve(listener, fake::ACCEPT_ALL));

    SmtpSender::configured(&settings(port), &local())
        .unwrap()
        .test_connection()
        .await
        .unwrap();

    let transcript = server.await.unwrap();
    assert!(has_line(&transcript, "NOOP"));
    assert!(!has_line_starting(&transcript, "MAIL"));
}

#[test]
fn credentials_require_an_encrypted_connection() {
    let settings = SmtpSettings {
        auth: Some(SmtpAuth::Password {
            username: "mailer".to_owned(),
            password: Secret::new("hunter2"),
        }),
        ..settings(25)
    };

    let err = SmtpSender::configured(&settings, &local()).unwrap_err();

    assert_eq!(err.kind(), EmailErrorKind::Configuration);
    assert!(!err.to_string().contains("hunter2"));
}

#[test]
fn debug_output_omits_credentials() {
    let settings = SmtpSettings {
        encryption: SmtpEncryption::Tls,
        auth: Some(SmtpAuth::Password {
            username: "mailer".to_owned(),
            password: Secret::new("hunter2"),
        }),
        ..settings(465)
    };

    let debug = format!("{:?}", SmtpSender::configured(&settings, &local()).unwrap());

    assert!(debug.contains("127.0.0.1"));
    assert!(!debug.contains("hunter2"));
    assert!(!debug.contains("mailer"));
}

/// Hands out one token and records the renewals it was asked for.
#[derive(Default)]
struct CountingTokens {
    asked: std::sync::Mutex<Vec<Renewal>>,
}

const TOKEN: &str = "ya29.token";

#[async_trait]
impl SmtpTokens for CountingTokens {
    async fn token(&self, _: &SmtpTokenGrant, renewal: Renewal) -> EmailResult<Secret> {
        self.asked.lock().unwrap().push(renewal);
        Ok(Secret::new(TOKEN))
    }
}

fn oauth2(encryption: SmtpEncryption, port: u16) -> SmtpSettings {
    SmtpSettings {
        encryption,
        auth: Some(SmtpAuth::OAuth2 {
            username: "mailer@example.com".to_owned(),
            grant: SmtpTokenGrant {
                token_url: "https://login.example.com/token".parse().unwrap(),
                client_id: "mailer".to_owned(),
                client_secret: Secret::new("client-secret"),
                scope: Some("https://outlook.office365.com/.default".to_owned()),
            },
        }),
        ..settings(port)
    }
}

#[test]
fn oauth2_requires_an_encrypted_connection() {
    let err = SmtpSender::configured(&oauth2(SmtpEncryption::None, 25), &local()).unwrap_err();

    assert_eq!(err.kind(), EmailErrorKind::Configuration);
}

#[tokio::test]
async fn oauth2_needs_a_token_source_before_connecting() {
    let (listener, port) = listener().await;
    drop(listener);
    let settings = oauth2(SmtpEncryption::Tls, port);

    let err = SmtpSender::configured(&settings, &local())
        .unwrap()
        .send(&email(&settings))
        .await
        .unwrap_err();

    assert_eq!(err.kind(), EmailErrorKind::Configuration);
}

#[tokio::test]
async fn oauth2_tokens_never_reach_a_server_without_starttls() {
    let (listener, port) = listener().await;
    let server = tokio::spawn(fake::serve(listener, fake::ACCEPT_ALL));
    let tokens = Arc::new(CountingTokens::default());
    let senders = SmtpSenders {
        tokens: tokens.clone(),
        ..local()
    };
    let settings = oauth2(SmtpEncryption::StartTls, port);

    let err = SmtpSender::configured(&settings, &senders)
        .unwrap()
        .send(&email(&settings))
        .await
        .unwrap_err();

    assert_eq!(err.kind(), EmailErrorKind::Unsupported);
    let transcript = server.await.unwrap();
    assert!(!has_line_starting(&transcript, "AUTH"));
    assert!(transcript.iter().all(|line| !line.contains(TOKEN)));
    assert_eq!(*tokens.asked.lock().unwrap(), [Renewal::Cached]);
}

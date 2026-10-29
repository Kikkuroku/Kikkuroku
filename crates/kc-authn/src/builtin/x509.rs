use async_trait::async_trait;
use kc_crypto::x509::{Certificate, SubjectAltName};
use kc_model::vocabulary::authenticator::{config, x509_lookup, x509_mapping};
use kc_model::{AttributeName, Email, StringMap, User, Username};
use kc_storage::{Page as Paging, UserQuery};

use crate::config::{ConfigEntries, ConfigError, StepConfig, check_config};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Outcome, Page};
use crate::provider::{Authenticator, StepContext};
use crate::vocabulary::field;

/// Signs the user in with the browser's TLS client certificate: a part of the certificate
/// names the user, found by username or e-mail or by an attribute, after the user confirms
/// unless the step says otherwise. Without a certificate, or one naming nobody, the step does
/// not apply.
#[derive(Debug, Clone, Copy, Default)]
pub struct X509Username;

/// Which part of the certificate names the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MappingSource {
    SubjectEmail,
    SubjectCommonName,
    SanEmail,
    SubjectDn,
    SerialNumber,
    Thumbprint,
}

/// How that name finds the user.
#[derive(Debug, Clone, PartialEq, Eq)]
enum UserLookup {
    UsernameOrEmail,
    Attribute(AttributeName),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CertificateLogin {
    source: MappingSource,
    lookup: UserLookup,
    confirm: bool,
}

impl StepConfig for CertificateLogin {
    fn parse(config: Option<&StringMap>) -> Result<Self, ConfigError> {
        let entries = ConfigEntries::of(config);
        let source = entries
            .parsed(config::MAPPING_SOURCE, |value| match value {
                x509_mapping::SUBJECT_EMAIL => Ok(MappingSource::SubjectEmail),
                x509_mapping::SUBJECT_COMMON_NAME => Ok(MappingSource::SubjectCommonName),
                x509_mapping::SAN_EMAIL => Ok(MappingSource::SanEmail),
                x509_mapping::SUBJECT_DN => Ok(MappingSource::SubjectDn),
                x509_mapping::SERIAL_NUMBER => Ok(MappingSource::SerialNumber),
                x509_mapping::THUMBPRINT => Ok(MappingSource::Thumbprint),
                _ => Err(()),
            })?
            .unwrap_or(MappingSource::SubjectEmail);
        let lookup = match entries.optional(config::USER_LOOKUP) {
            None | Some(x509_lookup::USERNAME_OR_EMAIL) => UserLookup::UsernameOrEmail,
            Some(x509_lookup::ATTRIBUTE) => UserLookup::Attribute(
                entries.required_parsed(config::USER_ATTRIBUTE, AttributeName::parse)?,
            ),
            Some(_) => return Err(ConfigError::invalid(config::USER_LOOKUP)),
        };
        Ok(Self {
            source,
            lookup,
            confirm: entries.flag(config::CONFIRM, true)?,
        })
    }
}

impl MappingSource {
    /// The name `certificate` gives the user, if it has that part.
    fn name(self, certificate: &Certificate) -> Option<String> {
        match self {
            Self::SubjectEmail => certificate.subject().email_address().map(str::to_owned),
            Self::SubjectCommonName => certificate.subject().common_name().map(str::to_owned),
            Self::SanEmail => certificate.alt_names().iter().find_map(|name| match name {
                SubjectAltName::Email(email) => Some(email.clone()),
                _ => None,
            }),
            Self::SubjectDn => Some(certificate.subject().to_string()),
            Self::SerialNumber => Some(certificate.serial_number_hex()),
            Self::Thumbprint => Some(certificate.thumbprint().to_string()),
        }
    }
}

impl CertificateLogin {
    /// The enabled user the request's certificate names.
    async fn user(&self, ctx: &StepContext<'_>) -> AuthResult<Option<(String, User)>> {
        let Some(certificate) = ctx.request.client_certificate.as_ref() else {
            return Ok(None);
        };
        let Some(name) = self.source.name(certificate) else {
            return Ok(None);
        };
        let realm = ctx.realm.context();
        let users = ctx.tx.users();
        let found = match &self.lookup {
            UserLookup::UsernameOrEmail => match Username::parse(&name) {
                Ok(username) => match users.get_by_username(realm, &username).await? {
                    Some(user) => Some(user),
                    None => match Email::parse(&name) {
                        Ok(email) => users.get_by_email(realm, &email).await?,
                        Err(_) => None,
                    },
                },
                Err(_) => None,
            },
            UserLookup::Attribute(attribute) => {
                let query = UserQuery {
                    attributes: vec![(attribute.to_string(), name.clone())],
                    ..UserQuery::default()
                };
                let matching = users.search(realm, &query, Paging::ALL).await?;
                match matching.as_slice() {
                    [only] => Some(only.clone()),
                    _ => None,
                }
            }
        };
        Ok(found
            .filter(|user| user.enabled)
            .map(|user| (certificate.subject().to_string(), user)))
    }
}

#[async_trait]
impl Authenticator for X509Username {
    fn requires_user(&self) -> bool {
        false
    }

    fn check_config(&self, config: Option<&StringMap>) -> Result<(), ConfigError> {
        check_config::<CertificateLogin>(config)
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        let login = CertificateLogin::parse(ctx.config)?;
        Ok(match login.user(ctx).await? {
            None => Outcome::Attempted,
            Some((subject, user)) if login.confirm => Outcome::Challenge {
                page: Page::ConfirmCertificate {
                    subject,
                    username: user.username.to_string(),
                },
                notes: StringMap::new(),
            },
            Some((_, user)) => Outcome::Success(Some(user)),
        })
    }

    async fn action(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Outcome> {
        if form.get(field::CERTIFICATE) != Some(field::CERTIFICATE_CONTINUE) {
            return Ok(Outcome::Attempted);
        }
        let login = CertificateLogin::parse(ctx.config)?;
        Ok(login
            .user(ctx)
            .await?
            .map_or(Outcome::Attempted, |(_, user)| Outcome::Success(Some(user))))
    }
}

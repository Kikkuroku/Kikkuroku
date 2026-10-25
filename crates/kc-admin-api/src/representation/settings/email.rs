use kc_model::realm::{SmtpAuth, SmtpEncryption, SmtpSettings, SmtpTokenGrant};
use kc_model::validation::{FieldPath, Refused, Validated, validated, within};
use kc_model::{Email, Invalid, Realm, Secret};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::SettingsGroup;
use crate::violation::Refusal;
use crate::vocabulary::{field, settings};

/// How the realm sends e-mails.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct EmailSettingsRepresentation {
    /// `None`: the realm sends no e-mails.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smtp: Option<SmtpRepresentation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SmtpRepresentation {
    pub host: String,
    pub port: u16,
    pub encryption: SmtpEncryption,
    /// `None`: no authentication. Credentials need an encrypted connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<SmtpAuthRepresentation>,
    pub from: Email,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<Email>,
    /// Where bounces go; `from` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_from: Option<Email>,
}

/// How the realm authenticates to the SMTP server. Secrets are write-only: an update without
/// one keeps the stored secret only while the host, port, username and, for `oauth2`, the
/// token URL and client stay the same, so that no secret reaches a destination it was not
/// entered for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "mechanism", rename_all = "snake_case", deny_unknown_fields)]
pub enum SmtpAuthRepresentation {
    Password {
        username: String,
        /// Write-only.
        #[serde(default, skip_serializing)]
        password: Option<String>,
    },
    /// `XOAUTH2` with tokens from the client credentials grant at `tokenUrl`.
    #[serde(rename = "oauth2", rename_all = "camelCase")]
    OAuth2 {
        username: String,
        token_url: Url,
        client_id: String,
        /// Write-only.
        #[serde(default, skip_serializing)]
        client_secret: Option<String>,
        /// Space-separated scopes the token is asked for.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scope: Option<String>,
    },
}

impl SettingsGroup for EmailSettingsRepresentation {
    const SEGMENT: &'static str = settings::EMAIL;

    fn read(realm: &Realm) -> Self {
        Self {
            smtp: realm.email.as_ref().map(SmtpRepresentation::from),
        }
    }

    fn apply(self, realm: Realm) -> Validated<Realm> {
        let email = self
            .smtp
            .map(|smtp| {
                smtp.settings(realm.email.as_ref())
                    .map_err(|refusals| within(&FieldPath::from(field::SMTP), refusals))
            })
            .transpose()?;
        Ok(Realm { email, ..realm })
    }
}

impl SmtpRepresentation {
    /// The settings, with the secrets of `current` where they may be kept.
    fn settings(self, current: Option<&SmtpSettings>) -> Validated<SmtpSettings> {
        let same_server = current
            .filter(|current| current.host == self.host && current.port == self.port)
            .and_then(|current| current.auth.as_ref());
        let auth = self
            .auth
            .map(|auth| auth.with_secret(same_server))
            .transpose();
        let refusals = [
            self.host
                .trim()
                .is_empty()
                .then(|| Refused::new(field::HOST, Invalid::Required)),
            (self.port == 0).then(|| Refused::new(field::PORT, Invalid::NotPositive)),
            matches!(
                (&auth, self.encryption),
                (Ok(Some(_)), SmtpEncryption::None)
            )
            .then(|| Refused::new(field::AUTH, Refusal::PlaintextCredentials)),
            auth.as_ref().err().cloned(),
        ];
        validated(
            SmtpSettings {
                host: self.host,
                port: self.port,
                encryption: self.encryption,
                auth: auth.ok().flatten(),
                from: self.from,
                from_display_name: self.from_display_name,
                reply_to: self.reply_to,
                envelope_from: self.envelope_from,
            },
            refusals.into_iter().flatten(),
        )
    }
}

impl SmtpAuthRepresentation {
    /// The authentication, with the secret of `stored` when this one names none and keeps
    /// its destination.
    fn with_secret(self, stored: Option<&SmtpAuth>) -> Result<SmtpAuth, Refused> {
        match self {
            Self::Password { username, password } => {
                let kept = stored.and_then(|stored| match stored {
                    SmtpAuth::Password {
                        username: stored_username,
                        password,
                    } if *stored_username == username => Some(password),
                    _ => None,
                });
                let password = secret(password, kept, field::PASSWORD)?;
                Ok(SmtpAuth::Password {
                    username: required(username, field::USERNAME)?,
                    password,
                })
            }
            Self::OAuth2 {
                username,
                token_url,
                client_id,
                client_secret,
                scope,
            } => {
                let kept = stored.and_then(|stored| match stored {
                    SmtpAuth::OAuth2 {
                        username: stored_username,
                        grant,
                    } if *stored_username == username
                        && grant.token_url == token_url
                        && grant.client_id == client_id =>
                    {
                        Some(&grant.client_secret)
                    }
                    _ => None,
                });
                let client_secret = secret(client_secret, kept, field::CLIENT_SECRET)?;
                Ok(SmtpAuth::OAuth2 {
                    username: required(username, field::USERNAME)?,
                    grant: SmtpTokenGrant {
                        token_url,
                        client_id: required(client_id, field::CLIENT_ID)?,
                        client_secret,
                        scope: scope.filter(|scope| !scope.trim().is_empty()),
                    },
                })
            }
        }
    }
}

/// `given` unless it is empty, else `kept`; a field error at `auth.{member}` without either.
fn secret(given: Option<String>, kept: Option<&Secret>, member: &str) -> Result<Secret, Refused> {
    given
        .filter(|secret| !secret.is_empty())
        .map(Secret::new)
        .or_else(|| kept.cloned())
        .ok_or_else(|| Refused::new(FieldPath::from(field::AUTH).at(member), Invalid::Required))
}

/// `value` unless it is blank; a field error at `auth.{member}` otherwise.
fn required(value: String, member: &str) -> Result<String, Refused> {
    if value.trim().is_empty() {
        Err(Refused::new(
            FieldPath::from(field::AUTH).at(member),
            Invalid::Required,
        ))
    } else {
        Ok(value)
    }
}

impl From<&SmtpSettings> for SmtpRepresentation {
    fn from(settings: &SmtpSettings) -> Self {
        Self {
            host: settings.host.clone(),
            port: settings.port,
            encryption: settings.encryption,
            auth: settings.auth.as_ref().map(SmtpAuthRepresentation::from),
            from: settings.from.clone(),
            from_display_name: settings.from_display_name.clone(),
            reply_to: settings.reply_to.clone(),
            envelope_from: settings.envelope_from.clone(),
        }
    }
}

impl From<&SmtpAuth> for SmtpAuthRepresentation {
    fn from(auth: &SmtpAuth) -> Self {
        match auth {
            SmtpAuth::Password { username, .. } => Self::Password {
                username: username.clone(),
                password: None,
            },
            SmtpAuth::OAuth2 { username, grant } => Self::OAuth2 {
                username: username.clone(),
                token_url: grant.token_url.clone(),
                client_id: grant.client_id.clone(),
                client_secret: None,
                scope: grant.scope.clone(),
            },
        }
    }
}

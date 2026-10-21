use serde::{Deserialize, Serialize};

use crate::names::Email;
use crate::secret::Secret;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpSettings {
    pub host: String,
    pub port: u16,
    pub encryption: SmtpEncryption,
    pub auth: Option<SmtpAuth>,
    pub from: Email,
    pub from_display_name: Option<String>,
    pub reply_to: Option<Email>,
    pub envelope_from: Option<Email>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpEncryption {
    Tls,
    StartTls,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpAuth {
    pub username: String,
    pub password: Secret,
}

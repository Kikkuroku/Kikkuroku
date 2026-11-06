//! Temporary keys from STS for a web identity (`AssumeRoleWithWebIdentity`).

use chrono::{DateTime, Utc};
use kc_model::Secret;
use kc_xmlsec::{Document, Limits, parse};

use super::credentials::Keys;
use super::failure::{self, Failure};
use super::service::Service;
use crate::key_encryption::answer::Answer;
use super::vocabulary::{
    ACCESS_KEY_ID, ACTION, ASSUME_ROLE, CONTENT_TYPE_HEADER, ERROR_CODE, ERROR_MESSAGE, EXPIRATION,
    ROLE_ARN, SECRET_ACCESS_KEY, SESSION_NAME, SESSION_TOKEN, STS_CONTENT_TYPE, STS_VERSION,
    VERSION, WEB_IDENTITY_TOKEN,
};
use crate::config::AwsName;

/// Temporary keys, and when they expire.
pub(super) struct Assumed {
    pub(super) keys: Keys,
    pub(super) expiration: DateTime<Utc>,
}

/// The keys of `role` STS gives `token`'s holder for the session `session`.
pub(super) async fn assume_role(
    sts: &Service,
    role: &AwsName,
    session: &AwsName,
    token: &str,
    now: DateTime<Utc>,
) -> Result<Assumed, Failure> {
    let form = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            (ACTION, ASSUME_ROLE),
            (VERSION, STS_VERSION),
            (ROLE_ARN, role.as_str()),
            (SESSION_NAME, session.as_str()),
            (WEB_IDENTITY_TOKEN, token),
        ])
        .finish();
    let answer = sts
        .post(
            &[(CONTENT_TYPE_HEADER, STS_CONTENT_TYPE)],
            form.into_bytes(),
            None,
            now,
        )
        .await?;
    assumed(&answer)
}

/// The keys an answer of STS gives, or why it gives none.
fn assumed(answer: &Answer) -> Result<Assumed, Failure> {
    let document = parse(&answer.body, &Limits::default())
        .map_err(|error| Failure::Rejected(format!("{UNREADABLE}: {error}")))?;
    if !answer.status.is_success() {
        let code = text(&document, ERROR_CODE).unwrap_or_default();
        let message = text(&document, ERROR_MESSAGE).unwrap_or_default();
        return Err(failure::of(answer.status, &code, &message));
    }
    let required = |name: &str| {
        text(&document, name).ok_or_else(|| Failure::Rejected(format!("{MISSING} {name}")))
    };
    let expiration = DateTime::parse_from_rfc3339(&required(EXPIRATION)?)
        .map_err(|error| Failure::Rejected(format!("{UNREADABLE}: {error}")))?;
    Ok(Assumed {
        keys: Keys {
            access_key_id: Secret::new(required(ACCESS_KEY_ID)?),
            secret_access_key: Secret::new(required(SECRET_ACCESS_KEY)?),
            session_token: Some(Secret::new(required(SESSION_TOKEN)?)),
        },
        expiration: expiration.with_timezone(&Utc),
    })
}

/// The trimmed text of the first element named `local`.
fn text(document: &Document, local: &str) -> Option<String> {
    document
        .root()
        .descendants()
        .find(|element| element.name().local() == local)
        .map(|element| element.text().trim().to_owned())
}

const UNREADABLE: &str = "the answer of STS is unreadable";
const MISSING: &str = "the answer of STS lacks";

#[cfg(test)]
mod tests {
    use kc_crypto::Zeroizing;
    use reqwest::StatusCode;

    use super::*;

    fn answer(status: u16, xml: &str) -> Answer {
        Answer {
            status: StatusCode::from_u16(status).unwrap(),
            body: Zeroizing::new(xml.as_bytes().to_vec()),
        }
    }

    #[test]
    fn temporary_keys_are_read_from_the_answer() {
        let xml = r#"<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleWithWebIdentityResult>
    <Credentials>
      <SessionToken>FwoGZXIvYXdz</SessionToken>
      <SecretAccessKey>wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY</SecretAccessKey>
      <Expiration>2026-11-06T13:00:00Z</Expiration>
      <AccessKeyId>ASIAIOSFODNN7EXAMPLE</AccessKeyId>
    </Credentials>
  </AssumeRoleWithWebIdentityResult>
</AssumeRoleWithWebIdentityResponse>"#;
        let assumed = assumed(&answer(200, xml)).ok().unwrap();
        assert_eq!(assumed.keys.access_key_id.expose(), "ASIAIOSFODNN7EXAMPLE");
        assert_eq!(
            assumed.keys.session_token.as_ref().map(Secret::expose),
            Some("FwoGZXIvYXdz")
        );
        assert_eq!(assumed.expiration.to_rfc3339(), "2026-11-06T13:00:00+00:00");
    }

    #[test]
    fn refusals_are_told_by_their_code() {
        let xml = r#"<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <Error><Type>Sender</Type><Code>InvalidIdentityToken</Code><Message>expired</Message></Error>
</ErrorResponse>"#;
        let refused = assumed(&answer(400, xml)).err().unwrap();
        assert!(
            matches!(&refused, Failure::Rejected(reason) if reason.contains("InvalidIdentityToken: expired")),
            "{refused:?}"
        );
        let throttled = xml.replace("InvalidIdentityToken", "Throttling");
        assert!(matches!(
            assumed(&answer(503, &throttled)),
            Err(Failure::Unavailable(_))
        ));
        assert!(matches!(
            assumed(&answer(200, "<Response/>")),
            Err(Failure::Rejected(_))
        ));
    }
}

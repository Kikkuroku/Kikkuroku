use std::fmt;
use std::num::NonZeroU64;
use std::path::PathBuf;

use kc_model::Secret;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::{defaults, reference};

/// A key of AWS KMS, and how to reach it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AwsKmsConfig {
    /// The key: its id or ARN, an alias (`alias/kikkuroku`) or the alias's ARN.
    pub key: AwsName,
    /// The key's region.
    pub region: AwsRegion,
    /// The KMS endpoint, e.g. a VPC endpoint; `https://kms.<region>.amazonaws.com` by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<Url>,
    /// How the server signs in to AWS.
    pub credentials: AwsCredentialsConfig,
    /// A PEM file of the authorities trusted for the endpoints' certificates besides the
    /// system's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// Seconds a request to KMS or STS may take.
    #[serde(default = "timeout_secs")]
    pub timeout_secs: NonZeroU64,
}

/// Who calls KMS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum AwsCredentialsConfig {
    /// An access key, e.g. `env:AWS_SECRET_ACCESS_KEY` or `file:/run/secrets/aws-secret`.
    Keys {
        /// The access key's id.
        #[serde(deserialize_with = "reference::secret")]
        #[schemars(extend("x-secret" = true))]
        access_key_id: Secret,
        /// The access key's secret.
        #[serde(deserialize_with = "reference::secret")]
        #[schemars(extend("x-secret" = true))]
        secret_access_key: Secret,
        /// The token of temporary keys.
        #[serde(
            default,
            deserialize_with = "reference::optional_secret",
            skip_serializing_if = "Option::is_none"
        )]
        #[schemars(extend("x-secret" = true))]
        session_token: Option<Secret>,
    },
    /// Assumes `role_arn` with the web identity token in `token_file` (STS
    /// `AssumeRoleWithWebIdentity`), as service accounts of EKS do: the file is read at every
    /// renewal, and the temporary keys are renewed once two thirds of their life passed.
    WebIdentity {
        /// The ARN of the role to assume.
        role_arn: AwsName,
        /// The file holding the web identity token, e.g.
        /// `/var/run/secrets/eks.amazonaws.com/serviceaccount/token`.
        token_file: PathBuf,
        /// The name AWS records the session under.
        #[serde(default = "session_name")]
        session_name: AwsName,
        /// The STS endpoint; `https://sts.<region>.amazonaws.com` by default.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sts_endpoint: Option<Url>,
    },
}

const fn timeout_secs() -> NonZeroU64 {
    defaults::AWS_TIMEOUT_SECS
}

fn session_name() -> AwsName {
    AwsName(defaults::AWS_SESSION_NAME.to_owned())
}

/// A region of AWS, e.g. `eu-central-1`: lowercase ASCII letters, digits and `-`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "String", into = "String")]
pub struct AwsRegion(String);

impl AwsRegion {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AwsRegion {
    type Error = String;

    fn try_from(region: String) -> Result<Self, Self::Error> {
        let valid = (1..=MAX_REGION_CHARS).contains(&region.len())
            && region
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if valid {
            Ok(Self(region))
        } else {
            Err(format!("{INVALID_REGION} {MAX_REGION_CHARS} characters"))
        }
    }
}

impl From<AwsRegion> for String {
    fn from(region: AwsRegion) -> Self {
        region.0
    }
}

impl fmt::Display for AwsRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A key, role or session name of AWS: printable ASCII characters other than space.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "String", into = "String")]
pub struct AwsName(String);

impl AwsName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AwsName {
    type Error = String;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        let valid = (1..=MAX_NAME_CHARS).contains(&name.len())
            && name.bytes().all(|byte| byte.is_ascii_graphic());
        if valid {
            Ok(Self(name))
        } else {
            Err(format!("{INVALID_NAME} {MAX_NAME_CHARS} characters"))
        }
    }
}

impl From<AwsName> for String {
    fn from(name: AwsName) -> Self {
        name.0
    }
}

impl fmt::Display for AwsName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

const MAX_REGION_CHARS: usize = 32;
const MAX_NAME_CHARS: usize = 2048;
const INVALID_REGION: &str =
    "an AWS region is lowercase ASCII letters, digits and `-`, at least one and at most";
const INVALID_NAME: &str = "an AWS key, role or session name is printable ASCII characters other than space, at \
     least one and at most";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regions_and_names_are_checked() {
        assert!(AwsRegion::try_from("eu-central-1".to_owned()).is_ok());
        assert!(AwsRegion::try_from("EU-Central-1".to_owned()).is_err());
        assert!(AwsRegion::try_from(String::new()).is_err());
        assert!(AwsName::try_from("alias/kikkuroku".to_owned()).is_ok());
        assert!(AwsName::try_from("alias/kikku roku".to_owned()).is_err());
        assert!(AwsName::try_from(String::new()).is_err());
    }
}

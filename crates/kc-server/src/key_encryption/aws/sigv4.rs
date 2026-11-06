//! Signature Version 4 of AWS requests.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use kc_crypto::{hex, hmac_sha256, sha256_hex};
use url::Url;

use super::vocabulary::{
    ALGORITHM, AUTHORIZATION, DATE_FORMAT, DATE_HEADER, HOST, KEY_PREFIX, SCOPE_END, STAMP_FORMAT,
    TOKEN_HEADER,
};

const LINE: &str = "\n";
const SPACE: &str = " ";
const SCOPE_SEPARATOR: &str = "/";
const HEADER_SEPARATOR: &str = ";";
const PAIR_SEPARATOR: &str = "&";
const ASSIGNMENT: &str = "=";
const NAME_SEPARATOR: &str = ":";
/// Characters URI encoding keeps, besides ASCII letters and digits.
const UNRESERVED: &[u8] = b"-_.~";

/// Who signs: an access key, and the token of temporary ones.
#[derive(Clone, Copy)]
pub(super) struct Signer<'a> {
    pub(super) access_key_id: &'a str,
    pub(super) secret_access_key: &'a str,
    pub(super) session_token: Option<&'a str>,
}

/// What is signed: the request, its headers besides `host` and `x-amz-date` (names in lower
/// case), and its body.
#[derive(Clone, Copy)]
pub(super) struct Signed<'a> {
    pub(super) method: &'a str,
    pub(super) url: &'a Url,
    pub(super) headers: &'a [(&'a str, &'a str)],
    pub(super) payload: &'a [u8],
}

/// Where the request goes: a region and a service.
#[derive(Clone, Copy)]
pub(super) struct Scope<'a> {
    pub(super) region: &'a str,
    pub(super) service: &'a str,
}

/// The headers `request` carries besides `headers`: `x-amz-date`, the session token when there
/// is one, and `authorization`.
pub(super) fn signature_headers(
    request: Signed<'_>,
    signer: Signer<'_>,
    scope: Scope<'_>,
    at: DateTime<Utc>,
) -> Vec<(&'static str, String)> {
    let stamp = at.format(STAMP_FORMAT).to_string();
    let date = at.format(DATE_FORMAT).to_string();
    let added: Vec<(&'static str, String)> = [(DATE_HEADER, stamp.clone())]
        .into_iter()
        .chain(
            signer
                .session_token
                .map(|token| (TOKEN_HEADER, token.to_owned())),
        )
        .collect();
    let host = host(request.url);
    let headers = canonical_headers(
        request
            .headers
            .iter()
            .copied()
            .chain([(HOST, host.as_str())])
            .chain(added.iter().map(|(name, value)| (*name, value.as_str()))),
    );
    let signed_headers = headers
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(HEADER_SEPARATOR);
    let canonical = [
        request.method.to_owned(),
        canonical_path(request.url),
        canonical_query(request.url),
        headers
            .iter()
            .map(|(name, value)| [name.as_str(), NAME_SEPARATOR, value.as_str(), LINE].concat())
            .collect(),
        signed_headers.clone(),
        sha256_hex(request.payload),
    ]
    .join(LINE);
    let credential_scope =
        [date.as_str(), scope.region, scope.service, SCOPE_END].join(SCOPE_SEPARATOR);
    let to_sign = [
        ALGORITHM,
        stamp.as_str(),
        credential_scope.as_str(),
        sha256_hex(canonical.as_bytes()).as_str(),
    ]
    .join(LINE);
    let key = signing_key(signer.secret_access_key, &date, scope);
    let signature = hex(&hmac_sha256(&key, to_sign.as_bytes()));
    let authorization = format!(
        "{ALGORITHM} Credential={}/{credential_scope}, SignedHeaders={signed_headers}, \
         Signature={signature}",
        signer.access_key_id
    );
    added
        .into_iter()
        .chain([(AUTHORIZATION, authorization)])
        .collect()
}

/// The key deriving from `secret` for `date` (`YYYYMMDD`) and `scope`.
fn signing_key(secret: &str, date: &str, scope: Scope<'_>) -> Vec<u8> {
    [scope.region, scope.service, SCOPE_END].into_iter().fold(
        hmac_sha256([KEY_PREFIX, secret].concat().as_bytes(), date.as_bytes()),
        |key, part| hmac_sha256(&key, part.as_bytes()),
    )
}

/// The host and, unless it is the scheme's default, the port.
fn host(url: &Url) -> String {
    let name = url.host_str().unwrap_or_default();
    match url.port() {
        Some(port) => format!("{name}{NAME_SEPARATOR}{port}"),
        None => name.to_owned(),
    }
}

/// Names in lower case and values trimmed with inner runs of spaces as one, sorted by name.
fn canonical_headers<'a>(
    headers: impl Iterator<Item = (&'a str, &'a str)>,
) -> BTreeMap<String, String> {
    headers
        .map(|(name, value)| {
            (
                name.to_ascii_lowercase(),
                value.split_whitespace().collect::<Vec<_>>().join(SPACE),
            )
        })
        .collect()
}

fn canonical_path(url: &Url) -> String {
    let segments: Vec<String> = url
        .path_segments()
        .map(|segments| {
            segments
                .map(|segment| encoded(segment.as_bytes()))
                .collect()
        })
        .unwrap_or_default();
    [SCOPE_SEPARATOR, &segments.join(SCOPE_SEPARATOR)].concat()
}

/// The query's pairs encoded and sorted; repeated pairs stay.
fn canonical_query(url: &Url) -> String {
    let counted: BTreeMap<(String, String), usize> = url
        .query_pairs()
        .map(|(name, value)| (encoded(name.as_bytes()), encoded(value.as_bytes())))
        .fold(BTreeMap::new(), |counted, pair| {
            let times = counted.get(&pair).copied().unwrap_or_default();
            counted
                .into_iter()
                .chain([(pair, times.saturating_add(1))])
                .collect()
        });
    counted
        .iter()
        .flat_map(|((name, value), times)| {
            std::iter::repeat_n([name.as_str(), ASSIGNMENT, value.as_str()].concat(), *times)
        })
        .collect::<Vec<_>>()
        .join(PAIR_SEPARATOR)
}

/// `bytes` URI encoded as AWS does: unreserved characters kept, every other byte `%XX`.
fn encoded(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || UNRESERVED.contains(byte) {
                char::from(*byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";

    fn signer() -> Signer<'static> {
        Signer {
            access_key_id: "AKIDEXAMPLE",
            secret_access_key: SECRET,
            session_token: None,
        }
    }

    fn at() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2015, 8, 30, 12, 36, 0).unwrap()
    }

    fn authorization(method: &str, url: &str, headers: &[(&str, &str)], service: &str) -> String {
        let url = Url::parse(url).unwrap();
        let request = Signed {
            method,
            url: &url,
            headers,
            payload: b"",
        };
        let scope = Scope {
            region: "us-east-1",
            service,
        };
        signature_headers(request, signer(), scope, at())
            .into_iter()
            .find(|(name, _)| *name == AUTHORIZATION)
            .map(|(_, value)| value)
            .unwrap()
    }

    #[test]
    fn signing_keys_derive_as_aws_documents() {
        let scope = Scope {
            region: "us-east-1",
            service: "iam",
        };
        assert_eq!(
            hex(&signing_key(SECRET, "20120215", scope)),
            "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"
        );
    }

    #[test]
    fn requests_are_signed_as_the_signature_test_suite_expects() {
        let get = authorization("GET", "https://example.amazonaws.com/", &[], "service");
        assert_eq!(
            get,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
             SignedHeaders=host;x-amz-date, \
             Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
        let post = authorization("POST", "https://example.amazonaws.com/", &[], "service");
        assert!(
            post.ends_with(
                "Signature=5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"
            ),
            "{post}"
        );
    }

    #[test]
    fn queries_and_headers_are_canonical() {
        let listed = authorization(
            "GET",
            "https://iam.amazonaws.com/?Version=2010-05-08&Action=ListUsers",
            &[(
                "content-type",
                "application/x-www-form-urlencoded; charset=utf-8",
            )],
            "iam",
        );
        assert_eq!(
            listed,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, \
             SignedHeaders=content-type;host;x-amz-date, \
             Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }

    #[test]
    fn temporary_keys_sign_their_token() {
        let url = Url::parse("https://kms.eu-central-1.amazonaws.com/").unwrap();
        let request = Signed {
            method: "POST",
            url: &url,
            headers: &[],
            payload: b"{}",
        };
        let signer = Signer {
            session_token: Some("token"),
            ..signer()
        };
        let scope = Scope {
            region: "eu-central-1",
            service: "kms",
        };
        let headers = signature_headers(request, signer, scope, at());
        assert!(headers.contains(&(TOKEN_HEADER, "token".to_owned())));
        let authorization = &headers.last().unwrap().1;
        assert!(
            authorization.contains("SignedHeaders=host;x-amz-date;x-amz-security-token"),
            "{authorization}"
        );
    }

    #[test]
    fn paths_and_values_are_uri_encoded() {
        assert_eq!(encoded(b"alias/k k~"), "alias%2Fk%20k~");
        let url = Url::parse("https://example.amazonaws.com:8443/a/b").unwrap();
        assert_eq!(canonical_path(&url), "/a/b");
        assert_eq!(host(&url), "example.amazonaws.com:8443");
    }
}

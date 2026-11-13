//! Breached passwords from a Pwned Passwords range API: the first five hexadecimal digits of a
//! password's SHA-1 go out, and the answer lists the rest of every breached hash with that
//! prefix, padded with made-up ones counted zero.

use std::time::Duration;

use async_trait::async_trait;
use kc_core::BreachedPasswords;
use kc_crypto::sha1_hex_upper;

use crate::config::BreachedPasswordsConfig;
use crate::outbound;

/// The public range API.
const PUBLIC_RANGE_URL: &str = "https://api.pwnedpasswords.com/range/";
const PREFIX_LEN: usize = 5;
const COUNT_SEPARATOR: char = ':';
/// Asks for padding, so an observer cannot tell the prefix by the answer's size.
const PADDING_HEADER: &str = "Add-Padding";
const PADDING: &str = "true";
/// The count of a padding entry.
const NOT_BREACHED: &str = "0";

/// Asks a range API over HTTPS, without following redirects, within a time and size limit.
#[derive(Debug, Clone)]
pub(crate) struct PwnedPasswords {
    http: reqwest::Client,
    range_url: String,
    max_bytes: usize,
}

impl PwnedPasswords {
    pub(crate) fn new(config: &BreachedPasswordsConfig) -> reqwest::Result<Self> {
        Ok(Self {
            http: outbound::client(Duration::from_secs(config.timeout_secs.get()))?,
            range_url: config
                .range_url
                .as_ref()
                .map_or_else(|| PUBLIC_RANGE_URL.to_owned(), ToString::to_string),
            max_bytes: config.max_bytes,
        })
    }

    async fn range(&self, prefix: &str) -> Option<String> {
        let url = [self.range_url.as_str(), prefix].concat();
        let response = outbound::traced(self.http.get(&url))
            .header(PADDING_HEADER, PADDING)
            .send()
            .await
            .inspect_err(|err| tracing::warn!(%err, "the breached password source is unreachable"))
            .ok()?;
        let status = response.status();
        if !status.is_success() {
            tracing::warn!(%status, "the breached password source refused");
            return None;
        }
        let body = outbound::limited_body(response, self.max_bytes)
            .await
            .ok()?;
        String::from_utf8(body).ok()
    }
}

#[async_trait]
impl BreachedPasswords for PwnedPasswords {
    async fn breached(&self, password: &str) -> Option<bool> {
        let hash = sha1_hex_upper(password.as_bytes());
        let (prefix, suffix) = hash.split_at_checked(PREFIX_LEN)?;
        let range = self.range(prefix).await?;
        Some(listed(&range, suffix))
    }
}

/// Whether `range`, an answer of the range API, lists `suffix` as breached.
fn listed(range: &str, suffix: &str) -> bool {
    range
        .lines()
        .filter_map(|line| line.trim().split_once(COUNT_SEPARATOR))
        .any(|(listed, count)| listed.eq_ignore_ascii_case(suffix) && count.trim() != NOT_BREACHED)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUFFIX: &str = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    #[test]
    fn suffixes_count_when_listed_as_breached() {
        let range = format!("0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n{SUFFIX}:3861493\r\n");
        assert!(listed(&range, SUFFIX));
        assert!(listed(&range, &SUFFIX.to_lowercase()));
        assert!(!listed(&range, "00D4F6E8FA6EECAD2A3AA415EEC418D38EC"));
        let padded = format!("{SUFFIX}:0\r\n");
        assert!(!listed(&padded, SUFFIX), "padding is no breach");
        assert!(!listed("", SUFFIX));
    }
}

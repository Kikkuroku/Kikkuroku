//! What `User-Agent` headers say about the devices users sign in with.

use std::fmt;

use kc_model::UserAgent;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Tells devices apart by their user agent. Deployments with a fuller user agent database plug
/// theirs in through [`AccountState::with_devices`](crate::AccountState::with_devices).
pub trait DeviceDetector: Send + Sync + fmt::Debug {
    fn detect(&self, user_agent: &UserAgent) -> Device;
}

/// A device as its user agent describes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser: Option<Software>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Software>,
    pub form_factor: FormFactor,
}

/// A browser or an operating system.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Software {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FormFactor {
    Desktop,
    Mobile,
    Tablet,
    Unknown,
}

/// Recognises the common browsers and operating systems by the product tokens of their user
/// agents.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProductTokens;

impl DeviceDetector for ProductTokens {
    fn detect(&self, user_agent: &UserAgent) -> Device {
        let raw = user_agent.as_str();
        let os = OPERATING_SYSTEMS.iter().find_map(|rule| rule.detect(raw));
        Device {
            browser: BROWSERS.iter().find_map(|rule| rule.detect(raw)),
            form_factor: form_factor(raw, os.as_ref()),
            os,
        }
    }
}

/// Product tokens of user agents.
mod token {
    pub(super) const EDGE: &str = "Edg/";
    pub(super) const EDGE_ANDROID: &str = "EdgA/";
    pub(super) const EDGE_IOS: &str = "EdgiOS/";
    pub(super) const OPERA: &str = "OPR/";
    pub(super) const SAMSUNG: &str = "SamsungBrowser/";
    pub(super) const FIREFOX: &str = "Firefox/";
    pub(super) const FIREFOX_IOS: &str = "FxiOS/";
    pub(super) const CHROME_IOS: &str = "CriOS/";
    pub(super) const CHROMIUM: &str = "Chromium/";
    pub(super) const CHROME: &str = "Chrome/";
    pub(super) const SAFARI: &str = "Safari/";
    /// Safari's own version.
    pub(super) const VERSION: &str = "Version/";
    pub(super) const WINDOWS: &str = "Windows NT ";
    pub(super) const IOS: &str = "iPhone OS ";
    pub(super) const IPADOS: &str = "CPU OS ";
    pub(super) const ANDROID: &str = "Android ";
    pub(super) const MACOS: &str = "Mac OS X ";
    pub(super) const CHROMEOS: &str = "CrOS";
    pub(super) const LINUX: &str = "Linux";
    pub(super) const IPAD: &str = "iPad";
    pub(super) const IPHONE: &str = "iPhone";
    pub(super) const ANDROID_DEVICE: &str = "Android";
    pub(super) const MOBILE: &str = "Mobi";
    /// Separates the parts of Apple's version numbers (`17_1_2`).
    pub(super) const APPLE_VERSION_SEPARATOR: char = '_';
    pub(super) const VERSION_SEPARATOR: char = '.';
}

/// Names of the products recognised.
mod name {
    pub(super) const EDGE: &str = "Edge";
    pub(super) const OPERA: &str = "Opera";
    pub(super) const SAMSUNG: &str = "Samsung Internet";
    pub(super) const FIREFOX: &str = "Firefox";
    pub(super) const CHROME: &str = "Chrome";
    pub(super) const CHROMIUM: &str = "Chromium";
    pub(super) const SAFARI: &str = "Safari";
    pub(super) const WINDOWS: &str = "Windows";
    pub(super) const IOS: &str = "iOS";
    pub(super) const IPADOS: &str = "iPadOS";
    pub(super) const ANDROID: &str = "Android";
    pub(super) const MACOS: &str = "macOS";
    pub(super) const CHROMEOS: &str = "ChromeOS";
    pub(super) const LINUX: &str = "Linux";
}

/// A browser named by `token`, its version following `version_after`.
struct BrowserRule {
    token: &'static str,
    name: &'static str,
    version_after: &'static str,
}

impl BrowserRule {
    const fn new(token: &'static str, name: &'static str) -> Self {
        Self {
            token,
            name,
            version_after: token,
        }
    }

    fn detect(&self, raw: &str) -> Option<Software> {
        raw.contains(self.token).then(|| Software {
            name: self.name.to_owned(),
            version: version_after(raw, self.version_after),
        })
    }
}

/// Most specific first: Edge, Opera and Samsung Internet also send Chrome's token, and every
/// browser built on `WebKit` sends Safari's.
const BROWSERS: &[BrowserRule] = &[
    BrowserRule::new(token::EDGE, name::EDGE),
    BrowserRule::new(token::EDGE_ANDROID, name::EDGE),
    BrowserRule::new(token::EDGE_IOS, name::EDGE),
    BrowserRule::new(token::OPERA, name::OPERA),
    BrowserRule::new(token::SAMSUNG, name::SAMSUNG),
    BrowserRule::new(token::FIREFOX, name::FIREFOX),
    BrowserRule::new(token::FIREFOX_IOS, name::FIREFOX),
    BrowserRule::new(token::CHROME_IOS, name::CHROME),
    BrowserRule::new(token::CHROMIUM, name::CHROMIUM),
    BrowserRule::new(token::CHROME, name::CHROME),
    BrowserRule {
        token: token::SAFARI,
        name: name::SAFARI,
        version_after: token::VERSION,
    },
];

/// Where an operating system's version comes from.
#[derive(Clone, Copy)]
enum OsVersion {
    /// The version following the token.
    Following,
    /// Windows' kernel version, named by the release it belongs to.
    WindowsNt,
    Unnamed,
}

struct OsRule {
    token: &'static str,
    name: &'static str,
    version: OsVersion,
}

impl OsRule {
    fn detect(&self, raw: &str) -> Option<Software> {
        raw.contains(self.token).then(|| Software {
            name: self.name.to_owned(),
            version: match self.version {
                OsVersion::Following => version_after(raw, self.token),
                OsVersion::WindowsNt => version_after(raw, self.token).and_then(|kernel| {
                    WINDOWS_RELEASES
                        .iter()
                        .find(|(nt, _)| *nt == kernel)
                        .map(|(_, release)| (*release).to_owned())
                }),
                OsVersion::Unnamed => None,
            },
        })
    }
}

/// iOS and iPadOS before macOS, which their user agents mention; Android before Linux.
const OPERATING_SYSTEMS: &[OsRule] = &[
    OsRule {
        token: token::WINDOWS,
        name: name::WINDOWS,
        version: OsVersion::WindowsNt,
    },
    OsRule {
        token: token::IOS,
        name: name::IOS,
        version: OsVersion::Following,
    },
    OsRule {
        token: token::IPADOS,
        name: name::IPADOS,
        version: OsVersion::Following,
    },
    OsRule {
        token: token::ANDROID,
        name: name::ANDROID,
        version: OsVersion::Following,
    },
    OsRule {
        token: token::MACOS,
        name: name::MACOS,
        version: OsVersion::Following,
    },
    OsRule {
        token: token::CHROMEOS,
        name: name::CHROMEOS,
        version: OsVersion::Unnamed,
    },
    OsRule {
        token: token::LINUX,
        name: name::LINUX,
        version: OsVersion::Unnamed,
    },
];

/// Windows releases by kernel version; Windows 11 still reports 10.0.
const WINDOWS_RELEASES: &[(&str, &str)] =
    &[("10.0", "10"), ("6.3", "8.1"), ("6.2", "8"), ("6.1", "7")];

const DESKTOPS: &[&str] = &[name::WINDOWS, name::MACOS, name::CHROMEOS, name::LINUX];

/// The dotted version right after `token`, Apple's underscores read as dots.
fn version_after(raw: &str, token: &str) -> Option<String> {
    let (_, rest) = raw.split_once(token)?;
    let version: String = rest
        .chars()
        .take_while(|c| {
            c.is_ascii_digit()
                || *c == token::VERSION_SEPARATOR
                || *c == token::APPLE_VERSION_SEPARATOR
        })
        .map(|c| {
            if c == token::APPLE_VERSION_SEPARATOR {
                token::VERSION_SEPARATOR
            } else {
                c
            }
        })
        .collect();
    let version = version.trim_end_matches(token::VERSION_SEPARATOR);
    (!version.is_empty()).then(|| version.to_owned())
}

/// Tablets name themselves (iPad) or are Android devices without the mobile token.
fn form_factor(raw: &str, os: Option<&Software>) -> FormFactor {
    let android = raw.contains(token::ANDROID_DEVICE);
    let mobile = raw.contains(token::MOBILE);
    if raw.contains(token::IPAD) || (android && !mobile) {
        FormFactor::Tablet
    } else if mobile || raw.contains(token::IPHONE) {
        FormFactor::Mobile
    } else if os.is_some_and(|os| DESKTOPS.contains(&os.name.as_str())) {
        FormFactor::Desktop
    } else {
        FormFactor::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME_WINDOWS: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
        (KHTML, like Gecko) Chrome/120.0.6099.71 Safari/537.36";
    const EDGE_WINDOWS: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
        (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.2210.61";
    const SAFARI_IPHONE: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1_2 like Mac OS X) \
        AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1";
    const SAFARI_IPAD: &str = "Mozilla/5.0 (iPad; CPU OS 16_6 like Mac OS X) AppleWebKit/605.1.15 \
        (KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1";
    const FIREFOX_MAC: &str =
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:121.0) Gecko/20100101 Firefox/121.0";
    const CHROME_ANDROID: &str = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 \
        (KHTML, like Gecko) Chrome/120.0.6099.43 Mobile Safari/537.36";
    const SAMSUNG_TABLET: &str = "Mozilla/5.0 (Linux; Android 13; SM-X710) AppleWebKit/537.36 \
        (KHTML, like Gecko) SamsungBrowser/23.0 Chrome/115.0.0.0 Safari/537.36";
    const FIREFOX_LINUX: &str =
        "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0";
    const CURL: &str = "curl/8.5.0";

    fn detect(raw: &str) -> Device {
        ProductTokens.detect(&UserAgent::from_header(raw).unwrap())
    }

    fn software(name: &str, version: Option<&str>) -> Software {
        Software {
            name: name.to_owned(),
            version: version.map(str::to_owned),
        }
    }

    #[test]
    fn browsers_are_told_apart_by_their_most_specific_token() {
        let cases = [
            (CHROME_WINDOWS, name::CHROME, Some("120.0.6099.71")),
            (EDGE_WINDOWS, name::EDGE, Some("120.0.2210.61")),
            (SAFARI_IPHONE, name::SAFARI, Some("17.1")),
            (FIREFOX_MAC, name::FIREFOX, Some("121.0")),
            (CHROME_ANDROID, name::CHROME, Some("120.0.6099.43")),
            (SAMSUNG_TABLET, name::SAMSUNG, Some("23.0")),
        ];
        for (raw, browser, version) in cases {
            assert_eq!(
                detect(raw).browser,
                Some(software(browser, version)),
                "{raw}"
            );
        }
    }

    #[test]
    fn operating_systems_and_form_factors_follow_from_the_platform() {
        let cases = [
            (
                CHROME_WINDOWS,
                software(name::WINDOWS, Some("10")),
                FormFactor::Desktop,
            ),
            (
                SAFARI_IPHONE,
                software(name::IOS, Some("17.1.2")),
                FormFactor::Mobile,
            ),
            (
                SAFARI_IPAD,
                software(name::IPADOS, Some("16.6")),
                FormFactor::Tablet,
            ),
            (
                FIREFOX_MAC,
                software(name::MACOS, Some("10.15")),
                FormFactor::Desktop,
            ),
            (
                CHROME_ANDROID,
                software(name::ANDROID, Some("14")),
                FormFactor::Mobile,
            ),
            (
                SAMSUNG_TABLET,
                software(name::ANDROID, Some("13")),
                FormFactor::Tablet,
            ),
            (
                FIREFOX_LINUX,
                software(name::LINUX, None),
                FormFactor::Desktop,
            ),
        ];
        for (raw, os, form_factor) in cases {
            let device = detect(raw);
            assert_eq!(device.os, Some(os), "{raw}");
            assert_eq!(device.form_factor, form_factor, "{raw}");
        }
    }

    #[test]
    fn unknown_agents_say_nothing() {
        assert_eq!(
            detect(CURL),
            Device {
                browser: None,
                os: None,
                form_factor: FormFactor::Unknown,
            }
        );
    }
}

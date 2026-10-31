use std::fmt::{Debug, Display};
use std::str::FromStr;

use kc_model::{
    AcrValue, Alias, AttributeName, ClientIdentifier, DomainName, Email, GroupName, LdapDn, Locale,
    MapperName, MessageKey, PermissionName, PolicyName, ProviderId, RealmName, ResourceIndicator,
    RoleName, ScopeName, TenantName, Username, ValidationError, WebOrigin,
};
use proptest::prelude::*;
use serde::Serialize;
use serde::de::DeserializeOwned;

const WHITESPACE: &str = "[ \t\n\u{a0}\u{3000}]{0,3}";

trait Name:
    FromStr<Err = ValidationError> + Display + Debug + Clone + PartialEq + Serialize + DeserializeOwned
{
}

impl<T> Name for T where
    T: FromStr<Err = ValidationError>
        + Display
        + Debug
        + Clone
        + PartialEq
        + Serialize
        + DeserializeOwned
{
}

fn valid<T: Name>(pattern: &'static str) -> impl Strategy<Value = T> {
    pattern.prop_filter_map("not a valid name", |raw| raw.parse().ok())
}

/// Mostly well-formed input, mangled in case, plus arbitrary strings.
fn candidate(pattern: &'static str) -> impl Strategy<Value = String> {
    prop_oneof![
        pattern.prop_map(|raw| raw),
        pattern.prop_map(|raw| raw.to_uppercase()),
        any::<String>(),
    ]
}

fn round_trips<T: Name>(value: &T) -> Result<(), TestCaseError> {
    let shown = value.to_string();
    prop_assert_eq!(shown.parse::<T>(), Ok(value.clone()));
    let json = serde_json::to_string(value).map_err(|e| TestCaseError::fail(e.to_string()))?;
    prop_assert_eq!(&serde_json::from_str::<T>(&json).ok(), &Some(value.clone()));
    Ok(())
}

fn idempotent<T: Name>(raw: &str) -> Result<(), TestCaseError> {
    if let Ok(value) = raw.parse::<T>() {
        prop_assert_eq!(value.to_string().parse::<T>(), Ok(value));
    }
    Ok(())
}

fn trims<T: Name>(raw: &str, pad: &str) -> Result<(), TestCaseError> {
    prop_assert_eq!(format!("{pad}{raw}{pad}").parse::<T>(), raw.parse::<T>());
    Ok(())
}

fn case_insensitive<T: Name>(raw: &str) -> Result<(), TestCaseError> {
    let parsed = raw.parse::<T>();
    prop_assert_eq!(raw.to_ascii_uppercase().parse::<T>(), parsed.clone());
    if let Ok(value) = parsed {
        let shown = value.to_string();
        prop_assert_eq!(shown.to_lowercase(), shown);
    }
    Ok(())
}

fn is_dns_label(label: &str) -> bool {
    !label.is_empty() && !label.starts_with('-') && !label.ends_with('-')
}

macro_rules! name_properties {
    ($($module:ident: $name:ty = $pattern:literal $(, $lowercased:ident)?;)*) => {$(
        mod $module {
            use super::*;

            const PATTERN: &str = $pattern;

            proptest! {
                #[test]
                fn display_round_trips(value in valid::<$name>(PATTERN)) {
                    round_trips(&value)?;
                }

                #[test]
                fn parsing_is_idempotent(raw in candidate(PATTERN)) {
                    idempotent::<$name>(&raw)?;
                }

                #[test]
                fn surrounding_whitespace_is_ignored(raw in candidate(PATTERN), pad in WHITESPACE) {
                    trims::<$name>(&raw, &pad)?;
                }

                $(
                #[test]
                fn $lowercased(raw in candidate(PATTERN)) {
                    case_insensitive::<$name>(&raw)?;
                }
                )?
            }
        }
    )*};
}

name_properties! {
    tenant: TenantName = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", lowercased;
    realm: RealmName = "[A-Za-z0-9._-]{1,64}";
    client_id: ClientIdentifier = "[!-~]{1,64}";
    scope: ScopeName = "[!#-\\[\\]-~]{1,64}";
    alias: Alias = "[A-Za-z0-9._-]{1,64}";
    provider_id: ProviderId = "[A-Za-z0-9._-]{1,64}";
    attribute: AttributeName = "[A-Za-z0-9._-]{1,64}";
    role: RoleName = "[^\\p{Cc}\\p{Cf}]{1,40}";
    group: GroupName = "[^\\p{Cc}\\p{Cf}/]{1,40}";
    username: Username = "[^\\p{Cc}\\p{Cf}\\s]{1,40}", lowercased;
    email: Email = "[^\\p{Cc}\\p{Cf}\\s@]{1,20}@[^\\p{Cc}\\p{Cf}\\s@]{1,20}", lowercased;
    domain: DomainName = "[a-z0-9]([a-z0-9-]{0,8}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,8}[a-z0-9])?){0,4}\\.?", lowercased;
    locale: Locale = "[A-Za-z0-9]([A-Za-z0-9-]{0,10}[A-Za-z0-9])?";
    resource: ResourceIndicator = "(https://[a-z0-9]{1,10}(\\.[a-z]{2,5}){0,2}|urn:[a-z]{1,8}:[a-z0-9]{1,10})(/[A-Za-z0-9._~-]{0,10}){0,3}(\\?[a-z=&]{0,10})?";
}

proptest! {
    #[test]
    fn names_are_bounded(len in 1_usize..300) {
        let raw = "a".repeat(len);
        prop_assert_eq!(TenantName::parse(&raw).is_ok(), len <= 63);
        prop_assert_eq!(RealmName::parse(&raw).is_ok(), len <= 64);
        prop_assert_eq!(ClientIdentifier::parse(&raw).is_ok(), len <= 255);
        prop_assert_eq!(ScopeName::parse(&raw).is_ok(), len <= 128);
        prop_assert_eq!(Username::parse(&raw).is_ok(), len <= 255);
        prop_assert_eq!(Locale::parse(&raw).is_ok(), len <= 35);
    }

    #[test]
    fn dns_labels_never_have_edge_hyphens(raw in candidate("-?[a-z0-9-]{0,8}-?(\\.-?[a-z0-9-]{0,8}-?){0,3}")) {
        if let Ok(domain) = DomainName::parse(&raw) {
            prop_assert!(domain.as_str().split('.').all(is_dns_label));
        }
        if let Ok(tenant) = TenantName::parse(&raw) {
            prop_assert!(is_dns_label(tenant.as_str()));
        }
    }

    #[test]
    fn resource_indicators_are_absolute_uris_without_fragments(
        raw in prop_oneof!["[a-z]{1,6}:[ -~]{0,24}", any::<String>()],
    ) {
        if let Ok(resource) = ResourceIndicator::parse(&raw) {
            let uri = url::Url::parse(resource.as_str());
            prop_assert!(uri.is_ok_and(|uri| uri.fragment().is_none()), "{resource}");
            prop_assert!(resource.as_str().chars().all(|c| c.is_ascii_graphic()));
        }
    }

    #[test]
    fn web_origins_are_canonical(raw in prop_oneof![
        "(https?|ftp|HTTPS)://[A-Za-z0-9]{1,10}(\\.[a-z]{2,5}){0,2}(:[0-9]{1,5})?/?",
        any::<String>(),
    ], pad in WHITESPACE) {
        let parsed = WebOrigin::parse(&raw);
        prop_assert_eq!(WebOrigin::parse(&format!("{pad}{raw}{pad}")), parsed.clone());
        if let Ok(origin) = parsed {
            prop_assert_eq!(WebOrigin::parse(origin.as_str()), Ok(origin.clone()));
            prop_assert_eq!(origin.to_string(), origin.as_str());
            prop_assert!(!origin.as_str().ends_with('/'));
            let json = serde_json::to_string(&origin).unwrap();
            prop_assert_eq!(serde_json::from_str::<WebOrigin>(&json).unwrap(), origin);
        }
    }
}

/// C0 and C1 controls (`Cc`) and invisible formatting characters (`Cf`), such as NUL, escape
/// sequences, zero-width spaces and direction overrides.
const HOSTILE: &str = "[\\p{Cc}\\p{Cf}]";

proptest! {
    #[test]
    fn hostile_characters_are_refused_by_every_name(hostile in HOSTILE) {
        let inside = format!("a{hostile}b");
        let refusals = [
            TenantName::parse(&inside).is_err(),
            RealmName::parse(&inside).is_err(),
            ClientIdentifier::parse(&inside).is_err(),
            ScopeName::parse(&inside).is_err(),
            AcrValue::parse(&inside).is_err(),
            Alias::parse(&inside).is_err(),
            ProviderId::parse(&inside).is_err(),
            AttributeName::parse(&inside).is_err(),
            MessageKey::parse(&inside).is_err(),
            PolicyName::parse(&inside).is_err(),
            PermissionName::parse(&inside).is_err(),
            RoleName::parse(&inside).is_err(),
            MapperName::parse(&inside).is_err(),
            GroupName::parse(&inside).is_err(),
            Username::parse(&inside).is_err(),
            Email::parse(&format!("{inside}@example.test")).is_err(),
            DomainName::parse(&format!("{inside}.test")).is_err(),
            ResourceIndicator::parse(&format!("https://{inside}.test/")).is_err(),
            Locale::parse(&inside).is_err(),
            WebOrigin::parse(&format!("https://{inside}.test")).is_err(),
        ];
        prop_assert!(refusals.iter().all(|refused| *refused), "{hostile:?}: {refusals:?}");
    }

    #[test]
    fn distinguished_names_refuse_raw_control_characters(control in "\\p{Cc}") {
        let raw = format!("uid=a{control}b,dc=example");
        prop_assert!(LdapDn::parse(&raw).is_err());
        prop_assert!(LdapDn::parse("uid=a\\00b,dc=example").is_ok(), "escaped NUL");
    }
}

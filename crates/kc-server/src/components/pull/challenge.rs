const BEARER: &str = "bearer";
const BASIC: &str = "basic";
const REALM: &str = "realm";
const SERVICE: &str = "service";
const SCOPE: &str = "scope";
const SEPARATOR: char = ',';
const EQUALS: char = '=';
const QUOTE: char = '"';
const ESCAPE: char = '\\';

/// What a registry asks for in `WWW-Authenticate` (RFC 9110 section 11.6.1): a token from
/// `realm`, as the distribution specification's token authentication has it, or a user and
/// password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Challenge {
    Bearer {
        realm: String,
        service: Option<String>,
        scope: Option<String>,
    },
    Basic,
}

impl Challenge {
    pub(super) fn parse(header: &str) -> Option<Self> {
        let header = header.trim();
        let (scheme, parameters) = header.split_once(' ').unwrap_or((header, ""));
        if scheme.eq_ignore_ascii_case(BASIC) {
            return Some(Self::Basic);
        }
        if !scheme.eq_ignore_ascii_case(BEARER) {
            return None;
        }
        let parameters = self::parameters(parameters);
        let named = |name: &str| {
            parameters
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
        };
        Some(Self::Bearer {
            realm: named(REALM)?,
            service: named(SERVICE),
            scope: named(SCOPE),
        })
    }
}

/// `name=value` pairs separated by commas, names in lower case; values bare or quoted, with `\`
/// escaping the next character.
fn parameters(text: &str) -> Vec<(String, String)> {
    let mut parameters = Vec::new();
    let mut characters = text.chars().peekable();
    loop {
        while characters
            .next_if(|character| *character == SEPARATOR || character.is_whitespace())
            .is_some()
        {}
        let name: String = std::iter::from_fn(|| {
            characters.next_if(|character| *character != EQUALS && *character != SEPARATOR)
        })
        .collect();
        if name.trim().is_empty() {
            return parameters;
        }
        let value = if characters.next_if_eq(&EQUALS).is_none() {
            String::new()
        } else if characters.next_if_eq(&QUOTE).is_some() {
            let mut value = String::new();
            while let Some(character) = characters.next() {
                match character {
                    ESCAPE => value.extend(characters.next()),
                    QUOTE => break,
                    character => value.push(character),
                }
            }
            value
        } else {
            std::iter::from_fn(|| characters.next_if(|character| *character != SEPARATOR))
                .collect::<String>()
                .trim()
                .to_owned()
        };
        parameters.push((name.trim().to_lowercase(), value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_challenges_name_the_token_endpoint() {
        assert_eq!(
            Challenge::parse(
                r#"Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:acme/kafka-events:pull,push""#
            ),
            Some(Challenge::Bearer {
                realm: "https://ghcr.io/token".to_owned(),
                service: Some("ghcr.io".to_owned()),
                scope: Some("repository:acme/kafka-events:pull,push".to_owned()),
            })
        );
        assert_eq!(
            Challenge::parse(r#"bearer  Realm="https://r.example/t\"x", error=invalid_token"#),
            Some(Challenge::Bearer {
                realm: "https://r.example/t\"x".to_owned(),
                service: None,
                scope: None,
            })
        );
        assert_eq!(
            Challenge::parse(r#"Basic realm="Registry""#),
            Some(Challenge::Basic)
        );
        assert_eq!(Challenge::parse(r#"Bearer service="no realm""#), None);
        assert_eq!(Challenge::parse("Negotiate"), None);
    }
}

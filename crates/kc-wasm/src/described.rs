use crate::bindings::plugin::exports::kikkuroku::extension::plugin::Metadata;
use crate::error::{WasmError, WasmErrorKind, WasmResult};

/// Characters of the name and the version a component gives itself.
const NAME_CHARS: usize = 128;
/// Hosts a component may declare.
const HOSTS: usize = 64;
/// The length of a declared host: a DNS name's at most.
const HOST_BYTES: usize = 253;

/// Whether the host takes what a component told about itself: a name and a version on one
/// line, and at most `HOSTS` hosts of a DNS name's length.
pub(crate) fn checked(metadata: &Metadata) -> WasmResult<()> {
    let invalid = |message: String| Err(WasmError::new(WasmErrorKind::Invalid, message));
    let labelled = [("name", &metadata.name), ("version", &metadata.version)];
    if let Some((label, _)) = labelled
        .iter()
        .find(|(_, text)| text.chars().count() > NAME_CHARS || text.chars().any(char::is_control))
    {
        return invalid(format!(
            "the component's {label} is longer than {NAME_CHARS} characters or holds control \
             characters"
        ));
    }
    if metadata.hosts.len() > HOSTS {
        return invalid(format!("the component declares more than {HOSTS} hosts"));
    }
    if metadata
        .hosts
        .iter()
        .any(|host| host.len() > HOST_BYTES || host.chars().any(char::is_control))
    {
        return invalid(format!(
            "a host the component declares is longer than {HOST_BYTES} bytes or holds control \
             characters"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata(name: &str, hosts: Vec<String>) -> Metadata {
        Metadata {
            name: name.to_owned(),
            version: "1.0.0".to_owned(),
            points: Vec::new(),
            installation_schema: None,
            usage_schema: None,
            hosts,
        }
    }

    #[test]
    fn names_are_one_short_line_and_hosts_few_and_short() {
        let host = |length: usize| "a".repeat(length);
        assert!(checked(&metadata("audit", vec!["*.example.com".to_owned()])).is_ok());
        assert!(checked(&metadata(&"ż".repeat(NAME_CHARS), vec![host(HOST_BYTES)])).is_ok());
        assert!(checked(&metadata(&"a".repeat(NAME_CHARS + 1), Vec::new())).is_err());
        assert!(checked(&metadata("audit\nforged", Vec::new())).is_err());
        assert!(checked(&metadata("audit", vec![host(HOST_BYTES + 1)])).is_err());
        assert!(checked(&metadata("audit", vec!["a\u{0}.example.com".to_owned()])).is_err());
        assert!(checked(&metadata("audit", vec![host(1); HOSTS])).is_ok());
        assert!(checked(&metadata("audit", vec![host(1); HOSTS + 1])).is_err());
    }
}

use std::collections::BTreeSet;

use ipnet::IpNet;
use kc_net::{Destinations, Plaintext};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Where the server connects on realms' behalf: identity providers, clients' JWK Sets,
/// back-channel logout and notification URLs, SMTP servers and their token endpoints, LDAP
/// servers. Public addresses always; any other only in the networks listed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct OutboundConfig {
    /// Networks besides the public internet, e.g. `10.20.0.0/16` for a directory on the
    /// operator's network; `0.0.0.0/0` and `::/0` allow every address.
    #[schemars(with = "BTreeSet<String>")]
    pub allowed_networks: BTreeSet<IpNet>,
    /// Whether realms' SMTP and LDAP servers are reached without encryption when their
    /// settings say so.
    pub plaintext: PlaintextConnections,
}

/// Whether realms' SMTP and LDAP servers may be reached without TLS.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PlaintextConnections {
    /// As each realm's settings say.
    #[default]
    Allowed,
    /// Never: servers are reached over TLS only, whatever the realm's settings say.
    Refused,
}

impl OutboundConfig {
    pub fn destinations(&self) -> Destinations {
        Destinations::new(self.allowed_networks.iter().copied()).with_plaintext(
            match self.plaintext {
                PlaintextConnections::Allowed => Plaintext::Allowed,
                PlaintextConnections::Refused => Plaintext::Refused,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use figment::Jail;

    use super::*;
    use crate::config::ServerConfig;

    #[test]
    fn only_public_addresses_unless_networks_are_listed() {
        let private = "10.20.3.4".parse().unwrap();
        assert!(!OutboundConfig::default().destinations().allows(private));
        let listed = OutboundConfig {
            allowed_networks: BTreeSet::from(["10.20.0.0/16".parse().unwrap()]),
            ..OutboundConfig::default()
        };
        assert!(listed.destinations().allows(private));
    }

    #[test]
    #[expect(
        clippy::result_large_err,
        reason = "figment::Jail returns figment errors"
    )]
    fn networks_are_listed_in_the_file_or_the_environment() {
        Jail::expect_with(|jail| {
            jail.set_env(
                "KC_OUTBOUND__ALLOWED_NETWORKS",
                r#"["10.20.0.0/16", "fd00:20::/48"]"#,
            );
            let config: ServerConfig = ServerConfig::figment(None).extract()?;
            let destinations = config.outbound.destinations();
            assert!(destinations.allows("10.20.3.4".parse().unwrap()));
            assert!(destinations.allows("fd00:20::1".parse().unwrap()));
            assert!(!destinations.allows("10.21.0.1".parse().unwrap()));
            Ok(())
        });
    }
}

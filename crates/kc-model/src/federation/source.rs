use super::provider::LdapFederation;

impl LdapFederation {
    /// Whether `other` finds every imported user at the entry `self` finds them at, and binds
    /// them there: the same servers, trusted alike, and the same way of finding user entries
    /// and reading their ids. How the realm binds for its own searches, timeouts, paging and
    /// what the realm does with the users do not count.
    #[must_use]
    pub fn same_source(&self, other: &Self) -> bool {
        self.connection.urls == other.connection.urls
            && self.connection.transport == other.connection.transport
            && self.connection.trusted_certificates == other.connection.trusted_certificates
            && self.users == other.users
            && self.vendor == other.vendor
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::certificate::X509Certificate;
    use crate::federation::{
        FederationEditMode, LdapAttribute, LdapBind, LdapConnection, LdapDn, LdapFederation,
        LdapScope, LdapTransport, LdapUrl, LdapUsers, LdapVendor,
    };

    fn federation() -> LdapFederation {
        let attribute = LdapAttribute::from_builtin;
        LdapFederation::new(
            LdapConnection::new(
                vec![LdapUrl::parse("ldaps://directory.example").unwrap()],
                LdapBind::Anonymous,
            ),
            LdapUsers {
                dn: LdapDn::parse("ou=people,dc=example,dc=org").unwrap(),
                scope: LdapScope::Subtree,
                object_classes: vec![attribute("inetOrgPerson")],
                filter: None,
                username_attribute: attribute("uid"),
                rdn_attribute: attribute("uid"),
                uuid_attribute: attribute("entryUUID"),
            },
        )
    }

    #[test]
    fn servers_trust_and_user_entries_make_the_source() {
        let current = federation();
        let with_connection = |connection: LdapConnection| LdapFederation {
            connection,
            ..current.clone()
        };
        let with_users = |users: LdapUsers| LdapFederation {
            users,
            ..current.clone()
        };
        let elsewhere = [
            with_connection(LdapConnection {
                urls: vec![LdapUrl::parse("ldaps://other.example").unwrap()],
                ..current.connection.clone()
            }),
            with_connection(LdapConnection {
                transport: LdapTransport::StartTls,
                ..current.connection.clone()
            }),
            with_connection(LdapConnection {
                trusted_certificates: vec![X509Certificate::new("certificate")],
                ..current.connection.clone()
            }),
            with_users(LdapUsers {
                dn: LdapDn::parse("ou=guests,dc=example,dc=org").unwrap(),
                ..current.users.clone()
            }),
            with_users(LdapUsers {
                scope: LdapScope::OneLevel,
                ..current.users.clone()
            }),
            with_users(LdapUsers {
                filter: Some("(description=jane)".to_owned()),
                ..current.users.clone()
            }),
            with_users(LdapUsers {
                uuid_attribute: LdapAttribute::from_builtin("description"),
                ..current.users.clone()
            }),
            LdapFederation {
                vendor: LdapVendor::ActiveDirectory,
                ..current.clone()
            },
        ];
        for (index, other) in elsewhere.iter().enumerate() {
            assert!(!current.same_source(other), "{index}");
        }
    }

    #[test]
    fn what_the_realm_does_with_the_users_is_no_other_source() {
        let current = federation();
        let same = LdapFederation {
            enabled: false,
            priority: 7,
            edit_mode: FederationEditMode::Unsynced,
            connection: LdapConnection {
                connect_timeout: Duration::from_secs(1),
                ..current.connection.clone()
            },
            ..current.clone()
        };
        assert!(current.same_source(&same));
    }
}

use super::{Limit, TenantLimits};

impl TenantLimits {
    /// The quotas among these limits; unset ones are unlimited.
    #[must_use]
    pub fn quotas(&self) -> Quotas {
        Quotas {
            realms: Limit::bound(self.realms),
            clients: Limit::bound(self.clients),
            users: Limit::bound(self.users),
            extensions: Limit::bound(self.extensions),
            extension_module_bytes: Limit::bound(self.extension_module_bytes),
        }
    }
}

/// How many realms, clients, users and components a tenant may hold at most; `None` is
/// unlimited.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Quotas {
    pub realms: Option<u64>,
    pub clients: Option<u64>,
    pub users: Option<u64>,
    pub extensions: Option<u64>,
    pub extension_module_bytes: Option<u64>,
}

/// What a quota counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Quota {
    Realms,
    Clients,
    /// Users, service accounts not counted.
    Users,
    /// Installed components.
    Extensions,
    /// Bytes of the stored component modules.
    ExtensionModuleBytes,
}

impl Quotas {
    /// The most of `quota` a tenant may hold; `None` is unlimited.
    #[must_use]
    pub const fn of(self, quota: Quota) -> Option<u64> {
        match quota {
            Quota::Realms => self.realms,
            Quota::Clients => self.clients,
            Quota::Users => self.users,
            Quota::Extensions => self.extensions,
            Quota::ExtensionModuleBytes => self.extension_module_bytes,
        }
    }
}

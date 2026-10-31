use crate::{Tenant, TenantAddress};

/// The enabled tenant the server found for a request's address, carried with the request so its
/// later steps do not look it up again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTenant {
    address: TenantAddress,
    tenant: Tenant,
}

impl ResolvedTenant {
    #[must_use]
    pub const fn new(address: TenantAddress, tenant: Tenant) -> Self {
        Self { address, tenant }
    }

    #[must_use]
    pub const fn tenant(&self) -> &Tenant {
        &self.tenant
    }

    /// The tenant, when it was resolved for `address`.
    #[must_use]
    pub fn for_address(&self, address: &TenantAddress) -> Option<&Tenant> {
        (self.address == *address).then_some(&self.tenant)
    }
}

#[cfg(test)]
mod tests {
    use chrono::DateTime;

    use super::*;
    use crate::{TenantId, TenantName};

    #[test]
    fn the_tenant_answers_only_the_address_it_was_resolved_for() {
        let acme = TenantName::parse("acme").unwrap();
        let tenant = Tenant::new(TenantId::generate(), acme.clone(), DateTime::UNIX_EPOCH);
        let resolved = ResolvedTenant::new(TenantAddress::Name(acme), tenant.clone());
        assert_eq!(
            resolved.for_address(&TenantAddress::Name(TenantName::parse("acme").unwrap())),
            Some(&tenant)
        );
        assert_eq!(
            resolved.for_address(&TenantAddress::Name(TenantName::parse("other").unwrap())),
            None
        );
    }
}

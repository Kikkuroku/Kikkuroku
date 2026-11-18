use std::collections::BTreeSet;

use kc_model::{
    AdminOperation, AdminResource, Alias, BrokerSession, ClientId, ClientIdentifier, ComponentId,
    CredentialKind, EventId, EventKind, GroupId, OrganizationId, ProviderId, RoleId, SessionKind,
    Timestamp, UserId, UserOrigin, UserSessionId, Username,
};

use crate::ResourcePathPrefix;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Page {
    pub offset: u32,
    pub limit: Option<u32>,
}

impl Page {
    pub const ALL: Self = Self {
        offset: 0,
        limit: None,
    };

    #[must_use]
    pub const fn new(offset: u32, limit: u32) -> Self {
        Self {
            offset,
            limit: Some(limit),
        }
    }

    #[must_use]
    pub const fn first(limit: u32) -> Self {
        Self::new(0, limit)
    }

    /// Pages an already sorted iterator.
    pub fn apply<I: Iterator>(self, items: I) -> impl Iterator<Item = I::Item> {
        items
            .skip(self.offset as usize)
            .take(self.limit.map_or(usize::MAX, |limit| limit as usize))
    }
}

impl Default for Page {
    fn default() -> Self {
        Self::ALL
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientQuery {
    /// Case-insensitive substring of the OAuth `client_id`.
    pub client_id: Option<String>,
    /// The SAML providers whose IdP-initiated logins go by this name.
    pub idp_initiated: Option<Alias>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserQuery {
    /// Case-insensitive substring of username, e-mail, first or last name.
    pub search: Option<String>,
    pub username: Option<String>,
    pub email: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    /// Field filters match exactly (case-insensitively) instead of as substrings.
    pub exact: bool,
    pub enabled: Option<bool>,
    /// Matches only users that have an e-mail.
    pub email_verified: Option<bool>,
    /// Every pair must be among the user's attribute values.
    pub attributes: Vec<(String, String)>,
    pub include_service_accounts: bool,
    pub holding: Option<Holding>,
    /// Directly a member of one of these groups.
    pub member_of: Option<BTreeSet<GroupId>>,
    /// Linked to the identity provider with this alias.
    pub linked_to: Option<Alias>,
    pub organization: Option<OrganizationId>,
    /// Holds a credential of this kind.
    pub credential: Option<CredentialKind>,
    pub origin: Option<OriginFilter>,
    /// Only users whose username sorts (byte-wise) after this one, to continue a listing.
    pub after: Option<Username>,
}

/// Where the users a query finds come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginFilter {
    /// Created in the realm: neither imported nor a service account.
    Local,
    /// Imported from any user federation provider.
    Federated,
    /// Imported from this user federation provider.
    FederatedBy(ComponentId),
}

impl OriginFilter {
    pub fn matches(self, origin: &UserOrigin) -> bool {
        match (self, origin) {
            (Self::Local, UserOrigin::Local) | (Self::Federated, UserOrigin::Federated(_)) => true,
            (Self::FederatedBy(provider), UserOrigin::Federated(link)) => link.provider == provider,
            _ => false,
        }
    }
}

/// Users with a direct mapping of one of `roles`, or directly members of one of `groups`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Holding {
    pub roles: BTreeSet<RoleId>,
    pub groups: BTreeSet<GroupId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GroupParent {
    /// Top-level realm groups; organization groups are excluded.
    Realm,
    /// Top-level groups of an organization.
    Organization(OrganizationId),
    Group(GroupId),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ComponentParent {
    #[default]
    Any,
    Realm,
    Component(ComponentId),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct ComponentQuery {
    pub parent: ComponentParent,
    pub provider_type: Option<ProviderId>,
}

/// The entry a listing ordered by time and then id stopped at, to continue it from there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Position<I> {
    pub time: Timestamp,
    pub id: I,
}

impl<I> From<(Timestamp, I)> for Position<I> {
    fn from((time, id): (Timestamp, I)) -> Self {
        Self { time, id }
    }
}

/// Empty sets match everything; `from` and `to` are inclusive.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoginEventQuery {
    pub kinds: BTreeSet<EventKind>,
    pub user: Option<UserId>,
    pub client: Option<ClientIdentifier>,
    pub from: Option<Timestamp>,
    pub to: Option<Timestamp>,
    /// Only events listed after this one: older, or as old with a smaller id.
    pub after: Option<Position<EventId>>,
}

/// Empty sets match everything; `from` and `to` are inclusive.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdminEventQuery {
    pub operations: BTreeSet<AdminOperation>,
    pub resources: BTreeSet<AdminResource>,
    /// Only events of this resource path or below it.
    pub resource_path: Option<ResourcePathPrefix>,
    pub actor: Option<UserId>,
    pub from: Option<Timestamp>,
    pub to: Option<Timestamp>,
    /// Only events listed after this one: older, or as old with a smaller id.
    pub after: Option<Position<EventId>>,
}

/// Unset filters match every live session of the realm.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionQuery {
    pub user: Option<UserId>,
    /// Sessions with a live client session of this client.
    pub client: Option<ClientId>,
    pub kind: Option<SessionKind>,
    /// Only sessions listed after this one: started later, or at the same time with a greater
    /// id.
    pub after: Option<Position<UserSessionId>>,
    /// Only sessions an identity provider signed in, as this filter matches them.
    pub broker: Option<BrokerSessions>,
}

/// Sessions the identity provider `provider` signed users in with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerSessions {
    pub provider: Alias,
    pub of: BrokerMatch,
}

/// Which of a provider's sessions match.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BrokerMatch {
    /// The provider's session `sid`.
    Session(String),
    /// Every session of the provider's user `sub`.
    Subject(String),
}

impl BrokerSessions {
    pub fn matches(&self, session: &BrokerSession) -> bool {
        session.identity_provider == self.provider
            && match &self.of {
                BrokerMatch::Session(sid) => session.session_id.as_ref() == Some(sid),
                BrokerMatch::Subject(sub) => session.subject == *sub,
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_applies_offset_and_limit() {
        assert_eq!(Page::ALL.apply(0..10).count(), 10);
        assert_eq!(Page::new(8, 5).apply(0..10).collect::<Vec<_>>(), [8, 9]);
        assert_eq!(Page::first(2).apply(0..10).collect::<Vec<_>>(), [0, 1]);
    }
}

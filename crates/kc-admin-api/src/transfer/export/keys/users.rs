use crate::transfer::document::{
    FederatedIdentityDocument, HashedPassword, MembershipDocument, PasswordDocument, UserDocument,
};
use crate::transfer::export::UserContents;

use super::{Keys, keyed};

impl Keys {
    pub(in crate::transfer::export) fn user(&self, contents: &UserContents) -> UserDocument {
        let UserContents {
            user,
            roles,
            groups,
            password,
            links,
            consents,
            memberships,
        } = contents;
        UserDocument {
            username: user.username.clone(),
            email: user.email_address().map(ToString::to_string),
            email_verified: user.email.as_ref().is_some_and(|email| email.verified),
            first_name: user.first_name.clone(),
            last_name: user.last_name.clone(),
            enabled: user.enabled,
            attributes: user.attributes.clone(),
            required_actions: user.required_actions.clone(),
            password: password.clone().map(|hash| {
                PasswordDocument::Hashed(HashedPassword {
                    hash,
                    temporary: false,
                })
            }),
            roles: self.role_refs(roles),
            groups: groups
                .iter()
                .filter_map(|id| self.groups.get(id).cloned())
                .collect(),
            federated_identities: links
                .iter()
                .map(|link| {
                    let document = FederatedIdentityDocument {
                        user_id: link.subject.clone(),
                        user_name: link.username.clone(),
                    };
                    (link.identity_provider.clone(), document)
                })
                .collect(),
            consents: consents
                .iter()
                .filter_map(|consent| {
                    let client = self.clients.get(&consent.client_id)?.clone();
                    Some((client, keyed(&self.scopes, &consent.scopes)))
                })
                .collect(),
            organizations: memberships
                .iter()
                .filter_map(|membership| {
                    let organization = membership.organization_id;
                    let alias = self.organizations.get(&organization)?.clone();
                    let groups = groups
                        .iter()
                        .filter_map(|id| self.organization_groups.get(id))
                        .filter(|(owner, _)| *owner == organization)
                        .map(|(_, path)| path.clone())
                        .collect();
                    let document = MembershipDocument {
                        membership_type: membership.membership_type.into(),
                        admin: membership.admin.map(Into::into),
                        groups,
                    };
                    Some((alias, document))
                })
                .collect(),
        }
    }
}

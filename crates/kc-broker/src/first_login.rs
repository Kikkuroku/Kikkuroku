use std::collections::BTreeSet;

use kc_model::{Email, RealmContext, Timestamp, User, UserEmail, UserId, Username};

use crate::identity::BrokeredIdentity;
use crate::mapper::MappedUser;

/// The accounts a brokered identity may belong to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Candidates {
    /// The user the identity is linked to.
    pub linked: Option<User>,
    /// The only user with the identity's e-mail.
    pub same_email: Option<User>,
    /// The user with the username a new account would get.
    pub same_username: Option<User>,
    /// Matching users already linked to another identity of the same provider.
    pub linked_elsewhere: BTreeSet<UserId>,
}

/// What a brokered login leads to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// The identity is linked to this user.
    SignIn(User),
    /// No account matches: this user is created and linked.
    Create(User),
    /// This user has the same e-mail, verified on both sides and by a provider whose e-mails
    /// are trusted: linked without asking.
    Link(User),
    /// This user has the same e-mail or username: they have to sign in to link the identity.
    Reauthenticate(User),
    Refused(Refusal),
}

/// Why a brokered login cannot complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Refusal {
    /// The matching account is disabled.
    UserDisabled,
    /// The matching account is linked to another identity of the same provider.
    AlreadyLinked,
    /// No valid username can be derived for a new account.
    InvalidUsername,
}

/// First broker login: an existing link signs in; an account with the same verified e-mail is
/// linked only when `mapped` holds a trusted, verified e-mail; any other match needs the
/// account's owner; otherwise `new_user` is created. Disabled accounts and accounts linked to
/// another identity of the provider are refused.
pub fn decide(candidates: Candidates, mapped: &MappedUser, new_user: Option<User>) -> Decision {
    let linked_elsewhere = candidates.linked_elsewhere.clone();
    let enabled = |user: User, decision: fn(User) -> Decision| {
        if !user.enabled {
            Decision::Refused(Refusal::UserDisabled)
        } else if linked_elsewhere.contains(&user.id) {
            Decision::Refused(Refusal::AlreadyLinked)
        } else {
            decision(user)
        }
    };
    match candidates {
        Candidates {
            linked: Some(user), ..
        } => enabled(user, Decision::SignIn),
        Candidates {
            same_email: Some(user),
            ..
        } if mapped.email_verified && same_verified_email(&user, mapped.email.as_ref()) => {
            enabled(user, Decision::Link)
        }
        Candidates {
            same_email: Some(user),
            ..
        }
        | Candidates {
            same_username: Some(user),
            ..
        } => enabled(user, Decision::Reauthenticate),
        Candidates { .. } => new_user.map_or(
            Decision::Refused(Refusal::InvalidUsername),
            Decision::Create,
        ),
    }
}

fn same_verified_email(user: &User, email: Option<&Email>) -> bool {
    user.email
        .as_ref()
        .is_some_and(|own| own.verified && Some(&own.address) == email)
}

/// The username of a new account: the mapped username, else the e-mail, else the subject,
/// whichever is valid first.
pub fn username(mapped: &MappedUser, identity: &BrokeredIdentity) -> Option<Username> {
    [
        mapped.username.as_deref(),
        mapped.email.as_ref().map(Email::as_str),
        Some(identity.subject.as_str()),
    ]
    .into_iter()
    .flatten()
    .find_map(|candidate| Username::parse(candidate).ok())
}

/// A new account with the mapped profile and attributes.
pub fn new_user(
    id: UserId,
    realm: RealmContext,
    username: Username,
    mapped: &MappedUser,
    now: Timestamp,
) -> User {
    User {
        email: mapped.email.clone().map(|address| UserEmail {
            address,
            verified: mapped.email_verified,
        }),
        first_name: mapped.first_name.clone(),
        last_name: mapped.last_name.clone(),
        attributes: mapped.attributes.clone(),
        ..User::new(id, realm, username, now)
    }
}

/// `user` with the mapped profile and attributes; the username stays, and so do fields the
/// mapping leaves empty. An unchanged e-mail keeps its verification.
pub fn updated_user(user: User, mapped: &MappedUser) -> User {
    let verified_before = user
        .email
        .as_ref()
        .is_some_and(|email| email.verified && Some(&email.address) == mapped.email.as_ref());
    User {
        email: mapped
            .email
            .clone()
            .map(|address| UserEmail {
                address,
                verified: mapped.email_verified || verified_before,
            })
            .or(user.email),
        first_name: mapped.first_name.clone().or(user.first_name),
        last_name: mapped.last_name.clone().or(user.last_name),
        attributes: user
            .attributes
            .into_iter()
            .chain(mapped.attributes.clone())
            .collect(),
        ..user
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use kc_model::{RealmId, TenantContext, TenantId};
    use serde_json::{Value, json};

    use super::*;

    fn realm() -> RealmContext {
        TenantContext::new(TenantId::generate()).realm(RealmId::generate())
    }

    fn user(name: &str, email: Option<(&str, bool)>) -> User {
        let user = User::new(
            UserId::generate(),
            realm(),
            name.parse().unwrap(),
            Utc::now(),
        );
        match email {
            Some((address, verified)) => user.with_email(address.parse().unwrap(), verified),
            None => user,
        }
    }

    fn identity(claims: Value) -> BrokeredIdentity {
        let Value::Object(claims) = claims else {
            panic!("an object")
        };
        BrokeredIdentity::from_claims("corp".parse().unwrap(), claims).unwrap()
    }

    fn mapped(verified: bool) -> MappedUser {
        MappedUser {
            email: Some("jane@corp.example".parse().unwrap()),
            email_verified: verified,
            ..MappedUser::default()
        }
    }

    #[test]
    fn links_sign_in_unless_disabled() {
        let jane = user("jane", None);
        let linked = |user: User| Candidates {
            linked: Some(user),
            ..Candidates::default()
        };
        assert_eq!(
            decide(linked(jane.clone()), &mapped(false), None),
            Decision::SignIn(jane.clone())
        );
        let disabled = User {
            enabled: false,
            ..jane
        };
        assert_eq!(
            decide(linked(disabled), &mapped(false), None),
            Decision::Refused(Refusal::UserDisabled)
        );
    }

    #[test]
    fn only_trusted_verified_emails_link_automatically() {
        let same_email = |verified: bool| Candidates {
            same_email: Some(user("jane", Some(("jane@corp.example", verified)))),
            ..Candidates::default()
        };
        assert!(matches!(
            decide(same_email(true), &mapped(true), None),
            Decision::Link(_)
        ));
        assert!(matches!(
            decide(same_email(true), &mapped(false), None),
            Decision::Reauthenticate(_)
        ));
        assert!(matches!(
            decide(same_email(false), &mapped(true), None),
            Decision::Reauthenticate(_)
        ));
    }

    #[test]
    fn taken_usernames_need_their_owner_and_new_users_need_a_name() {
        let taken = Candidates {
            same_username: Some(user("jane", None)),
            ..Candidates::default()
        };
        assert!(matches!(
            decide(taken, &mapped(true), None),
            Decision::Reauthenticate(_)
        ));
        assert_eq!(
            decide(Candidates::default(), &mapped(true), None),
            Decision::Refused(Refusal::InvalidUsername)
        );
        let new = user("jane", None);
        assert_eq!(
            decide(Candidates::default(), &mapped(true), Some(new.clone())),
            Decision::Create(new)
        );
    }

    #[test]
    fn accounts_linked_to_another_identity_are_refused() {
        let jane = user("jane", None);
        let candidates = Candidates {
            same_username: Some(jane.clone()),
            linked_elsewhere: [jane.id].into(),
            ..Candidates::default()
        };
        assert_eq!(
            decide(candidates, &mapped(true), None),
            Decision::Refused(Refusal::AlreadyLinked)
        );
    }

    #[test]
    fn usernames_fall_back_to_email_and_subject() {
        let identity = identity(json!({ "sub": "u-1" }));
        let named = MappedUser {
            username: Some("Jane Doe".to_owned()),
            ..mapped(true)
        };
        assert_eq!(
            username(&named, &identity).map(String::from).as_deref(),
            Some("jane@corp.example")
        );
        assert_eq!(
            username(&MappedUser::default(), &identity)
                .map(String::from)
                .as_deref(),
            Some("u-1")
        );
    }

    #[test]
    fn updates_keep_the_username_and_verification_of_unchanged_emails() {
        let jane = user("jane", Some(("jane@corp.example", true)))
            .with_attribute("department", ["hr".to_owned()]);
        let mapped = MappedUser {
            username: Some("other".to_owned()),
            first_name: Some("Jane".to_owned()),
            attributes: [("department".to_owned(), vec!["it".to_owned()])].into(),
            ..mapped(false)
        };
        let updated = updated_user(jane, &mapped);
        assert_eq!(updated.username.as_str(), "jane");
        assert!(updated.email.as_ref().unwrap().verified);
        assert_eq!(updated.first_name.as_deref(), Some("Jane"));
        assert_eq!(updated.attribute("department"), Some("it"));
    }
}

use kc_model::{Email, RealmContext, Timestamp, User, UserEmail, UserId, Username};

use crate::identity::BrokeredIdentity;
use crate::mapper::MappedUser;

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
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let jane = User::new(
            UserId::generate(),
            realm,
            "jane".parse().unwrap(),
            Utc::now(),
        )
        .with_email("jane@corp.example".parse().unwrap(), true)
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

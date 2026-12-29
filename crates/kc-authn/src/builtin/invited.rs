//! Registrations an invitation started: the account they create is for the invited address.

use kc_model::vocabulary::attribute;
use kc_model::{AuthenticationSession, User};

use crate::outcome::{FormError, Message};
use crate::vocabulary::note;

/// The error of registering `user` in a `session` that was invited for another address than
/// theirs; sessions without an invitation register anyone.
pub(crate) fn another_address(session: &AuthenticationSession, user: &User) -> Option<FormError> {
    session
        .notes
        .get(note::INVITED_ADDRESS)
        .filter(|invited| user.email_address().map(ToString::to_string).as_ref() != Some(*invited))
        .map(|_| FormError::Field {
            field: attribute::EMAIL,
            message: Message::InvitationForAnotherAddress,
        })
}

#[cfg(test)]
mod tests {
    use kc_crypto::hash_secret;
    use kc_model::{
        AuthenticationSessionId, AuthorizationRequest, ClientId, Email, RealmContext, RealmId,
        TenantContext, TenantId, Timestamp, UserId,
    };
    use url::Url;

    use super::*;

    const INVITED: &str = "invitee@example.com";
    const OTHER: &str = "other@example.com";
    const REDIRECT_URI: &str = "https://app.example/cb";

    fn realm() -> RealmContext {
        TenantContext::new(TenantId::generate()).realm(RealmId::generate())
    }

    fn session(realm: RealmContext, invited: Option<&str>) -> AuthenticationSession {
        let now = Timestamp::now();
        AuthenticationSession {
            notes: invited
                .map(|address| (note::INVITED_ADDRESS.to_owned(), address.to_owned()))
                .into_iter()
                .collect(),
            ..AuthenticationSession::new(
                AuthenticationSessionId::generate(),
                realm,
                hash_secret("binding"),
                ClientId::generate(),
                AuthorizationRequest::openid_connect(Url::parse(REDIRECT_URI).unwrap()),
                now,
                now,
            )
        }
    }

    fn user(realm: RealmContext, email: Option<&str>) -> User {
        let user = User::new(
            UserId::generate(),
            realm,
            "someone".parse().unwrap(),
            Timestamp::now(),
        );
        match email {
            Some(address) => user.with_email(Email::parse(address).unwrap(), false),
            None => user,
        }
    }

    #[test]
    fn the_invited_address_registers() {
        let realm = realm();
        let session = session(realm, Some(INVITED));
        assert_eq!(another_address(&session, &user(realm, Some(INVITED))), None);
    }

    #[test]
    fn other_and_missing_addresses_are_refused_on_the_email_field() {
        let realm = realm();
        let session = session(realm, Some(INVITED));
        for email in [Some(OTHER), None] {
            let error = another_address(&session, &user(realm, email)).unwrap();
            assert_eq!(error.field(), attribute::EMAIL, "{email:?}");
        }
    }

    #[test]
    fn sessions_without_an_invitation_register_any_address() {
        let realm = realm();
        let session = session(realm, None);
        assert_eq!(another_address(&session, &user(realm, Some(OTHER))), None);
    }
}

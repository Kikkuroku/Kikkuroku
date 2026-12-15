use kc_core::password_violations;
use kc_core::user_profile::{NewUser, ProfileTarget};
use kc_crypto::verifiable_secret_hash;
use kc_model::validation::{FieldPath, Refusals, Refused, Validated, validated};
use kc_model::vocabulary::required_action::UPDATE_PASSWORD;
use kc_model::{
    Alias, ClientAuthentication, ClientSecret, Credential, CredentialData, Invalid, Realm,
    SecretHash, StoredSecret, Timestamp, User, UserId,
};

use super::super::ids;
use crate::representation::UserRepresentation;
use crate::transfer::document::{HashedPassword, PasswordDocument, PlainPassword, UserDocument};
use crate::violation::Refusal;
use crate::vocabulary::document as member;

use super::{Context, PlannedPassword};

/// Refuses a secret hash the server cannot check client secrets against.
pub(super) fn verified(field: &FieldPath, hash: Option<&SecretHash>) -> Validated<()> {
    match hash {
        Some(hash) if !verifiable_secret_hash(hash) => Err(vec![Refused::new(
            field
                .at(member::AUTHENTICATION)
                .at(member::SECRET)
                .at(member::HASH),
            Invalid::Unsupported,
        )]),
        _ => Ok(()),
    }
}

pub(super) fn stored_secret(hash: &SecretHash) -> ClientAuthentication {
    ClientAuthentication::ClientSecret(ClientSecret::new(StoredSecret {
        hash: hash.clone(),
        expires_at: None,
    }))
}

fn update_password() -> Alias {
    Alias::from_builtin(UPDATE_PASSWORD)
}

/// The admin API's representation of the user `document` describes, its temporary password
/// adding `update-password`.
pub(crate) fn representation(document: &UserDocument) -> UserRepresentation {
    let temporary = document
        .password
        .as_ref()
        .is_some_and(PasswordDocument::temporary);
    let required_actions = document
        .required_actions
        .iter()
        .cloned()
        .chain(temporary.then(update_password))
        .collect();
    UserRepresentation {
        id: None,
        username: Some(document.username.to_string()),
        email: document.email.clone(),
        email_verified: document.email_verified,
        first_name: document.first_name.clone(),
        last_name: document.last_name.clone(),
        enabled: document.enabled,
        attributes: document.attributes.clone(),
        required_actions,
        origin: None,
        created_at: None,
    }
}

/// The user an import creates from `document` in `realm`; imports never overwrite users.
pub(crate) fn imported_target<'a>(
    realm: &Realm,
    document: &UserDocument,
    now: Timestamp,
) -> ProfileTarget<'a> {
    ProfileTarget::New(NewUser {
        id: ids::user(realm.id, &document.username),
        realm: realm.context(),
        created_at: now,
    })
}

impl Context<'_> {
    pub(super) fn hashed_password(
        &self,
        field: &FieldPath,
        user: UserId,
        hashed: &HashedPassword,
    ) -> Validated<PlannedPassword> {
        if self.verifiers.accepts(&hashed.hash) {
            Ok(PlannedPassword::Hashed(Credential::new(
                ids::password(user),
                self.realm(),
                user,
                CredentialData::Password(hashed.hash.clone()),
                self.now,
            )))
        } else {
            Err(vec![Refused::new(
                field.at(member::HASH),
                Refusal::UnsupportedPasswordHash,
            )])
        }
    }

    /// A password the realm's policy accepts for `user`: stored as the hash computed ahead of
    /// the import, or hashed when the import is applied.
    pub(super) fn plain_password(
        &self,
        field: &FieldPath,
        user: &User,
        plain: &PlainPassword,
    ) -> Validated<PlannedPassword> {
        let at = field.at(member::VALUE);
        let password = plain.value.expose();
        let errors: Refusals = password
            .is_empty()
            .then(|| Refused::new(&at, Refusal::MissingPassword))
            .into_iter()
            .chain(
                password_violations(&self.snapshot.realm.credentials.password, password, user)
                    .into_iter()
                    .map(|violation| Refused::new(&at, violation)),
            )
            .collect();
        let planned = match &plain.hashed {
            Some(hash) => PlannedPassword::Hashed(Credential::new(
                ids::password(user.id),
                self.realm(),
                user.id,
                CredentialData::Password(hash.clone()),
                self.now,
            )),
            None => PlannedPassword::Plain(plain.value.clone()),
        };
        validated(planned, errors)
    }
}

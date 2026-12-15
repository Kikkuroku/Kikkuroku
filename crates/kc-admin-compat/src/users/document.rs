use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use kc_admin_api::representation::UserRepresentation;
use kc_admin_api::transfer::{
    HashedPassword, PasswordDocument, PlainPassword, RoleRefs, UserDocument,
};
use kc_model::{Alias, Attributes, Secret, SecretHash, Username};

use crate::credentials::{KcCredential, NativePassword};
use crate::error::CompatError;

use super::representation::KcUser;
use super::{INVALID_USERNAME, UNKNOWN_ACTION};

/// An updated text member: an empty update clears it, no update keeps `current`.
fn updated_text(update: Option<String>, current: Option<String>) -> Option<String> {
    update.map_or(current, |value| {
        Some(value).filter(|value| !value.is_empty())
    })
}

/// `replacement`, with every attribute of `current` it leaves out cleared.
fn replaced_attributes(current: &Attributes, replacement: Attributes) -> Attributes {
    let cleared: Attributes = current
        .keys()
        .filter(|name| !replacement.contains_key(*name))
        .map(|name| (name.clone(), Vec::new()))
        .collect();
    cleared.into_iter().chain(replacement).collect()
}

impl KcUser {
    /// The password a new user starts with, when the body sets one.
    pub(super) fn password(&self) -> Result<Option<NativePassword>, CompatError> {
        self.credentials
            .iter()
            .find(|credential| credential.is_password())
            .map(KcCredential::native)
            .transpose()
    }

    pub(super) fn required_actions(actions: &[String]) -> Result<BTreeSet<Alias>, CompatError> {
        actions
            .iter()
            .map(|action| {
                Alias::parse(action)
                    .map_err(|_| CompatError::status(StatusCode::BAD_REQUEST, UNKNOWN_ACTION))
            })
            .collect()
    }

    /// The user as a realm document holds it, with its role mappings.
    pub(crate) fn into_document(self, roles: RoleRefs) -> Result<UserDocument, CompatError> {
        let password = self.password()?.map(password_document).transpose()?;
        let groups = self.groups.iter().cloned().collect();
        let native = self.into_native()?;
        let username = native
            .username
            .as_deref()
            .and_then(|username| Username::parse(username).ok())
            .ok_or_else(|| CompatError::status(StatusCode::BAD_REQUEST, INVALID_USERNAME))?;
        Ok(UserDocument {
            username,
            email: native.email,
            email_verified: native.email_verified,
            first_name: native.first_name,
            last_name: native.last_name,
            enabled: native.enabled,
            attributes: native.attributes,
            required_actions: native.required_actions,
            password,
            roles,
            groups,
            federated_identities: BTreeMap::new(),
            consents: BTreeMap::new(),
            organizations: BTreeMap::new(),
        })
    }

    /// The native representation of a new user.
    pub(super) fn into_native(self) -> Result<UserRepresentation, CompatError> {
        Ok(UserRepresentation {
            id: None,
            username: self.username,
            email: self.email.filter(|email| !email.is_empty()),
            email_verified: self.email_verified.unwrap_or_default(),
            first_name: self.first_name.filter(|name| !name.is_empty()),
            last_name: self.last_name.filter(|name| !name.is_empty()),
            enabled: self.enabled.unwrap_or(true),
            attributes: self.attributes.unwrap_or_default(),
            required_actions: Self::required_actions(&self.required_actions.unwrap_or_default())?,
            origin: None,
            created_at: None,
        })
    }

    /// `current` with the members this update names.
    pub(super) fn merged_into(
        self,
        current: UserRepresentation,
    ) -> Result<UserRepresentation, CompatError> {
        let attributes = match self.attributes {
            Some(replacement) => replaced_attributes(&current.attributes, replacement),
            None => current.attributes,
        };
        let required_actions = self
            .required_actions
            .map(|actions| Self::required_actions(&actions))
            .transpose()?
            .unwrap_or(current.required_actions);
        Ok(UserRepresentation {
            username: self.username.or(current.username),
            email: updated_text(self.email, current.email),
            first_name: updated_text(self.first_name, current.first_name),
            last_name: updated_text(self.last_name, current.last_name),
            enabled: self.enabled.unwrap_or(current.enabled),
            email_verified: self.email_verified.unwrap_or(current.email_verified),
            attributes,
            required_actions,
            ..current
        })
    }
}

fn password_document(password: NativePassword) -> Result<PasswordDocument, CompatError> {
    match password {
        NativePassword::Plain {
            password,
            temporary,
        } => Ok(PasswordDocument::Plain(PlainPassword {
            value: Secret::new(password),
            temporary,
            hashed: None,
        })),
        NativePassword::Hashed { hash, temporary } => SecretHash::from_phc(hash)
            .map(|hash| PasswordDocument::Hashed(HashedPassword { hash, temporary }))
            .map_err(|err| CompatError::status(StatusCode::BAD_REQUEST, &err.to_string())),
    }
}

use kc_model::{Attributes, StringMap};
use kc_oidc::TokenSubject;
use serde::Serialize;

/// What a token is about, as components read it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Subject<'a> {
    user: User<'a>,
    client_id: &'a str,
    roles: Vec<Role<'a>>,
    /// Paths of the realm groups the user is a direct member of.
    groups: &'a [String],
    /// Aliases of the user's organizations the token shows.
    organizations: Vec<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session: Option<Session<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acr: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct User<'a> {
    id: String,
    username: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<&'a str>,
    email_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_name: Option<&'a str>,
    attributes: &'a Attributes,
}

#[derive(Serialize)]
struct Role<'a> {
    name: &'a str,
    /// The client owning a client role.
    #[serde(skip_serializing_if = "Option::is_none")]
    client: Option<&'a str>,
}

#[derive(Serialize)]
struct Session<'a> {
    id: String,
    notes: &'a StringMap,
}

impl<'a> User<'a> {
    fn of(user: &'a kc_model::User) -> Self {
        Self {
            id: user.id.to_string(),
            username: user.username.as_str(),
            email: user.email.as_ref().map(|email| email.address.as_str()),
            email_verified: user.email.as_ref().is_some_and(|email| email.verified),
            first_name: user.first_name.as_deref(),
            last_name: user.last_name.as_deref(),
            attributes: &user.attributes,
        }
    }
}

/// `user` as the JSON document components receive.
pub(crate) fn user(user: &kc_model::User) -> String {
    serde_json::to_string(&User::of(user)).unwrap_or_default()
}

/// `subject` as the JSON document components receive.
pub(crate) fn document(subject: &TokenSubject) -> String {
    Subject {
        user: User::of(&subject.user),
        client_id: subject.client.client_id.as_str(),
        roles: subject
            .roles
            .iter()
            .map(|role| Role {
                name: &role.name,
                client: role.client().map(|(client, _)| client.as_str()),
            })
            .collect(),
        groups: &subject.groups,
        organizations: subject
            .organizations
            .iter()
            .map(|organization| organization.organization.alias.as_str())
            .collect(),
        session: subject.session.as_ref().map(|session| Session {
            id: session.id.to_string(),
            notes: &session.notes,
        }),
        acr: subject.acr.as_deref(),
    }
    .to_json()
}

impl Subject<'_> {
    fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

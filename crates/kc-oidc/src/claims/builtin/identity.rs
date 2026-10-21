use kc_model::vocabulary::{attribute, claim};
use kc_model::{Claim, HardcodedClaim, SessionNoteClaim, User, UserClaim, UserField};
use serde_json::{Map, Value};

use crate::claims::mapped::MappedToken;
use crate::claims::mapper::ClaimMapper;
use crate::claims::subject::TokenSubject;
use crate::claims::value::claim_value;
use crate::vocabulary::separator;

pub(crate) struct SubjectMapper;

impl ClaimMapper for SubjectMapper {
    fn map(&self, token: MappedToken, subject: &TokenSubject) -> MappedToken {
        token.with_value(claim::SUBJECT, Value::String(subject.user.id.to_string()))
    }
}

pub(crate) struct AuthTimeMapper;

impl ClaimMapper for AuthTimeMapper {
    fn map(&self, token: MappedToken, subject: &TokenSubject) -> MappedToken {
        match &subject.session {
            Some(session) => token.with_value(
                claim::AUTH_TIME,
                session.authenticated_at.timestamp().into(),
            ),
            None => token,
        }
    }
}

pub(crate) struct FullNameMapper;

impl ClaimMapper for FullNameMapper {
    fn map(&self, token: MappedToken, subject: &TokenSubject) -> MappedToken {
        let user = &subject.user;
        let name = [user.first_name.as_deref(), user.last_name.as_deref()]
            .into_iter()
            .flatten()
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(separator::NAME_PARTS);
        if name.is_empty() {
            token
        } else {
            token.with_value(claim::NAME, Value::String(name))
        }
    }
}

pub(crate) struct AddressMapper;

const ADDRESS_FIELDS: [(&str, &str); 6] = [
    (attribute::address::FORMATTED, claim::address::FORMATTED),
    (attribute::address::STREET, claim::address::STREET_ADDRESS),
    (attribute::address::LOCALITY, claim::address::LOCALITY),
    (attribute::address::REGION, claim::address::REGION),
    (attribute::address::POSTAL_CODE, claim::address::POSTAL_CODE),
    (attribute::address::COUNTRY, claim::address::COUNTRY),
];

impl ClaimMapper for AddressMapper {
    fn map(&self, token: MappedToken, subject: &TokenSubject) -> MappedToken {
        let address: Map<String, Value> = ADDRESS_FIELDS
            .iter()
            .filter_map(|(attribute, claim)| {
                first_attribute(&subject.user, attribute)
                    .map(|value| ((*claim).to_owned(), Value::String(value.to_owned())))
            })
            .collect();
        if address.is_empty() {
            token
        } else {
            token.with_value(claim::ADDRESS, Value::Object(address))
        }
    }
}

pub(crate) struct AcrMapper;

impl ClaimMapper for AcrMapper {
    fn map(&self, token: MappedToken, subject: &TokenSubject) -> MappedToken {
        match &subject.acr {
            Some(acr) => token.with_value(claim::ACR, Value::String(acr.clone())),
            None => token,
        }
    }
}

pub(crate) struct AmrMapper;

impl ClaimMapper for AmrMapper {
    fn map(&self, token: MappedToken, subject: &TokenSubject) -> MappedToken {
        let methods: Vec<Value> = subject
            .session
            .iter()
            .flat_map(|session| &session.assurance.methods)
            .map(|method| Value::String(method.as_str().to_owned()))
            .collect();
        if methods.is_empty() {
            token
        } else {
            token.with_value(claim::AMR, Value::Array(methods))
        }
    }
}

impl ClaimMapper for UserClaim {
    fn map(&self, token: MappedToken, subject: &TokenSubject) -> MappedToken {
        write(token, &self.claim, field_values(&subject.user, &self.field))
    }
}

impl ClaimMapper for SessionNoteClaim {
    fn map(&self, token: MappedToken, subject: &TokenSubject) -> MappedToken {
        let note = subject
            .session
            .as_ref()
            .and_then(|session| session.notes.get(&self.note))
            .map(|value| Value::String(value.clone()));
        write(token, &self.claim, note.into_iter().collect())
    }
}

impl ClaimMapper for HardcodedClaim {
    fn map(&self, token: MappedToken, _: &TokenSubject) -> MappedToken {
        write(token, &self.claim, vec![Value::String(self.value.clone())])
    }
}

fn write(token: MappedToken, claim: &Claim, values: Vec<Value>) -> MappedToken {
    match claim_value(values, claim.claim_type, claim.multivalued) {
        Some(value) => token.with_claim(&claim.path, value, claim.multivalued),
        None => token,
    }
}

fn field_values(user: &User, field: &UserField) -> Vec<Value> {
    let single = |value: Option<Value>| value.into_iter().collect();
    match field {
        UserField::Id => single(Some(Value::String(user.id.to_string()))),
        UserField::Username => single(Some(Value::String(user.username.to_string()))),
        UserField::Email => single(
            user.email
                .as_ref()
                .map(|email| Value::String(email.address.to_string())),
        ),
        UserField::EmailVerified => single(Some(Value::Bool(
            user.email.as_ref().is_some_and(|email| email.verified),
        ))),
        UserField::FirstName => single(user.first_name.clone().map(Value::String)),
        UserField::LastName => single(user.last_name.clone().map(Value::String)),
        UserField::CreatedAt => single(Some(user.created_at.timestamp_millis().into())),
        UserField::Attribute(name) => user
            .attributes
            .get(name.as_str())
            .into_iter()
            .flatten()
            .map(|value| Value::String(value.clone()))
            .collect(),
    }
}

fn first_attribute<'a>(user: &'a User, name: &str) -> Option<&'a str> {
    user.attributes
        .get(name)
        .and_then(|values| values.first())
        .map(String::as_str)
        .filter(|value| !value.is_empty())
}

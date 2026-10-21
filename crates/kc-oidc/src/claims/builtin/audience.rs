use std::collections::BTreeSet;

use kc_model::vocabulary::claim;
use kc_model::{Audience, AudienceClaim, Client, WebOrigins};
use serde_json::Value;

use crate::claims::mapped::MappedToken;
use crate::claims::mapper::ClaimMapper;
use crate::claims::subject::TokenSubject;

impl ClaimMapper for AudienceClaim {
    fn map(&self, token: MappedToken, subject: &TokenSubject) -> MappedToken {
        match &self.audience {
            Audience::Client(id) => match subject.audiences.get(id) {
                Some(client_id) => token.with_audience(client_id.as_str()),
                None => token,
            },
            Audience::Custom(audience) => token.with_audience(audience.clone()),
        }
    }
}

pub(crate) struct AudienceResolveMapper;

impl ClaimMapper for AudienceResolveMapper {
    fn map(&self, token: MappedToken, subject: &TokenSubject) -> MappedToken {
        subject
            .client_roles()
            .into_keys()
            .filter(|(_, id)| *id != subject.client.id)
            .fold(token, |token, (client_id, _)| {
                token.with_audience(client_id.as_str())
            })
    }
}

pub(crate) struct AllowedWebOriginsMapper;

impl ClaimMapper for AllowedWebOriginsMapper {
    fn map(&self, token: MappedToken, subject: &TokenSubject) -> MappedToken {
        let origins = allowed_origins(&subject.client);
        if origins.is_empty() {
            token
        } else {
            token.with_value(
                claim::ALLOWED_ORIGINS,
                Value::Array(origins.into_iter().map(Value::String).collect()),
            )
        }
    }
}

/// Origins allowed for CORS requests of `client`.
pub fn allowed_origins(client: &Client) -> BTreeSet<String> {
    match client
        .oidc()
        .map(|settings| (&settings.web_origins, settings))
    {
        Some((WebOrigins::Listed(origins), _)) => origins
            .iter()
            .map(|origin| origin.as_str().to_owned())
            .collect(),
        Some((WebOrigins::FromRedirectUris, settings)) => settings
            .redirect_uris
            .iter()
            .map(url::Url::origin)
            .filter(url::Origin::is_tuple)
            .map(|origin| origin.ascii_serialization())
            .collect(),
        None => BTreeSet::new(),
    }
}

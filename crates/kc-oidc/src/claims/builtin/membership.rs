use kc_model::vocabulary::{claim, separator};
use kc_model::{GroupsClaim, OrganizationFormat, OrganizationsClaim};
use serde_json::{Map, Value};

use crate::claims::mapped::MappedToken;
use crate::claims::mapper::ClaimMapper;
use crate::claims::subject::TokenSubject;

impl ClaimMapper for GroupsClaim {
    fn map(&self, token: MappedToken, subject: &TokenSubject) -> MappedToken {
        let groups: Vec<Value> = subject
            .groups
            .iter()
            .map(|path| {
                if self.full_path {
                    path.clone()
                } else {
                    path.rsplit(separator::GROUP_PATH)
                        .next()
                        .unwrap_or(path)
                        .to_owned()
                }
            })
            .map(Value::String)
            .collect();
        if groups.is_empty() {
            token
        } else {
            token.with_claim(&self.claim, Value::Array(groups), true)
        }
    }
}

impl ClaimMapper for OrganizationsClaim {
    fn map(&self, token: MappedToken, subject: &TokenSubject) -> MappedToken {
        if subject.organizations.is_empty() {
            return token;
        }
        let value = match self.format {
            OrganizationFormat::Aliases => Value::Array(
                subject
                    .organizations
                    .iter()
                    .map(|organization| Value::String(organization.alias.to_string()))
                    .collect(),
            ),
            OrganizationFormat::Detailed { id, attributes } => Value::Object(
                subject
                    .organizations
                    .iter()
                    .map(|organization| {
                        let id = id.then(|| {
                            (
                                claim::ORGANIZATION_ID.to_owned(),
                                organization.id.to_string().into(),
                            )
                        });
                        let attributes = organization.attributes.iter().filter(|_| attributes).map(
                            |(name, values)| {
                                (
                                    name.clone(),
                                    Value::Array(
                                        values.iter().cloned().map(Value::String).collect(),
                                    ),
                                )
                            },
                        );
                        let details: Map<String, Value> =
                            id.into_iter().chain(attributes).collect();
                        (organization.alias.to_string(), Value::Object(details))
                    })
                    .collect(),
            ),
        };
        token.with_claim(&self.claim, value, false)
    }
}

use kc_model::{Email, IdentityProvider, NameIdFormat, SamlPrincipal, SamlProviderConfig};
use kc_oidc::Claims;
use kc_saml::{AssertedAttribute, AssertedName, AssertedUser};
use serde_json::Value;

use crate::error::{BrokerError, BrokerResult};
use crate::identity::BrokeredIdentity;

/// The identity `user` is at `provider`: the principal the provider's configuration names, the
/// e-mail address of an e-mail name ID, the attributes as claims by name.
pub(super) fn identity(
    provider: &IdentityProvider,
    config: &SamlProviderConfig,
    user: AssertedUser,
) -> BrokerResult<BrokeredIdentity> {
    let first = |matches: &dyn Fn(&AssertedAttribute) -> bool| {
        user.attributes
            .iter()
            .find(|attribute| matches(attribute))
            .and_then(|attribute| attribute.values.first().cloned())
    };
    let named = |format: NameIdFormat| {
        user.name_id
            .as_ref()
            .filter(|name_id| name_id.format.as_deref() == Some(format.uri()))
    };
    let subject = match &config.principal {
        SamlPrincipal::NameId => user
            .name_id
            .as_ref()
            .filter(|_| named(NameIdFormat::Transient).is_none())
            .map(|name_id| name_id.value.clone()),
        SamlPrincipal::Attribute { name } => first(&|attribute| attribute.name == *name),
        SamlPrincipal::FriendlyName { name } => {
            first(&|attribute| attribute.friendly_name.as_deref() == Some(name.as_str()))
        }
    }
    .filter(|subject| !subject.is_empty())
    .ok_or_else(|| {
        BrokerError::invalid_response("the assertion names no user the provider keeps")
    })?;
    let email =
        named(NameIdFormat::EmailAddress).and_then(|name_id| Email::parse(&name_id.value).ok());
    let claims: Claims = user
        .attributes
        .iter()
        .map(|attribute| {
            (
                attribute.name.clone(),
                Value::Array(
                    attribute
                        .values
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            )
        })
        .collect();
    Ok(BrokeredIdentity {
        provider: provider.alias.clone(),
        subject: subject.clone(),
        username: Some(subject),
        email,
        email_verified: false,
        first_name: None,
        last_name: None,
        session_id: user.session_index,
        claims,
        session_notes: user.name_id.iter().flat_map(AssertedName::notes).collect(),
        tokens: None,
    })
}

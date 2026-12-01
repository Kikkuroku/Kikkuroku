use kc_crypto::SigningKey;
use kc_model::{SamlBinding, Timestamp};
use url::Url;

use crate::asserted::AssertedName;
use crate::binding::MessageKind;
use crate::error::SamlResult;
use crate::outgoing::{Outgoing, send};
use crate::response::{assertion_element, instant as written, protocol};
use crate::vocabulary::{USER_LOGOUT, VERSION, saml, samlp};

/// A logout request the realm sends a provider, or an identity provider, for a session that
/// ended (SAML Core 3.7.1).
#[derive(Debug, Clone, Copy)]
pub struct LogoutNotice<'a> {
    /// A fresh `xs:ID`.
    pub id: &'a str,
    /// The realm's entity ID.
    pub issuer: &'a str,
    /// The provider's logout endpoint.
    pub destination: &'a Url,
    pub issued_at: Timestamp,
    /// The `NameID` of the user in the assertions of the session.
    pub name_id: &'a AssertedName,
    /// The ended session, as assertions name it; none for every session of the user.
    pub session_index: Option<&'a str>,
}

impl LogoutNotice<'_> {
    /// The request, for a user who logged out, by `binding` with `relay_state`, signed by
    /// `key` when given: enveloped over HTTP-POST, in the query over HTTP-Redirect.
    pub fn send(
        &self,
        key: Option<&SigningKey>,
        binding: SamlBinding,
        relay_state: Option<&str>,
    ) -> SamlResult<Outgoing> {
        let message = protocol(samlp::LOGOUT_REQUEST)
            .with_attribute(saml::ID, self.id)
            .with_attribute(saml::VERSION, VERSION)
            .with_attribute(saml::ISSUE_INSTANT, written(self.issued_at))
            .with_attribute(samlp::DESTINATION, self.destination.as_str())
            .with_attribute(samlp::REASON, USER_LOGOUT)
            .with_child(assertion_element(saml::ISSUER).with_text(self.issuer))
            .with_child(
                assertion_element(saml::NAME_ID)
                    .with_attribute_if(saml::FORMAT, self.name_id.format.as_deref())
                    .with_attribute_if(saml::NAME_QUALIFIER, self.name_id.name_qualifier.as_deref())
                    .with_attribute_if(
                        saml::SP_NAME_QUALIFIER,
                        self.name_id.sp_name_qualifier.as_deref(),
                    )
                    .with_text(self.name_id.value.clone()),
            )
            .with_children(
                self.session_index
                    .map(|index| protocol(samlp::SESSION_INDEX).with_text(index)),
            )
            .build();
        send(
            message,
            MessageKind::Request,
            self.destination,
            binding,
            relay_state,
            key,
        )
    }
}

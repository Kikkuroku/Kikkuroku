use kc_model::SaturatingTime;
use kc_xmlsec::Element;

use crate::element::{child, children};
use crate::error::{SamlError, SamlResult};
use crate::request::instant;
use crate::vocabulary::{ASSERTION_NAMESPACE, VERSION, saml};

use super::{AssertedAttribute, AssertedName, AssertedUser, ExpectedResponse};

impl ExpectedResponse<'_> {
    /// The user of `assertion`, once its issuer, subject confirmation and conditions hold.
    pub(super) fn checked(&self, assertion: &Element) -> SamlResult<AssertedUser> {
        if assertion.attribute(None, saml::VERSION) != Some(VERSION) {
            return Err(SamlError::malformed("only SAML 2.0 assertions are taken"));
        }
        if child(assertion, ASSERTION_NAMESPACE, saml::ISSUER)
            .map(|issuer| issuer.text().trim().to_owned())
            .as_deref()
            != Some(self.issuer)
        {
            return Err(SamlError::malformed(
                "another provider issued the assertion",
            ));
        }
        let subject = child(assertion, ASSERTION_NAMESPACE, saml::SUBJECT)
            .ok_or_else(|| SamlError::malformed("the assertion has no subject"))?;
        let confirmed = children(subject, ASSERTION_NAMESPACE, saml::SUBJECT_CONFIRMATION)
            .filter(|confirmation| confirmation.attribute(None, saml::METHOD) == Some(saml::BEARER))
            .filter_map(|confirmation| {
                child(
                    confirmation,
                    ASSERTION_NAMESPACE,
                    saml::SUBJECT_CONFIRMATION_DATA,
                )
            })
            .map(|data| self.confirms(data))
            .collect::<SamlResult<Vec<bool>>>()?
            .into_iter()
            .any(|confirms| confirms);
        if !confirmed {
            return Err(SamlError::malformed(
                "no bearer subject confirmation for the realm",
            ));
        }
        let conditions = child(assertion, ASSERTION_NAMESPACE, saml::CONDITIONS)
            .ok_or_else(|| SamlError::malformed("the assertion has no conditions"))?;
        self.in_time(conditions)?;
        let restrictions: Vec<&Element> =
            children(conditions, ASSERTION_NAMESPACE, saml::AUDIENCE_RESTRICTION).collect();
        let addressed = !restrictions.is_empty()
            && restrictions.iter().all(|restriction| {
                children(restriction, ASSERTION_NAMESPACE, saml::AUDIENCE)
                    .any(|audience| audience.text().trim() == self.audience)
            });
        if !addressed {
            return Err(SamlError::malformed(
                "the assertion is for another audience",
            ));
        }
        Ok(AssertedUser {
            name_id: child(subject, ASSERTION_NAMESPACE, saml::NAME_ID).map(|name_id| {
                let attribute = |name| name_id.attribute(None, name).map(str::to_owned);
                AssertedName {
                    format: attribute(saml::FORMAT),
                    name_qualifier: attribute(saml::NAME_QUALIFIER),
                    sp_name_qualifier: attribute(saml::SP_NAME_QUALIFIER),
                    value: name_id.text().trim().to_owned(),
                }
            }),
            session_index: child(assertion, ASSERTION_NAMESPACE, saml::AUTHN_STATEMENT)
                .and_then(|statement| statement.attribute(None, saml::SESSION_INDEX))
                .map(str::to_owned),
            attributes: children(assertion, ASSERTION_NAMESPACE, saml::ATTRIBUTE_STATEMENT)
                .flat_map(|statement| children(statement, ASSERTION_NAMESPACE, saml::ATTRIBUTE))
                .filter_map(|attribute| {
                    Some(AssertedAttribute {
                        name: attribute.attribute(None, saml::NAME)?.to_owned(),
                        friendly_name: attribute
                            .attribute(None, saml::FRIENDLY_NAME)
                            .map(str::to_owned),
                        values: children(attribute, ASSERTION_NAMESPACE, saml::ATTRIBUTE_VALUE)
                            .map(Element::text)
                            .collect(),
                    })
                })
                .collect(),
        })
    }

    /// Whether the subject confirmation `data` is for the recipient and names the request, and
    /// has not expired. Without the request's id, an assertion taken from one login would sign
    /// in another, even when only the assertion is signed.
    fn confirms(&self, data: &Element) -> SamlResult<bool> {
        let expired = match data.attribute(None, saml::NOT_ON_OR_AFTER) {
            Some(expiry) => instant(expiry)?.saturating_add(self.clock_skew) <= self.now,
            None => true,
        };
        Ok(
            data.attribute(None, saml::RECIPIENT) == Some(self.recipient)
                && data.attribute(None, saml::IN_RESPONSE_TO) == Some(self.in_response_to)
                && !expired,
        )
    }

    /// Whether the times of `conditions` hold now, within the clock skew.
    fn in_time(&self, conditions: &Element) -> SamlResult<()> {
        let early = conditions
            .attribute(None, saml::NOT_BEFORE)
            .map(instant)
            .transpose()?
            .is_some_and(|start| self.now.saturating_add(self.clock_skew) < start);
        let late = conditions
            .attribute(None, saml::NOT_ON_OR_AFTER)
            .map(instant)
            .transpose()?
            .is_some_and(|end| end.saturating_add(self.clock_skew) <= self.now);
        if early || late {
            Err(SamlError::malformed("the assertion is not valid now"))
        } else {
            Ok(())
        }
    }
}

use std::collections::BTreeSet;

use kc_authn::required_action::{ConfigureRecoveryCodes, DEFAULT_WARNING_THRESHOLD};
use kc_authn::{CredentialAction, RequiredActions};
use kc_model::validation::{Validated, validated};
use kc_model::{
    Alias, AuthenticatorTransport, BackupState, CREDENTIAL_LABEL_LENGTH, Credential,
    CredentialCategory, CredentialData, CredentialId, CredentialKind, CredentialMultiplicity,
    NotBlank, RequestedAction, RequiredAction, Rule, Timestamp,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::violation::Refusal;
use crate::vocabulary::field;

/// A kind of credential as the user sees it: their credentials of the kind, and the actions a
/// client may ask them to go through (`kc_action`) to change these.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CredentialKindRepresentation {
    pub kind: CredentialKind,
    pub category: CredentialCategory,
    /// Whether the user may remove credentials of this kind.
    pub removable: bool,
    /// Adds a credential of the kind; absent when the realm offers no such action, or when the
    /// user holds the one credential of the kind they may have.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create_action: Option<String>,
    /// Replaces the user's credential of a kind users hold one of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_action: Option<String>,
    /// The user's credentials of the kind, oldest first.
    pub credentials: Vec<CredentialRepresentation>,
}

/// One of the user's credentials, without its secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CredentialRepresentation {
    pub id: CredentialId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub created_at: Timestamp,
    /// Removes the credential once the user confirms; absent when the user may not remove it
    /// or the realm offers no such action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete_action: Option<String>,
    /// What credentials of its kind tell about themselves; absent for passwords and OTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<CredentialDetailsRepresentation>,
}

/// What a credential tells about itself, by kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum CredentialDetailsRepresentation {
    /// A passkey or a security key.
    Authenticator(AuthenticatorRepresentation),
    RecoveryCodes(RecoveryCodesRepresentation),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorRepresentation {
    /// The authenticator's model, when it names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aaguid: Option<Uuid>,
    /// How browsers reach the authenticator.
    pub transports: BTreeSet<AuthenticatorTransport>,
    /// Whether the key can leave the authenticator, and whether it was backed up.
    pub backup: BackupState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryCodesRepresentation {
    /// Codes not used yet.
    pub remaining: usize,
    /// Fewer codes remain than the realm's warning threshold: the user should set up new ones.
    pub running_low: bool,
}

/// A new label for a credential.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialLabel {
    pub label: String,
}

/// The actions of a realm that clients may ask users to go through to change their
/// credentials.
#[derive(Clone, Copy)]
pub(crate) struct Offers<'a> {
    pub(crate) actions: &'a RequiredActions,
    pub(crate) defined: &'a [RequiredAction],
}

impl<'a> Offers<'a> {
    fn set_up(self, kind: CredentialKind) -> Option<&'a Alias> {
        self.actions
            .offering(self.defined, CredentialAction::SetsUp(kind))
    }

    /// How few unused recovery codes are running low, as the realm's action setting them up
    /// is configured.
    fn recovery_threshold(self) -> usize {
        self.actions
            .offered(
                self.defined,
                CredentialAction::SetsUp(CredentialKind::RecoveryCodes),
            )
            .map_or(
                DEFAULT_WARNING_THRESHOLD,
                ConfigureRecoveryCodes::warning_threshold,
            )
    }

    fn removal(self, credential: &Credential) -> Option<String> {
        self.actions
            .offering(self.defined, CredentialAction::Removes)
            .filter(|_| credential.kind().removable())
            .map(|alias| {
                RequestedAction::new(alias.clone())
                    .with_parameter(credential.id.to_string())
                    .to_string()
            })
    }
}

impl CredentialKindRepresentation {
    /// `kind` with the user's `credentials` of it; `None` when there is nothing to show: a kind
    /// nobody signs in with, or one the user holds no credential of and cannot set up.
    pub(crate) fn of(
        kind: CredentialKind,
        credentials: &[Credential],
        offers: Offers<'_>,
    ) -> Option<Self> {
        let category = kind.category()?;
        let held: Vec<&Credential> = credentials
            .iter()
            .filter(|credential| credential.kind() == kind)
            .collect();
        let set_up = offers.set_up(kind).map(ToString::to_string);
        let (create_action, update_action) = match kind.multiplicity() {
            CredentialMultiplicity::Single if !held.is_empty() => (None, set_up),
            CredentialMultiplicity::Single | CredentialMultiplicity::Multiple => (set_up, None),
        };
        let shown = !held.is_empty() || create_action.is_some();
        shown.then(|| Self {
            kind,
            category,
            removable: kind.removable(),
            create_action,
            update_action,
            credentials: held
                .into_iter()
                .map(|credential| CredentialRepresentation::of(credential, offers))
                .collect(),
        })
    }
}

impl CredentialRepresentation {
    pub(crate) fn of(credential: &Credential, offers: Offers<'_>) -> Self {
        Self {
            id: credential.id,
            label: credential.label.clone(),
            created_at: credential.created_at,
            delete_action: offers.removal(credential),
            details: CredentialDetailsRepresentation::of(&credential.data, offers),
        }
    }
}

impl CredentialDetailsRepresentation {
    fn of(data: &CredentialData, offers: Offers<'_>) -> Option<Self> {
        match data {
            CredentialData::WebAuthn(authenticator) => {
                Some(Self::Authenticator(AuthenticatorRepresentation {
                    aaguid: authenticator.aaguid,
                    transports: authenticator.transports.clone(),
                    backup: authenticator.backup,
                }))
            }
            CredentialData::RecoveryCodes(codes) => {
                Some(Self::RecoveryCodes(RecoveryCodesRepresentation {
                    remaining: codes.len(),
                    running_low: codes.len() < offers.recovery_threshold(),
                }))
            }
            CredentialData::Password(_)
            | CredentialData::Otp(_)
            | CredentialData::PasswordHistory(_) => None,
        }
    }
}

impl CredentialLabel {
    /// The label without surrounding whitespace: not blank and within
    /// [`CREDENTIAL_LABEL_LENGTH`].
    pub(crate) fn validated(self) -> Validated<String> {
        let label = self.label.trim();
        let refused = NotBlank
            .refused(label, field::LABEL, |_| Refusal::MissingCredentialLabel)
            .or_else(|| {
                CREDENTIAL_LABEL_LENGTH.refused(label, field::LABEL, |broken| {
                    Refusal::CredentialLabelTooLong {
                        max: broken.limit(),
                    }
                })
            });
        validated(label.to_owned(), refused)
    }
}

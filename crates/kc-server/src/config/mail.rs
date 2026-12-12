use std::num::NonZeroU64;
use std::time::Duration;

use kc_core::{InvitationLimits, RecipientLimit};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// How much e-mail realms send to one address and on behalf of one organization. Counted in
/// the storage, so every instance sees the same numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct MailLimitsConfig {
    /// How many organization invitations, and separately how many notices of account events,
    /// one address gets from a realm within `period_secs`. Further invitations are refused
    /// (429), further notices are dropped.
    pub per_recipient: u32,
    /// How many invitations an organization may have pending; further ones are refused (429).
    pub pending_invitations: u32,
    /// To how many new addresses an organization may send invitations within `period_secs`;
    /// resends do not count. Further ones are refused (429).
    pub invited_addresses: u32,
    /// The period `per_recipient` and `invited_addresses` count in.
    pub period_secs: NonZeroU64,
}

impl Default for MailLimitsConfig {
    fn default() -> Self {
        let (recipient, invitations) = (RecipientLimit::default(), InvitationLimits::default());
        Self {
            per_recipient: recipient.max,
            pending_invitations: invitations.pending,
            invited_addresses: invitations.addresses,
            period_secs: NonZeroU64::new(recipient.per.as_secs()).unwrap_or(NonZeroU64::MIN),
        }
    }
}

impl MailLimitsConfig {
    fn period(self) -> Duration {
        Duration::from_secs(self.period_secs.get())
    }

    pub(crate) fn recipient_limit(self) -> RecipientLimit {
        RecipientLimit {
            max: self.per_recipient,
            per: self.period(),
        }
    }

    pub(crate) fn invitation_limits(self) -> InvitationLimits {
        InvitationLimits {
            pending: self.pending_invitations,
            addresses: self.invited_addresses,
            per: self.period(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_are_the_limits_defaults() {
        let config = MailLimitsConfig::default();
        assert_eq!(config.recipient_limit(), RecipientLimit::default());
        assert_eq!(config.invitation_limits(), InvitationLimits::default());
    }

    #[test]
    fn the_period_applies_to_both_rates() {
        let config = MailLimitsConfig {
            per_recipient: 2,
            invited_addresses: 3,
            period_secs: NonZeroU64::new(60).unwrap(),
            ..MailLimitsConfig::default()
        };
        let minute = Duration::from_secs(60);
        assert_eq!(
            config.recipient_limit(),
            RecipientLimit {
                max: 2,
                per: minute
            }
        );
        assert_eq!(
            (
                config.invitation_limits().addresses,
                config.invitation_limits().per
            ),
            (3, minute)
        );
    }
}

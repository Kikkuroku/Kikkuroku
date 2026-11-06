use kc_model::{Alias, FlowStepId, StringMap};

use super::ComponentError;
use crate::vocabulary::note;

/// Entries a component's state may have at most.
pub const MAX_STATE_ENTRIES: usize = 32;
/// Bytes a value of a component's state may have at most.
pub const MAX_STATE_VALUE: usize = 1024;

/// The note keeping a component's state: one per flow step or required action, so a
/// challenge replaces it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StateKey(String);

impl StateKey {
    pub(super) fn step(step: FlowStepId) -> Self {
        Self([note::COMPONENT_STATE, &step.to_string()].concat())
    }

    pub(super) fn action(alias: &Alias) -> Self {
        Self([note::ACTION_STATE, alias.as_str()].concat())
    }
}

/// The state the last challenge kept under `key`; none when it kept nothing.
pub(super) fn kept(notes: &StringMap, key: &StateKey) -> StringMap {
    notes
        .get(&key.0)
        .and_then(|kept| serde_json::from_str(kept).ok())
        .unwrap_or_default()
}

/// The notes keeping `state` under `key`, unless it is larger than a state may be.
pub(super) fn notes(key: &StateKey, state: &StringMap) -> Result<StringMap, ComponentError> {
    if state.len() > MAX_STATE_ENTRIES {
        return Err(ComponentError::new(format!(
            "the state has more than {MAX_STATE_ENTRIES} entries"
        )));
    }
    if state
        .iter()
        .any(|(name, value)| name.len() > MAX_STATE_VALUE || value.len() > MAX_STATE_VALUE)
    {
        return Err(ComponentError::new(format!(
            "an entry of the state is longer than {MAX_STATE_VALUE} bytes"
        )));
    }
    let kept = serde_json::to_string(state).map_err(ComponentError::new)?;
    Ok(StringMap::from([(key.0.clone(), kept)]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(entries: &[(&str, &str)]) -> StringMap {
        entries
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn a_step_reads_back_what_its_last_challenge_kept() {
        let step = StateKey::step(FlowStepId::generate());
        let kept_state = state(&[("sent", "1"), ("channel", "sms")]);
        let notes = notes(&step, &kept_state).unwrap();
        assert_eq!(kept(&notes, &step), kept_state);
        let other = StateKey::step(FlowStepId::generate());
        assert!(kept(&notes, &other).is_empty(), "another step's");
        let action = StateKey::action(&Alias::parse("notice").unwrap());
        assert!(kept(&notes, &action).is_empty(), "an action's");
        assert!(kept(&StringMap::new(), &step).is_empty());
    }

    #[test]
    fn states_beyond_the_limits_are_refused() {
        let step = StateKey::step(FlowStepId::generate());
        let many: StringMap = (0..=MAX_STATE_ENTRIES)
            .map(|n| (n.to_string(), String::new()))
            .collect();
        assert!(notes(&step, &many).is_err());
        let long = state(&[("value", &"x".repeat(MAX_STATE_VALUE + 1))]);
        assert!(notes(&step, &long).is_err());
    }
}

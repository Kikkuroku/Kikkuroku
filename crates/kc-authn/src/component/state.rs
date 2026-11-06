use kc_model::{FlowStepId, StringMap};

use super::ComponentError;
use crate::vocabulary::note;

/// Entries a step component's state may have at most.
pub const MAX_STATE_ENTRIES: usize = 32;
/// Bytes a value of a step component's state may have at most.
pub const MAX_STATE_VALUE: usize = 1024;

/// The note keeping the state of the step `step`, one per step so a challenge replaces it.
fn key(step: FlowStepId) -> String {
    [note::COMPONENT_STATE, &step.to_string()].concat()
}

/// The state the step's last challenge kept; none when it kept nothing.
pub(super) fn kept(notes: &StringMap, step: FlowStepId) -> StringMap {
    notes
        .get(&key(step))
        .and_then(|kept| serde_json::from_str(kept).ok())
        .unwrap_or_default()
}

/// The notes keeping `state` for the step, unless it is larger than a state may be.
pub(super) fn notes(step: FlowStepId, state: &StringMap) -> Result<StringMap, ComponentError> {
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
    Ok(StringMap::from([(key(step), kept)]))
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
        let step = FlowStepId::generate();
        let kept_state = state(&[("sent", "1"), ("channel", "sms")]);
        let notes = notes(step, &kept_state).unwrap();
        assert_eq!(kept(&notes, step), kept_state);
        assert!(
            kept(&notes, FlowStepId::generate()).is_empty(),
            "another step's"
        );
        assert!(kept(&StringMap::new(), step).is_empty());
    }

    #[test]
    fn states_beyond_the_limits_are_refused() {
        let step = FlowStepId::generate();
        let many: StringMap = (0..=MAX_STATE_ENTRIES)
            .map(|n| (n.to_string(), String::new()))
            .collect();
        assert!(notes(step, &many).is_err());
        let long = state(&[("value", &"x".repeat(MAX_STATE_VALUE + 1))]);
        assert!(notes(step, &long).is_err());
    }
}

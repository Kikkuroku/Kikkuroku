use std::sync::Arc;

use arc_swap::ArcSwap;
use kc_storage::StorageResult;

/// Applies a pure `step` to the value in `cell`; `None` means "no change". The step may run
/// several times when other writers win the race, so it must not have side effects.
pub(crate) fn transition<S, T>(
    cell: &ArcSwap<S>,
    step: impl Fn(&S) -> StorageResult<(Option<S>, T)>,
) -> StorageResult<T> {
    loop {
        let current = cell.load_full();
        match step(&current)? {
            (None, output) => return Ok(output),
            (Some(next), output) => {
                let previous = cell.compare_and_swap(&current, Arc::new(next));
                if Arc::ptr_eq(&previous, &current) {
                    return Ok(output);
                }
            }
        }
    }
}

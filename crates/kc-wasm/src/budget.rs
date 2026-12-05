//! What one call of a component may allocate.

use wasmtime::{ResourceLimiter, bail};

/// The memory of one call: its linear memories and its garbage-collected heap are bounded
/// together, however many of them the component has. Growing one past what is left traps.
/// Tables are bounded by the engine's pool.
#[derive(Debug)]
pub(crate) struct CallBudget {
    memory: usize,
    granted: usize,
}

impl CallBudget {
    pub(crate) fn new(memory: usize) -> Self {
        Self { memory, granted: 0 }
    }
}

impl ResourceLimiter for CallBudget {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        let within = self
            .granted
            .checked_add(desired.saturating_sub(current))
            .filter(|total| *total <= self.memory)
            .filter(|_| maximum.is_none_or(|maximum| desired <= maximum));
        match within {
            Some(total) => {
                self.granted = total;
                Ok(true)
            }
            None => bail!(
                "growing a memory to {desired} bytes passes the {} bytes the call may hold",
                self.memory
            ),
        }
    }

    fn memory_grow_failed(&mut self, error: wasmtime::Error) -> wasmtime::Result<()> {
        Err(error)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        match maximum {
            Some(maximum) if desired > maximum => {
                bail!("growing a table to {desired} elements passes its maximum of {maximum}")
            }
            _ => Ok(true),
        }
    }

    fn table_grow_failed(&mut self, error: wasmtime::Error) -> wasmtime::Result<()> {
        Err(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: usize = 8;

    #[test]
    fn memories_grow_within_one_budget() {
        let mut budget = CallBudget::new(LIMIT);
        assert!(budget.memory_growing(0, 3, None).unwrap());
        assert!(budget.memory_growing(0, 3, None).unwrap());
        assert!(budget.memory_growing(3, 5, None).unwrap());
        assert!(
            budget.memory_growing(3, 4, None).is_err(),
            "9 of 8 in all, though each memory is below the limit"
        );
        assert!(budget.memory_growing(0, usize::MAX, None).is_err());
    }

    #[test]
    fn a_refused_growth_takes_nothing_from_the_budget() {
        let mut budget = CallBudget::new(LIMIT);
        assert!(budget.memory_growing(0, LIMIT + 1, None).is_err());
        assert!(budget.memory_growing(0, LIMIT, None).unwrap());
    }

    #[test]
    fn growth_stays_within_a_declared_maximum() {
        let mut budget = CallBudget::new(LIMIT);
        assert!(budget.memory_growing(0, 4, Some(2)).is_err());
        assert!(budget.table_growing(0, 4, Some(2)).is_err());
        assert!(budget.table_growing(0, 4, Some(4)).unwrap());
        assert!(budget.table_growing(0, 4, None).unwrap());
    }
}

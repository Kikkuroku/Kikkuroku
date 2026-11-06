use kc_model::validation::{FieldPath, Refusals, Validated, validated, within};

/// A value taken through fallible steps that goes on after a refused one, so that every step's
/// refusals are reported at once, each below the member it belongs to.
pub(crate) struct Applying<T> {
    value: T,
    refusals: Refusals,
}

impl<T: Clone> Applying<T> {
    pub(crate) fn to(value: T) -> Self {
        Self {
            value,
            refusals: Refusals::new(),
        }
    }

    /// The value after `step`, whose refusals are placed below `member`; a refused step leaves
    /// the value as it was.
    pub(crate) fn then(self, member: &str, step: impl FnOnce(T) -> Validated<T>) -> Self {
        match step(self.value.clone()) {
            Ok(value) => Self { value, ..self },
            Err(refused) => Self {
                refusals: self
                    .refusals
                    .into_iter()
                    .chain(within(&FieldPath::member(member), refused))
                    .collect(),
                ..self
            },
        }
    }

    pub(crate) fn done(self) -> Validated<T> {
        validated(self.value, self.refusals)
    }
}

#[cfg(test)]
mod tests {
    use kc_model::Invalid;
    use kc_model::validation::Refused;

    use super::*;

    fn refused(field: &str) -> Refusals {
        vec![Refused::new(field, Invalid::Required)]
    }

    fn paths(result: Validated<u32>) -> Vec<String> {
        result
            .unwrap_err()
            .iter()
            .map(|refused| refused.at().to_string())
            .collect()
    }

    #[test]
    fn steps_run_in_order_on_the_value_so_far() {
        let done = Applying::to(2)
            .then("double", |value| Ok(value * 2))
            .then("add", |value| Ok(value + 1))
            .done();
        assert_eq!(done, Ok(5));
    }

    #[test]
    fn every_refusal_is_reported_below_its_member() {
        let done = Applying::to(2)
            .then("first", |_| Err(refused("a")))
            .then("kept", |value| Ok(value + 1))
            .then("second", |_| Err(refused("b")))
            .done();
        assert_eq!(paths(done), ["first.a", "second.b"]);
    }

    #[test]
    fn a_refused_step_leaves_the_value_as_it_was() {
        let seen = std::cell::Cell::new(0);
        let done = Applying::to(2)
            .then("refused", |_| Err(refused("a")))
            .then("seen", |value| {
                seen.set(value);
                Ok(value)
            })
            .done();
        assert!(done.is_err());
        assert_eq!(seen.get(), 2);
    }
}

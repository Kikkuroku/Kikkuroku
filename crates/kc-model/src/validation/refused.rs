use std::sync::Arc;

use super::{FieldPath, Violation};

/// A value of the input refused: where it is and why.
#[derive(Debug, Clone)]
pub struct Refused {
    at: FieldPath,
    violation: Arc<dyn Violation>,
    /// Replaces the violation's arguments: names from the input.
    naming: Option<Vec<String>>,
}

/// Every refusal of an input; never empty when returned as an error.
pub type Refusals = Vec<Refused>;

/// A value, or every reason the input was refused.
pub type Validated<T> = Result<T, Refusals>;

impl Refused {
    pub fn new(at: impl Into<FieldPath>, violation: impl Violation + 'static) -> Self {
        Self {
            at: at.into(),
            violation: Arc::new(violation),
            naming: None,
        }
    }

    /// The refusal naming `arguments` instead of the violation's own, e.g. the unknown names
    /// the input used.
    #[must_use]
    pub fn with_parameters(self, arguments: impl IntoIterator<Item = String>) -> Self {
        Self {
            naming: Some(arguments.into_iter().collect()),
            ..self
        }
    }

    /// The same refusal of the value below `parent`.
    #[must_use]
    pub fn within(self, parent: impl Into<FieldPath>) -> Self {
        Self {
            at: self.at.within(&parent.into()),
            ..self
        }
    }

    pub const fn at(&self) -> &FieldPath {
        &self.at
    }

    pub fn violation(&self) -> &dyn Violation {
        self.violation.as_ref()
    }

    pub fn key(&self) -> String {
        self.violation.key().into_owned()
    }

    pub fn arguments(&self) -> Vec<String> {
        self.naming
            .clone()
            .unwrap_or_else(|| self.violation.arguments())
    }

    pub fn text(&self) -> String {
        self.violation.text()
    }
}

/// Refusals are equal when they refuse the same place the same way.
impl PartialEq for Refused {
    fn eq(&self, other: &Self) -> bool {
        self.at == other.at && self.key() == other.key() && self.arguments() == other.arguments()
    }
}

impl Eq for Refused {}

/// `Ok(())` when `accepted`, otherwise the refusal `refused` makes.
pub fn check(accepted: bool, refused: impl FnOnce() -> Refused) -> Validated<()> {
    if accepted {
        Ok(())
    } else {
        Err(vec![refused()])
    }
}

/// `value` unless there are refusals.
pub fn validated<T>(value: T, refusals: impl IntoIterator<Item = Refused>) -> Validated<T> {
    let refusals: Refusals = refusals.into_iter().collect();
    if refusals.is_empty() {
        Ok(value)
    } else {
        Err(refusals)
    }
}

/// Both values, or the refusals of both.
pub fn both<A, B>(first: Validated<A>, second: Validated<B>) -> Validated<(A, B)> {
    match (first, second) {
        (Ok(first), Ok(second)) => Ok((first, second)),
        (first, second) => Err(first
            .err()
            .into_iter()
            .chain(second.err())
            .flatten()
            .collect()),
    }
}

/// Every value, or the refusals of every failure.
pub fn all<T>(results: impl IntoIterator<Item = Validated<T>>) -> Validated<Vec<T>> {
    let (values, failures): (Vec<_>, Vec<_>) = results.into_iter().partition(Result::is_ok);
    let refusals: Refusals = failures
        .into_iter()
        .filter_map(Result::err)
        .flatten()
        .collect();
    validated(
        values.into_iter().filter_map(Result::ok).collect(),
        refusals,
    )
}

/// `refusals` of the values below `parent`.
pub fn within(parent: &FieldPath, refusals: Refusals) -> Refusals {
    refusals
        .into_iter()
        .map(|refused| refused.within(parent.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validation::Invalid;

    #[test]
    fn every_refusal_is_collected_at_its_place() {
        let refused = |field: &str| Err::<(), _>(vec![Refused::new(field, Invalid::Required)]);
        let collected = all([Ok(()), refused("a"), refused("b")]).unwrap_err();
        let places: Vec<String> = within(&FieldPath::member("x"), collected)
            .iter()
            .map(|refused| refused.at().to_string())
            .collect();
        assert_eq!(places, ["x.a", "x.b"]);
        assert_eq!(both(Ok::<_, Refusals>(1), Ok::<_, Refusals>(2)), Ok((1, 2)));
        assert!(check(true, || Refused::new("a", Invalid::Empty)).is_ok());
    }
}

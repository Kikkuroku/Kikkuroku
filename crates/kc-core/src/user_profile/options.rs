use kc_model::realm::{AttributeDefinition, Validation};

/// The values `definition`'s input offers, each with its label if it has one: the values of
/// its `Options` validation when the input kind offers options, else none.
pub fn offered_options(definition: &AttributeDefinition) -> Vec<(&str, Option<&str>)> {
    let hints = &definition.input;
    definition
        .validations
        .iter()
        .filter(|_| hints.kind.offers_options())
        .flat_map(|validation| match validation {
            Validation::Options(values) => values.as_slice(),
            _ => &[],
        })
        .map(|value| {
            (
                value.as_str(),
                hints.option_labels.get(value).map(String::as_str),
            )
        })
        .collect()
}

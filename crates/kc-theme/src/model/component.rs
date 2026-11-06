use kc_authn::component::{ComponentField, ComponentInput, ComponentPage};
use serde::Serialize;

use super::PageModel;
use crate::vocabulary::{autocomplete, input};

/// A field of a page a step component describes.
#[derive(Debug, Serialize)]
pub(crate) struct ComponentFieldModel<'a> {
    name: &'a str,
    label: &'a str,
    /// The element: `input`, `select` or `checkbox` (an `input` beside its label).
    control: &'static str,
    /// The `type` of an `input`.
    input_type: &'static str,
    input_mode: Option<&'static str>,
    autocomplete: Option<&'static str>,
    required: bool,
    value: Option<&'a str>,
    options: Vec<ComponentOptionModel<'a>>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ComponentOptionModel<'a> {
    value: &'a str,
    label: &'a str,
    selected: bool,
}

impl<'a> PageModel<'a> {
    pub(super) fn component(page: &'a ComponentPage) -> Self {
        Self::Component {
            title: &page.title,
            message: page.message.as_deref(),
            error: page.error,
            fields: page.fields.iter().map(ComponentFieldModel::of).collect(),
            submit: &page.submit,
        }
    }
}

impl<'a> ComponentFieldModel<'a> {
    fn of(field: &'a ComponentField) -> Self {
        let (control, input_type) = control(&field.input);
        let code = matches!(field.input, ComponentInput::Code);
        let value = field.value.as_deref();
        Self {
            name: &field.name,
            label: &field.label,
            control,
            input_type,
            input_mode: code.then_some(input::NUMERIC),
            autocomplete: code.then_some(autocomplete::ONE_TIME_CODE),
            required: field.required,
            value,
            options: options(&field.input)
                .iter()
                .map(|(option, label)| ComponentOptionModel {
                    value: option,
                    label,
                    selected: value == Some(option.as_str()),
                })
                .collect(),
        }
    }
}

fn control(field: &ComponentInput) -> (&'static str, &'static str) {
    match field {
        ComponentInput::Text | ComponentInput::Code => (input::INPUT, input::TEXT),
        ComponentInput::Password => (input::INPUT, input::PASSWORD),
        ComponentInput::Email => (input::INPUT, input::EMAIL),
        ComponentInput::Number => (input::INPUT, input::NUMBER),
        ComponentInput::Checkbox => (input::CHECKBOX, input::CHECKBOX),
        ComponentInput::Select(_) => (input::SELECT, input::NO_TYPE),
    }
}

fn options(field: &ComponentInput) -> &[(String, String)] {
    match field {
        ComponentInput::Select(options) => options,
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(input: ComponentInput, value: Option<&str>) -> ComponentField {
        ComponentField {
            name: "answer".to_owned(),
            label: "Answer".to_owned(),
            input,
            required: true,
            value: value.map(str::to_owned),
        }
    }

    #[test]
    fn codes_ask_for_digits_the_browser_may_fill_in() {
        let code = field(ComponentInput::Code, None);
        let model = ComponentFieldModel::of(&code);
        assert_eq!(
            (
                model.control,
                model.input_type,
                model.input_mode,
                model.autocomplete
            ),
            (
                input::INPUT,
                input::TEXT,
                Some(input::NUMERIC),
                Some(autocomplete::ONE_TIME_CODE)
            )
        );
    }

    #[test]
    fn selects_mark_the_option_of_the_value() {
        let options = vec![
            ("sms".to_owned(), "Text message".to_owned()),
            ("call".to_owned(), "Phone call".to_owned()),
        ];
        let select = field(ComponentInput::Select(options), Some("call"));
        let model = ComponentFieldModel::of(&select);
        let selected: Vec<_> = model
            .options
            .iter()
            .map(|option| (option.value, option.selected))
            .collect();
        assert_eq!(model.control, input::SELECT);
        assert_eq!(selected, [("sms", false), ("call", true)]);
    }
}

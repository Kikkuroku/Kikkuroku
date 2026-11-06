use std::iter;

use kc_authn::FormField;
use kc_model::StringMap;
use kc_model::realm::InputKind;
use serde::Serialize;

use crate::vocabulary::{autocomplete, input};

/// An input of a form page.
#[derive(Debug, Serialize)]
pub(crate) struct FieldModel<'a> {
    name: &'a str,
    label: String,
    required: bool,
    value: Option<&'a str>,
    autocomplete: Option<&'static str>,
    /// The element: `input`, `textarea`, `select` or `radio` (a group of radio buttons).
    control: &'static str,
    /// The `type` of an `input`.
    input_type: &'static str,
    placeholder: Option<String>,
    helper_before: Option<String>,
    helper_after: Option<String>,
    options: Vec<OptionModel<'a>>,
    /// What to show above the field when it starts a run of fields of one group.
    group: Option<GroupModel>,
}

#[derive(Debug, Serialize)]
pub(crate) struct OptionModel<'a> {
    value: &'a str,
    label: String,
    selected: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct GroupModel {
    header: Option<String>,
    description: Option<String>,
}

/// What `name` is called: the theme's text for it, else the label the page gives, else the name.
pub(super) fn label(name: &str, fields: &[FormField], messages: &StringMap) -> String {
    messages
        .get(name)
        .cloned()
        .or_else(|| {
            fields
                .iter()
                .find(|field| field.name == name)
                .and_then(|field| field.label.clone())
        })
        .unwrap_or_else(|| name.to_owned())
}

/// The inputs of `fields`, each group introduced where a run of its fields starts.
pub(super) fn field_models<'a>(
    fields: &'a [FormField],
    messages: &StringMap,
) -> Vec<FieldModel<'a>> {
    let previous = iter::once(None).chain(fields.iter().map(Some));
    fields
        .iter()
        .zip(previous)
        .map(|(field, previous)| {
            let starts_group = previous.is_none_or(|previous| {
                previous.group.as_ref().map(|group| &group.name)
                    != field.group.as_ref().map(|group| &group.name)
            });
            FieldModel::of(field, fields, messages, starts_group)
        })
        .collect()
}

impl<'a> FieldModel<'a> {
    pub(super) fn of(
        field: &'a FormField,
        fields: &[FormField],
        messages: &StringMap,
        starts_group: bool,
    ) -> Self {
        let input = &field.input;
        let (control, input_type) = control(input.kind, !input.options.is_empty());
        let text = |raw: &Option<String>| raw.as_deref().map(|raw| localized(raw, messages));
        Self {
            name: &field.name,
            label: label(&field.name, fields, messages),
            required: field.required,
            value: field.value.as_deref(),
            autocomplete: autocomplete::BY_ATTRIBUTE
                .iter()
                .find(|(name, _)| *name == field.name)
                .map(|(_, token)| *token),
            control,
            input_type,
            placeholder: text(&input.placeholder),
            helper_before: text(&input.helper_text_before),
            helper_after: text(&input.helper_text_after),
            options: input
                .options
                .iter()
                .map(|option| OptionModel {
                    value: &option.value,
                    label: option
                        .label
                        .as_deref()
                        .map_or_else(|| option.value.clone(), |label| localized(label, messages)),
                    selected: field.value.as_deref() == Some(option.value.as_str()),
                })
                .collect(),
            group: field
                .group
                .as_ref()
                .filter(|_| starts_group)
                .map(|group| GroupModel {
                    header: text(&group.header),
                    description: text(&group.description),
                }),
        }
    }
}

/// The control and the `input` type of `kind`; inputs offering options without any become
/// text inputs.
fn control(kind: InputKind, has_options: bool) -> (&'static str, &'static str) {
    match kind {
        InputKind::Select if has_options => (input::SELECT, input::NO_TYPE),
        InputKind::SelectRadioButtons if has_options => (input::RADIO, input::NO_TYPE),
        InputKind::Textarea => (input::TEXTAREA, input::NO_TYPE),
        InputKind::Email => (input::INPUT, input::EMAIL),
        InputKind::Tel => (input::INPUT, input::TEL),
        InputKind::Url => (input::INPUT, input::URL),
        InputKind::Number => (input::INPUT, input::NUMBER),
        InputKind::Range => (input::INPUT, input::RANGE),
        InputKind::DateTimeLocal => (input::INPUT, input::DATE_TIME_LOCAL),
        InputKind::Date => (input::INPUT, input::DATE),
        InputKind::Month => (input::INPUT, input::MONTH),
        InputKind::Week => (input::INPUT, input::WEEK),
        InputKind::Time => (input::INPUT, input::TIME),
        InputKind::Text | InputKind::Select | InputKind::SelectRadioButtons => {
            (input::INPUT, input::TEXT)
        }
    }
}

/// `raw`, or the theme's text for the key when it is a reference (`${key}`).
fn localized(raw: &str, messages: &StringMap) -> String {
    raw.strip_prefix(input::REFERENCE_START)
        .and_then(|rest| rest.strip_suffix(input::REFERENCE_END))
        .and_then(|key| messages.get(key))
        .map_or_else(|| raw.to_owned(), Clone::clone)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn messages(entries: &[(&str, &str)]) -> StringMap {
        entries
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn labels_come_from_texts_then_the_page_then_the_name() {
        let texts = messages(&[("email", "E-mail")]);
        assert_eq!(label("email", &[], &texts), "E-mail");
        assert_eq!(label("department", &[], &texts), "department");
    }

    #[test]
    fn references_are_looked_up_and_other_text_stays() {
        let texts = messages(&[("profile.department", "Dział")]);
        assert_eq!(localized("${profile.department}", &texts), "Dział");
        assert_eq!(localized("${missing}", &texts), "${missing}");
        assert_eq!(localized("Plain", &texts), "Plain");
    }

    #[test]
    fn options_make_selects_and_inputs_keep_their_type() {
        assert_eq!(
            control(InputKind::Select, true),
            (input::SELECT, input::NO_TYPE)
        );
        assert_eq!(
            control(InputKind::Email, false),
            (input::INPUT, input::EMAIL)
        );
        assert_eq!(
            control(InputKind::Select, false).0,
            input::INPUT,
            "a select without options is a text input"
        );
    }
}

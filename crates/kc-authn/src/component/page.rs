/// Fields a component's page may have at most.
pub const MAX_FIELDS: usize = 16;
/// Options a select field may have at most.
pub const MAX_OPTIONS: usize = 64;
/// Characters a text of a component's page (title, message, label, value, option) may have at
/// most.
pub const MAX_TEXT: usize = 1024;
/// Characters a field's name may have at most.
pub const MAX_NAME: usize = 64;
/// What a field's name may have besides ASCII letters and digits.
const NAME_SYMBOLS: &[u8] = b"_-.";

/// A page a step component describes; the theme shows it with the realm's look. Its texts are
/// shown as they are, escaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentPage {
    pub title: String,
    pub message: Option<String>,
    /// The message tells what went wrong.
    pub error: bool,
    pub fields: Vec<ComponentField>,
    /// The text of the button submitting the fields.
    pub submit: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentField {
    pub name: String,
    pub label: String,
    pub input: ComponentInput,
    pub required: bool,
    /// What the field shows filled in.
    pub value: Option<String>,
}

/// How a field asks for its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComponentInput {
    Text,
    Password,
    /// A one-time code.
    Code,
    Email,
    Number,
    Checkbox,
    /// One of the options: values and their labels.
    Select(Vec<(String, String)>),
}

impl ComponentPage {
    /// The page, unless it is larger than a page may be: more fields, options or text than
    /// the limits allow.
    pub fn checked(self) -> Result<Self, String> {
        let long = |text: &str| text.chars().count() > MAX_TEXT;
        let texts = [Some(&self.title), self.message.as_ref(), Some(&self.submit)]
            .into_iter()
            .flatten()
            .chain(self.fields.iter().flat_map(ComponentField::texts));
        let options = self.fields.iter().map(|field| match &field.input {
            ComponentInput::Select(options) => options.len(),
            _ => 0,
        });
        if self.fields.len() > MAX_FIELDS {
            Err(format!("a page has more than {MAX_FIELDS} fields"))
        } else if !self.fields.iter().all(ComponentField::named_well) {
            Err(format!(
                "a field's name is not 1 to {MAX_NAME} ASCII letters, digits, `_`, `-` or `.`"
            ))
        } else if options.into_iter().any(|count| count > MAX_OPTIONS) {
            Err(format!("a select has more than {MAX_OPTIONS} options"))
        } else if texts.into_iter().any(|text| long(text)) {
            Err(format!(
                "a text of the page is longer than {MAX_TEXT} characters"
            ))
        } else {
            Ok(self)
        }
    }
}

impl ComponentField {
    fn named_well(&self) -> bool {
        (1..=MAX_NAME).contains(&self.name.len())
            && self
                .name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || NAME_SYMBOLS.contains(&byte))
    }

    fn texts(&self) -> impl Iterator<Item = &String> {
        let options = match &self.input {
            ComponentInput::Select(options) => options.as_slice(),
            _ => &[],
        };
        [&self.name, &self.label]
            .into_iter()
            .chain(self.value.as_ref())
            .chain(options.iter().flat_map(|(value, label)| [value, label]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(name: &str, input: ComponentInput) -> ComponentField {
        ComponentField {
            name: name.to_owned(),
            label: name.to_owned(),
            input,
            required: true,
            value: None,
        }
    }

    fn page(fields: Vec<ComponentField>) -> ComponentPage {
        ComponentPage {
            title: "Confirm".to_owned(),
            message: None,
            error: false,
            fields,
            submit: "Go".to_owned(),
        }
    }

    #[test]
    fn pages_within_the_limits_pass() {
        let shown = page(vec![field("code", ComponentInput::Code)]);
        assert_eq!(shown.clone().checked(), Ok(shown));
    }

    #[test]
    fn pages_beyond_the_limits_are_refused() {
        let many = page(
            (0..=MAX_FIELDS)
                .map(|n| field(&n.to_string(), ComponentInput::Text))
                .collect(),
        );
        assert!(many.checked().is_err());
        let options = (0..=MAX_OPTIONS)
            .map(|n| (n.to_string(), n.to_string()))
            .collect();
        assert!(
            page(vec![field("pick", ComponentInput::Select(options))])
                .checked()
                .is_err()
        );
        let long = ComponentPage {
            message: Some("x".repeat(MAX_TEXT + 1)),
            ..page(Vec::new())
        };
        assert!(long.checked().is_err());
        assert!(
            page(vec![field("one time", ComponentInput::Code)])
                .checked()
                .is_err()
        );
        assert!(
            page(vec![field(&"n".repeat(MAX_NAME + 1), ComponentInput::Code)])
                .checked()
                .is_err()
        );
        let long_option = vec![("v".to_owned(), "x".repeat(MAX_TEXT + 1))];
        assert!(
            page(vec![field("pick", ComponentInput::Select(long_option))])
                .checked()
                .is_err()
        );
    }
}

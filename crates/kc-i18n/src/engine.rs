use minijinja::{AutoEscape, Environment, UndefinedBehavior};

use crate::fill;
use crate::vocabulary::{HTML_EXTENSION, filter};

/// Which templates escape what they insert as HTML.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Escaping {
    All,
    /// Those whose names end in `.html`; the others render plain text, e.g. e-mail subjects.
    HtmlFiles,
}

/// What a template gets for a value that is not there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Undefined {
    /// Nothing: an empty string, and false in conditions.
    Lenient,
    /// A rendering error, so that a missing message never goes out empty.
    Strict,
}

/// An environment with `templates` by name, escaping and undefined values as given, and the
/// `fill` filter.
pub fn environment(
    templates: &[(&'static str, &'static str)],
    escaping: Escaping,
    undefined: Undefined,
) -> Result<Environment<'static>, minijinja::Error> {
    let mut env = Environment::new();
    match escaping {
        Escaping::All => env.set_auto_escape_callback(|_| AutoEscape::Html),
        Escaping::HtmlFiles => env.set_auto_escape_callback(|name| {
            if name.ends_with(HTML_EXTENSION) {
                AutoEscape::Html
            } else {
                AutoEscape::None
            }
        }),
    }
    env.set_undefined_behavior(match undefined {
        Undefined::Lenient => UndefinedBehavior::Lenient,
        Undefined::Strict => UndefinedBehavior::Strict,
    });
    env.add_filter(filter::FILL, fill::filter);
    templates.iter().try_fold(env, |mut env, (name, source)| {
        env.add_template(name, source).map(|()| env)
    })
}

#[cfg(test)]
mod tests {
    use minijinja::context;

    use super::*;

    const PAGE: &str = "page.html";
    const SUBJECT: &str = "subject.txt";
    const TEMPLATES: [(&str, &str); 2] = [
        (PAGE, "{{ message | fill(name) }}"),
        (SUBJECT, "{{ message | fill([name]) }}{{ missing }}"),
    ];

    fn render(env: &Environment<'_>, name: &str) -> Result<String, minijinja::Error> {
        env.get_template(name)?
            .render(context! { message => "Hi {0}", name => "<b>" })
    }

    #[test]
    fn html_files_escape_and_strict_environments_refuse_missing_values() {
        let env = environment(&TEMPLATES, Escaping::HtmlFiles, Undefined::Strict).unwrap();
        assert_eq!(render(&env, PAGE).unwrap(), "Hi &lt;b&gt;");
        assert!(render(&env, SUBJECT).is_err());
    }

    #[test]
    fn lenient_environments_escaping_everything_render_missing_values_empty() {
        let env = environment(&TEMPLATES, Escaping::All, Undefined::Lenient).unwrap();
        assert_eq!(render(&env, SUBJECT).unwrap(), "Hi &lt;b&gt;");
    }
}

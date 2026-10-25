mod event;
mod fill;
mod lifespan;

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use kc_model::{Locale, Realm, StringMap};
use minijinja::{AutoEscape, Environment, UndefinedBehavior, Value, context};
use url::Url;

use crate::error::{EmailError, EmailErrorKind, EmailResult};
use crate::message::{Content, HeaderText};
use crate::vocabulary::{filter, locale, separator, template};

pub use self::event::EventNotice;

/// An e-mail the server sends, with what its templates need.
#[derive(Debug, Clone, Copy)]
pub enum Notice<'a> {
    /// Asks the user to confirm their address by opening `link`.
    VerifyEmail { link: &'a Url, lifespan: Duration },
    /// Asks the user to confirm `address`, where it is sent, as their new e-mail address by
    /// opening `link`.
    UpdateEmail {
        address: &'a str,
        link: &'a Url,
        lifespan: Duration,
    },
    /// Asks the user to complete `actions` (their names, listed) an administrator chose by
    /// opening `link`.
    ExecuteActions {
        actions: &'a str,
        link: &'a Url,
        lifespan: Duration,
    },
    /// Lets the user choose new credentials by opening `link`.
    PasswordReset { link: &'a Url, lifespan: Duration },
    /// Asks the user to confirm linking the identity at `provider` (its display name) to their
    /// account by opening `link`.
    LinkAccount {
        provider: &'a str,
        link: &'a Url,
        lifespan: Duration,
    },
    /// Invites into the organization named `organization`; opening `link` accepts.
    OrganizationInvitation {
        organization: &'a str,
        link: &'a Url,
        lifespan: Duration,
    },
    /// Shows an administrator that the realm's mail settings work.
    TestConnection,
    /// Tells the user of `event` on their account at `at`, from the address `from` when it is
    /// known.
    Event {
        event: &'a EventNotice,
        at: &'a str,
        from: Option<&'a str>,
    },
}

/// Who an e-mail is rendered for.
#[derive(Debug, Clone, Copy)]
pub struct Audience<'a> {
    pub realm: &'a Realm,
    pub locale: &'a Locale,
    /// The realm's own texts for `locale` (`LocalizedTexts::texts`); they win over the bundles.
    pub texts: &'a StringMap,
}

/// Turns notices into e-mail content.
pub trait EmailRenderer: Send + Sync {
    fn render(&self, notice: Notice<'_>, audience: Audience<'_>) -> EmailResult<Content>;

    /// Locales the renderer has texts for.
    fn locales(&self) -> Vec<&str>;
}

/// The built-in e-mails: minijinja templates and JSON message bundles compiled into the binary.
/// HTML bodies are auto-escaped; subjects and text bodies are plain text.
pub struct EmailTemplates {
    env: Environment<'static>,
    bundles: BTreeMap<&'static str, StringMap>,
}

/// The templates of one notice.
struct Files {
    subject: &'static str,
    text: &'static str,
    html: &'static str,
}

const VERIFY_EMAIL: Files = Files {
    subject: template::verify_email::SUBJECT,
    text: template::verify_email::TEXT,
    html: template::verify_email::HTML,
};

const UPDATE_EMAIL: Files = Files {
    subject: template::update_email::SUBJECT,
    text: template::update_email::TEXT,
    html: template::update_email::HTML,
};

const EXECUTE_ACTIONS: Files = Files {
    subject: template::execute_actions::SUBJECT,
    text: template::execute_actions::TEXT,
    html: template::execute_actions::HTML,
};

const PASSWORD_RESET: Files = Files {
    subject: template::password_reset::SUBJECT,
    text: template::password_reset::TEXT,
    html: template::password_reset::HTML,
};

const LINK_ACCOUNT: Files = Files {
    subject: template::link_account::SUBJECT,
    text: template::link_account::TEXT,
    html: template::link_account::HTML,
};

const ORGANIZATION_INVITATION: Files = Files {
    subject: template::organization_invitation::SUBJECT,
    text: template::organization_invitation::TEXT,
    html: template::organization_invitation::HTML,
};

const TEST_CONNECTION: Files = Files {
    subject: template::test_connection::SUBJECT,
    text: template::test_connection::TEXT,
    html: template::test_connection::HTML,
};

const EVENT: Files = Files {
    subject: template::event::SUBJECT,
    text: template::event::TEXT,
    html: template::event::HTML,
};

const TEMPLATES: [(&str, &str); 25] = [
    (template::BASE, include_str!("../../templates/base.html")),
    (
        template::verify_email::SUBJECT,
        include_str!("../../templates/verify-email/subject.txt"),
    ),
    (
        template::verify_email::TEXT,
        include_str!("../../templates/verify-email/body.txt"),
    ),
    (
        template::verify_email::HTML,
        include_str!("../../templates/verify-email/body.html"),
    ),
    (
        template::update_email::SUBJECT,
        include_str!("../../templates/update-email/subject.txt"),
    ),
    (
        template::update_email::TEXT,
        include_str!("../../templates/update-email/body.txt"),
    ),
    (
        template::update_email::HTML,
        include_str!("../../templates/update-email/body.html"),
    ),
    (
        template::execute_actions::SUBJECT,
        include_str!("../../templates/execute-actions/subject.txt"),
    ),
    (
        template::execute_actions::TEXT,
        include_str!("../../templates/execute-actions/body.txt"),
    ),
    (
        template::execute_actions::HTML,
        include_str!("../../templates/execute-actions/body.html"),
    ),
    (
        template::password_reset::SUBJECT,
        include_str!("../../templates/password-reset/subject.txt"),
    ),
    (
        template::password_reset::TEXT,
        include_str!("../../templates/password-reset/body.txt"),
    ),
    (
        template::password_reset::HTML,
        include_str!("../../templates/password-reset/body.html"),
    ),
    (
        template::link_account::SUBJECT,
        include_str!("../../templates/link-account/subject.txt"),
    ),
    (
        template::link_account::TEXT,
        include_str!("../../templates/link-account/body.txt"),
    ),
    (
        template::link_account::HTML,
        include_str!("../../templates/link-account/body.html"),
    ),
    (
        template::organization_invitation::SUBJECT,
        include_str!("../../templates/organization-invitation/subject.txt"),
    ),
    (
        template::organization_invitation::TEXT,
        include_str!("../../templates/organization-invitation/body.txt"),
    ),
    (
        template::organization_invitation::HTML,
        include_str!("../../templates/organization-invitation/body.html"),
    ),
    (
        template::test_connection::SUBJECT,
        include_str!("../../templates/test-connection/subject.txt"),
    ),
    (
        template::test_connection::TEXT,
        include_str!("../../templates/test-connection/body.txt"),
    ),
    (
        template::test_connection::HTML,
        include_str!("../../templates/test-connection/body.html"),
    ),
    (
        template::event::SUBJECT,
        include_str!("../../templates/event/subject.txt"),
    ),
    (
        template::event::TEXT,
        include_str!("../../templates/event/body.txt"),
    ),
    (
        template::event::HTML,
        include_str!("../../templates/event/body.html"),
    ),
];

const BUNDLES: [(&str, &str); 2] = [
    (locale::ENGLISH, include_str!("../../messages/en.json")),
    (locale::POLISH, include_str!("../../messages/pl.json")),
];

impl Notice<'_> {
    fn files(&self) -> &'static Files {
        match self {
            Self::VerifyEmail { .. } => &VERIFY_EMAIL,
            Self::UpdateEmail { .. } => &UPDATE_EMAIL,
            Self::ExecuteActions { .. } => &EXECUTE_ACTIONS,
            Self::PasswordReset { .. } => &PASSWORD_RESET,
            Self::LinkAccount { .. } => &LINK_ACCOUNT,
            Self::OrganizationInvitation { .. } => &ORGANIZATION_INVITATION,
            Self::TestConnection => &TEST_CONNECTION,
            Self::Event { .. } => &EVENT,
        }
    }

    fn link(&self) -> Option<&Url> {
        match self {
            Self::VerifyEmail { link, .. }
            | Self::UpdateEmail { link, .. }
            | Self::ExecuteActions { link, .. }
            | Self::PasswordReset { link, .. }
            | Self::LinkAccount { link, .. }
            | Self::OrganizationInvitation { link, .. } => Some(link),
            Self::TestConnection | Self::Event { .. } => None,
        }
    }

    fn lifespan(&self) -> Option<Duration> {
        match self {
            Self::VerifyEmail { lifespan, .. }
            | Self::UpdateEmail { lifespan, .. }
            | Self::ExecuteActions { lifespan, .. }
            | Self::PasswordReset { lifespan, .. }
            | Self::LinkAccount { lifespan, .. }
            | Self::OrganizationInvitation { lifespan, .. } => Some(*lifespan),
            Self::TestConnection | Self::Event { .. } => None,
        }
    }

    fn actions(&self) -> Option<&str> {
        match self {
            Self::ExecuteActions { actions, .. } => Some(actions),
            Self::UpdateEmail { .. }
            | Self::VerifyEmail { .. }
            | Self::PasswordReset { .. }
            | Self::LinkAccount { .. }
            | Self::OrganizationInvitation { .. }
            | Self::TestConnection
            | Self::Event { .. } => None,
        }
    }

    fn address(&self) -> Option<&str> {
        match self {
            Self::UpdateEmail { address, .. } => Some(address),
            Self::ExecuteActions { .. }
            | Self::VerifyEmail { .. }
            | Self::PasswordReset { .. }
            | Self::LinkAccount { .. }
            | Self::OrganizationInvitation { .. }
            | Self::TestConnection
            | Self::Event { .. } => None,
        }
    }

    fn organization(&self) -> Option<&str> {
        match self {
            Self::OrganizationInvitation { organization, .. } => Some(organization),
            Self::ExecuteActions { .. }
            | Self::UpdateEmail { .. }
            | Self::VerifyEmail { .. }
            | Self::PasswordReset { .. }
            | Self::LinkAccount { .. }
            | Self::TestConnection
            | Self::Event { .. } => None,
        }
    }

    fn event(&self) -> Option<(&EventNotice, &str, Option<&str>)> {
        match self {
            Self::Event { event, at, from } => Some((event, at, *from)),
            _ => None,
        }
    }

    fn provider(&self) -> Option<&str> {
        match self {
            Self::LinkAccount { provider, .. } => Some(provider),
            Self::ExecuteActions { .. }
            | Self::UpdateEmail { .. }
            | Self::VerifyEmail { .. }
            | Self::PasswordReset { .. }
            | Self::OrganizationInvitation { .. }
            | Self::TestConnection
            | Self::Event { .. } => None,
        }
    }
}

impl EmailTemplates {
    /// The templates and bundles compiled into the binary.
    pub fn built_in() -> EmailResult<Self> {
        let env = TEMPLATES
            .iter()
            .try_fold(configured(Environment::new()), |env, (name, source)| {
                with_template(env, name, source)
            })
            .map_err(template_error)?;
        let bundles = BUNDLES
            .iter()
            .map(|(locale, json)| {
                serde_json::from_str(json)
                    .map(|bundle| (*locale, bundle))
                    .map_err(template_error)
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { env, bundles })
    }

    /// The fallback bundle overlaid with the bundles of the language and of the full locale,
    /// and then the realm's texts.
    fn messages(&self, requested: &Locale, texts: &StringMap) -> StringMap {
        let bundle = |name: &str| self.bundles.get(name).into_iter().flatten();
        bundle(locale::FALLBACK)
            .chain(bundle(language(requested)))
            .chain(bundle(requested.as_str()))
            .map(|(key, value)| (key.clone(), value.clone()))
            .chain(texts.clone())
            .collect()
    }

    fn render_template(&self, name: &str, context: &Value) -> EmailResult<String> {
        self.env
            .get_template(name)
            .and_then(|template| template.render(context))
            .map_err(template_error)
    }
}

impl EmailRenderer for EmailTemplates {
    fn render(&self, notice: Notice<'_>, audience: Audience<'_>) -> EmailResult<Content> {
        let messages = self.messages(audience.locale, audience.texts);
        let expiration = notice
            .lifespan()
            .map(|lifespan| lifespan::describe(lifespan, language(audience.locale), &messages));
        let realm = audience.realm;
        let title = realm
            .display_name
            .clone()
            .unwrap_or_else(|| realm.name.to_string());
        let event = notice
            .event()
            .map(|(event, at, from)| event.text(at, from, &messages))
            .transpose()?
            .map(|text| context! { subject => text.subject, body => text.body });
        let base = context! {
            realm => context! { name => realm.name.as_str(), title => title },
            locale => audience.locale.as_str(),
            msg => messages,
            link => notice.link().map(Url::as_str),
            expiration => expiration,
            organization => notice.organization(),
            provider => notice.provider(),
            address => notice.address(),
            actions => notice.actions(),
            event => event,
        };
        let files = notice.files();
        let subject = HeaderText::new(&self.render_template(files.subject, &base)?);
        let context = context! { subject => subject.as_str(), ..base };
        Ok(Content {
            text: self.render_template(files.text, &context)?,
            html: self.render_template(files.html, &context)?,
            subject,
        })
    }

    fn locales(&self) -> Vec<&str> {
        self.bundles.keys().copied().collect()
    }
}

impl fmt::Debug for EmailTemplates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailTemplates")
            .field("locales", &self.bundles.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// `env` escaping HTML templates, failing on undefined values and knowing the `fill` filter.
fn configured(mut env: Environment<'static>) -> Environment<'static> {
    env.set_auto_escape_callback(|name| {
        if name.ends_with(template::HTML_EXTENSION) {
            AutoEscape::Html
        } else {
            AutoEscape::None
        }
    });
    env.set_undefined_behavior(UndefinedBehavior::Strict);
    env.add_filter(filter::FILL, fill::filter);
    env
}

fn with_template(
    mut env: Environment<'static>,
    name: &'static str,
    source: &'static str,
) -> Result<Environment<'static>, minijinja::Error> {
    env.add_template(name, source).map(|()| env)
}

fn language(locale: &Locale) -> &str {
    locale
        .as_str()
        .split(separator::LOCALE_SUBTAG)
        .next()
        .unwrap_or_default()
}

fn template_error(err: impl std::error::Error + Send + Sync + 'static) -> EmailError {
    EmailError::new(EmailErrorKind::Template, err)
}

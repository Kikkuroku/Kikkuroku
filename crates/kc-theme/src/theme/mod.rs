mod layout;
mod pages;

use std::fmt;

use kc_i18n::{Catalog, Escaping, Undefined, environment};
use kc_model::ImageSlot;
use kc_model::realm::RememberMe;
use minijinja::value::Serde;
use minijinja::{Environment, Value, context};

use self::layout::layout;
use self::pages::script_of;
use crate::assets::below;
use crate::templates::{BUNDLES, TEMPLATES};
use crate::vocabulary::{asset, locale};
use crate::{
    Asset, Assets, Audience, Links, PageRenderer, RealmStyle, ThemeError, ThemeFiles, View,
    image_path,
};

/// The built-in theme: minijinja templates with HTML auto-escaping, JSON message bundles and
/// assets addressed by their content.
pub struct Theme {
    env: Environment<'static>,
    catalog: Catalog,
    assets: Assets,
}

impl Theme {
    /// The templates and bundles compiled into the binary.
    pub fn built_in() -> Result<Self, ThemeError> {
        Self::with_files(&ThemeFiles::default())
    }

    /// The built-in theme with the templates and assets `files` replace; a template that does
    /// not parse is an error.
    pub fn with_files(files: &ThemeFiles) -> Result<Self, ThemeError> {
        let built_in =
            environment(&TEMPLATES, Escaping::All, Undefined::Lenient).map_err(ThemeError::new)?;
        let env = files
            .templates()
            .try_fold(built_in, |mut env, (name, source)| {
                env.add_template_owned(name, source.to_owned())
                    .map(|()| env)
            })
            .map_err(ThemeError::new)?;
        Ok(Self {
            env,
            catalog: Catalog::from_json(&BUNDLES, locale::FALLBACK).map_err(ThemeError::new)?,
            assets: Assets::built_in().replaced_by(files),
        })
    }
}

impl PageRenderer for Theme {
    fn render(
        &self,
        view: View<'_>,
        audience: Audience<'_>,
        nonce: &str,
    ) -> Result<String, ThemeError> {
        let messages = self.catalog.messages(audience.locale, audience.texts);
        let (name, page, action) = layout(view, &messages);
        let (links, token) = match view {
            View::Flow { links, token, .. } => (links, Some(token)),
            _ => (Links::default(), None),
        };
        let realm = audience.realm;
        let theme = audience.theme;
        self.env
            .get_template(name)
            .and_then(|template| {
                template.render(context! {
                    realm => context! {
                        name => realm.name.as_str(),
                        title => audience.name,
                        layout => theme.layout.as_str(),
                        remember_me => matches!(realm.sessions.remember_me, RememberMe::Enabled(_)),
                    },
                    locale => audience.locale.as_str(),
                    msg => messages,
                    page => Value::from(Serde(&page)),
                    action => action,
                    links => Value::from(Serde(&links)),
                    script => script_of(view),
                    assets => context! {
                        stylesheet => self.assets.url(audience.resources, asset::STYLESHEET),
                        webauthn => self.assets.url(audience.resources, asset::WEBAUTHN),
                        realm_stylesheet => RealmStyle::of(theme)
                            .map(|style| below(audience.resources, &style.path())),
                        logo => theme.logo.as_ref().map(|logo| {
                            below(audience.resources, &image_path(logo, ImageSlot::Logo))
                        }),
                    },
                    nonce => nonce,
                    token => token,
                })
            })
            .map_err(ThemeError::new)
    }

    fn locales(&self) -> Vec<&str> {
        self.catalog.locales()
    }

    fn asset(&self, name: &str) -> Option<&Asset> {
        self.assets.get(name)
    }
}

impl fmt::Debug for Theme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Theme")
            .field("locales", &self.catalog.locales())
            .finish_non_exhaustive()
    }
}

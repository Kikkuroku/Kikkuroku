#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod assets;
mod audience;
mod files;
mod model;
mod realm_style;
mod renderer;
mod templates;
mod theme;
mod view;
pub mod vocabulary;

pub use crate::assets::{Asset, Assets};
pub use crate::audience::Audience;
pub use crate::files::{Ignored, ThemeFiles, built_in_files};
pub use crate::realm_style::{RealmStyle, image_path};
pub use crate::renderer::{PageRenderer, ThemeError, UnavailableTheme};
pub(crate) use crate::templates::TEMPLATES;
pub use crate::theme::Theme;
pub use crate::view::{Links, LocaleLink, Next, ProviderLink, View};

/// Submits the form post response.
pub const FORM_POST_SCRIPT: &str = "document.forms[0].submit()";

/// Follows the front-channel logout page's continue link once its iframes loaded.
pub const FRONTCHANNEL_LOGOUT_SCRIPT: &str =
    "onload=function(){location.replace(document.links.next.href)}";

/// Submits the front-channel logout page's continue form once its iframes loaded.
pub const FRONTCHANNEL_LOGOUT_FORM_SCRIPT: &str = "onload=function(){document.forms[0].submit()}";

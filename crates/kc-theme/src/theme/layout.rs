use kc_authn::Message;
use kc_model::StringMap;
use url::Url;

use super::pages::template_of;
use crate::model::{FormModel, PageModel};
use crate::vocabulary::template;
use crate::{Next, View};

/// The template of `view`, what it sees as `page`, and where its form posts to.
pub(super) fn layout<'a>(
    view: View<'a>,
    messages: &StringMap,
) -> (&'static str, PageModel<'a>, Option<&'a str>) {
    match view {
        View::Flow { page, action, .. } => (
            template_of(page),
            PageModel::of(page, messages),
            Some(action),
        ),
        View::Info { message, link } => (
            template::INFO,
            PageModel::Info {
                message: message.key(),
                link: link.map(Url::as_str),
            },
            None,
        ),
        View::ConfirmLink {
            action,
            key,
            username,
            address,
        } => (
            template::CONFIRM_LINK,
            PageModel::Confirm {
                key,
                username,
                address,
            },
            Some(action),
        ),
        View::FormPost { action, fields } => (
            template::FORM_POST,
            PageModel::FormPost {
                action: action.as_str(),
                fields,
            },
            None,
        ),
        View::DeviceEntry { action, message } => (
            template::DEVICE,
            PageModel::Message {
                message: message.map(Message::key),
            },
            Some(action),
        ),
        View::DeviceApproved => (
            template::DEVICE_APPROVED,
            PageModel::Message { message: None },
            None,
        ),
        View::ConfirmLogout {
            action,
            confirmation,
        } => (
            template::LOGOUT_CONFIRM,
            PageModel::ConfirmLogout { confirmation },
            Some(action),
        ),
        View::FrontchannelLogout { urls, next } => (
            template::FRONTCHANNEL_LOGOUT,
            PageModel::FrontchannelLogout {
                urls: urls.iter().map(Url::as_str).collect(),
                redirect: match next {
                    Some(Next::Redirect(url)) => Some(url.as_str()),
                    Some(Next::Post { .. }) | None => None,
                },
                form: match next {
                    Some(Next::Post { action, fields }) => Some(FormModel {
                        action: action.as_str(),
                        fields,
                    }),
                    Some(Next::Redirect(_)) | None => None,
                },
            },
            None,
        ),
        View::LoggedOut => (
            template::LOGGED_OUT,
            PageModel::Message { message: None },
            None,
        ),
        View::Problem { key } => (template::ERROR, PageModel::Problem { message: key }, None),
        View::Error { message } => (
            template::ERROR,
            PageModel::Message {
                message: Some(message.key()),
            },
            None,
        ),
    }
}

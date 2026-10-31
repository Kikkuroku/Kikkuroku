//! A browser for tests: sends requests to a server, keeps the cookies and fills in the forms of
//! the login pages.

use axum::Router;
use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;
use url::Url;

pub(crate) const FORM: &str = "application/x-www-form-urlencoded";
const ACTION_ATTRIBUTE: &str = "action=\"";
const TOKEN_VALUE: &str = "name=\"form_token\" value=\"";
const FORM_TOKEN: &str = "form_token";
const ATTRIBUTE_END: char = '"';
const ESCAPED_SLASH: &str = "&#x2f;";
const ESCAPED_AMPERSAND: &str = "&amp;";
const SLASH: &str = "/";
const AMPERSAND: &str = "&";
const COOKIE_ATTRIBUTES: char = ';';
const COOKIE_SEPARATOR: &str = "; ";
const ORIGIN: &str = "origin";
/// The origin a login page's own form is posted from.
const OPAQUE_ORIGIN: &str = "null";
const SEC_FETCH_SITE: &str = "sec-fetch-site";
const SAME_ORIGIN: &str = "same-origin";

/// A response, read whole.
pub(crate) struct Page {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: String,
}

impl Page {
    /// `name=value` pairs of the cookies the response sets.
    pub(crate) fn cookies(&self) -> Vec<String> {
        self.headers
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .filter_map(|value| value.split(COOKIE_ATTRIBUTES).next())
            .map(str::to_owned)
            .collect()
    }

    /// The path the page's form posts to.
    pub(crate) fn form_action(&self) -> String {
        let action = value_after(&self.body, ACTION_ATTRIBUTE).expect("the page has a form");
        Url::parse(
            &action
                .replace(ESCAPED_SLASH, SLASH)
                .replace(ESCAPED_AMPERSAND, AMPERSAND),
        )
        .unwrap()
        .path()
        .to_owned()
    }

    /// `pairs` and the page's form token, as the form's body.
    pub(crate) fn answer(&self, pairs: &[(&str, &str)]) -> String {
        let token = value_after(&self.body, TOKEN_VALUE).expect("the form carries its token");
        encoded(&[pairs, &[(FORM_TOKEN, token)]].concat())
    }
}

pub(crate) async fn send(app: &Router, request: Request<Body>) -> Page {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    Page {
        status,
        headers,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

/// `GET path` with `cookies`.
pub(crate) fn get(path: &str, cookies: &[String]) -> Request<Body> {
    Request::get(path)
        .header(COOKIE, cookies.join(COOKIE_SEPARATOR))
        .body(Body::empty())
        .unwrap()
}

/// `page`'s form posted with `pairs`, as its browser posts it.
pub(crate) fn submit(page: &Page, pairs: &[(&str, &str)], cookies: &[String]) -> Request<Body> {
    Request::post(page.form_action())
        .header(CONTENT_TYPE, FORM)
        .header(ORIGIN, OPAQUE_ORIGIN)
        .header(SEC_FETCH_SITE, SAME_ORIGIN)
        .header(COOKIE, cookies.join(COOKIE_SEPARATOR))
        .body(Body::from(page.answer(pairs)))
        .unwrap()
}

pub(crate) fn encoded(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

/// The value following `marker` in `html`, up to the closing quote.
fn value_after<'a>(html: &'a str, marker: &str) -> Option<&'a str> {
    html.split(marker)
        .nth(1)
        .and_then(|rest| rest.split(ATTRIBUTE_END).next())
}

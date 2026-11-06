//! HTTP requests through the server, for the points that send them (event sinks, routes and
//! authenticators): `https` only, to the hosts the component declares.

use serde::Serialize;

use crate::http::{Request, Response, send};
use crate::types::Failure;

const CONTENT_TYPE: &str = "content-type";
const JSON: &str = "application/json";
const POST: &str = "POST";
const GET: &str = "GET";

/// Sends `body` as JSON to `url` with `headers`.
pub fn post_json(
    url: &str,
    headers: &[(&str, &str)],
    body: &impl Serialize,
) -> Result<Response, Failure> {
    let request = Request {
        method: POST.to_owned(),
        url: url.to_owned(),
        headers: owned(headers)
            .into_iter()
            .chain([(CONTENT_TYPE.to_owned(), JSON.to_owned())])
            .collect(),
        body: serde_json::to_vec(body)?,
    };
    Ok(send(&request)?)
}

/// Fetches `url` with `headers`.
pub fn get(url: &str, headers: &[(&str, &str)]) -> Result<Response, Failure> {
    let request = Request {
        method: GET.to_owned(),
        url: url.to_owned(),
        headers: owned(headers),
        body: Vec::new(),
    };
    Ok(send(&request)?)
}

fn owned(headers: &[(&str, &str)]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

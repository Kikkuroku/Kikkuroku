use url::Url;
use url::form_urlencoded::Serializer;

/// `url` with `params` appended to its query.
pub(crate) fn with_params<K, V>(url: Url, params: impl IntoIterator<Item = (K, V)>) -> Url
where
    K: AsRef<str>,
    V: AsRef<str>,
{
    let query = Serializer::new(String::new())
        .extend_pairs(url.query_pairs())
        .extend_pairs(params)
        .finish();
    with_query(url, &query)
}

fn with_query(mut url: Url, query: &str) -> Url {
    url.set_query(Some(query));
    url
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters_are_appended() {
        let url = with_params(
            Url::parse("https://idp.example/auth?tenant=a").unwrap(),
            [("scope", "openid email")],
        );
        assert_eq!(
            url.as_str(),
            "https://idp.example/auth?tenant=a&scope=openid+email"
        );
    }
}

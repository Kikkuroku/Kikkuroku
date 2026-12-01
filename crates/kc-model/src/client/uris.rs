use url::Url;

use crate::error::ValidationError;

/// Schemes a browser runs or reads locally instead of navigating to: never a client's URL.
const SCRIPT_SCHEMES: [&str; 4] = ["javascript", "data", "vbscript", "file"];
const SCRIPT_SCHEME: &str = "URLs must not use the javascript, data, vbscript or file scheme";

/// Whether a browser sent to `url` runs or reads it locally instead of navigating to it.
pub(crate) fn runs_in_the_browser(url: &Url) -> bool {
    SCRIPT_SCHEMES.contains(&url.scheme())
}

/// Refuses `urls` when one of them would run or read something in the browser sent to it.
pub(crate) fn navigable<'a>(
    field: &'static str,
    urls: impl IntoIterator<Item = &'a Url>,
) -> Result<(), ValidationError> {
    if urls.into_iter().any(runs_in_the_browser) {
        Err(ValidationError::malformed(field, SCRIPT_SCHEME))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_uris_refuse_script_schemes() {
        let url = |text: &str| Url::parse(text).unwrap();
        for refused in [
            "javascript:alert(1)",
            "JavaScript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox(1)",
            "file:///etc/passwd",
        ] {
            assert!(
                navigable("redirect uris", [&url(refused)]).is_err(),
                "{refused}"
            );
        }
        for allowed in [
            "https://app.example/callback",
            "http://127.0.0.1:8400/callback",
            "com.example.app:/callback",
        ] {
            assert!(
                navigable("redirect uris", [&url(allowed)]).is_ok(),
                "{allowed}"
            );
        }
    }
}

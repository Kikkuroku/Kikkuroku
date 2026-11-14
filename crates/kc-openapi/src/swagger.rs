use serde_json::Value;

use crate::vocabulary::openapi;

/// A page showing a document with Swagger UI, loaded from a CDN with subresource integrity,
/// started by the script at `init_url` ([`swagger_ui_init`]).
pub fn swagger_ui(init_url: &str) -> String {
    include_str!("swagger-ui.html").replace(openapi::INIT_URL_MARKER, init_url)
}

/// The script starting Swagger UI on the document at `document_url`.
pub fn swagger_ui_init(document_url: &str) -> String {
    let url = Value::from(document_url).to_string();
    include_str!("swagger-ui-init.js").replace(openapi::DOCUMENT_URL_MARKER, &url)
}

/// The content security policy of the Swagger UI page: scripts and styles from its own
/// origin and Swagger UI's release only, requests to its own origin, nothing framing it.
pub fn swagger_ui_policy() -> String {
    let dist = openapi::SWAGGER_UI_DIST;
    format!(
        "default-src 'none'; script-src 'self' {dist}; style-src {dist}; img-src 'self' data:; \
         connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const INIT: &str = "/admin/v1/swagger-ui.js";
    const DOCUMENT: &str = "/admin/v1/openapi.json";
    const REMOTE: &str = "https://";

    #[test]
    fn the_page_loads_swagger_ui_from_its_release_and_starts_it_from_its_own_origin() {
        let page = swagger_ui(INIT);
        assert!(page.contains(r#"<script src="/admin/v1/swagger-ui.js"></script>"#));
        assert!(!page.contains("<script>"), "no inline script");
        let dist = openapi::SWAGGER_UI_DIST.trim_start_matches(REMOTE);
        let remote: Vec<&str> = page.split(REMOTE).skip(1).collect();
        assert_ne!(remote.len(), 0);
        assert!(remote.iter().all(|url| url.starts_with(dist)));
        assert!(swagger_ui_policy().contains(openapi::SWAGGER_UI_DIST));
        assert!(!swagger_ui_policy().contains("unsafe"));
    }

    #[test]
    fn the_script_points_swagger_ui_at_the_document() {
        assert!(swagger_ui_init(DOCUMENT).contains(r#"url: "/admin/v1/openapi.json","#));
    }
}

use std::path::Path;

/// The authorities in the PEM file `ca_file`, trusted besides the system's; none without it.
pub(super) async fn authorities(
    ca_file: Option<&Path>,
) -> Result<Vec<reqwest::Certificate>, String> {
    let Some(file) = ca_file else {
        return Ok(Vec::new());
    };
    let pem = tokio::fs::read(file)
        .await
        .map_err(|error| format!("the CA file {}: {error}", file.display()))?;
    reqwest::Certificate::from_pem_bundle(&pem)
        .map_err(|error| format!("the CA file {}: {error}", file.display()))
}

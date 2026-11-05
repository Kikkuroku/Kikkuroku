//! What an image manifest says about a component, and checking content against its digest.

use kc_crypto::sha256_hex;
use serde::Deserialize;

use super::error::PullError;
use super::reference::digest_hex;
use super::vocabulary::{INDEX_TYPES, WASM_LAYER};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    media_type: Option<String>,
    #[serde(default)]
    layers: Vec<Descriptor>,
}

/// A layer of a manifest: its media type, digest and size.
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(super) struct Descriptor {
    pub(super) media_type: String,
    pub(super) digest: String,
    pub(super) size: u64,
}

/// The one `application/wasm` layer of an image manifest.
pub(super) fn wasm_layer(manifest: &[u8]) -> Result<Descriptor, PullError> {
    let manifest: Manifest = serde_json::from_slice(manifest)
        .map_err(|error| PullError::permanent(format!("the manifest: {error}")))?;
    if manifest
        .media_type
        .as_deref()
        .is_some_and(|media_type| INDEX_TYPES.contains(&media_type))
    {
        return Err(PullError::permanent(
            "the reference names an index; pin the digest of the component's manifest",
        ));
    }
    let mut layers = manifest
        .layers
        .into_iter()
        .filter(|layer| layer.media_type == WASM_LAYER);
    match (layers.next(), layers.next()) {
        (Some(layer), None) => Ok(layer),
        _ => Err(PullError::permanent(format!(
            "the manifest holds no single {WASM_LAYER} layer"
        ))),
    }
}

/// `content` when it hashes to `digest`; `what` names it in the refusal.
pub(super) fn verified(content: &[u8], digest: &str, what: &str) -> Result<(), PullError> {
    if digest_hex(digest) == Some(sha256_hex(content).as_str()) {
        Ok(())
    } else {
        Err(PullError::permanent(format!(
            "{what} does not match its digest {digest}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn manifest(media_type: Option<&str>, layers: &[&str]) -> Vec<u8> {
        let layers: Vec<_> = layers
            .iter()
            .map(|media_type| json!({"mediaType": media_type, "digest": "sha256:00", "size": 1}))
            .collect();
        json!({"mediaType": media_type, "layers": layers})
            .to_string()
            .into_bytes()
    }

    fn refusal(result: Result<Descriptor, PullError>) -> String {
        result
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default()
    }

    #[test]
    fn the_one_wasm_layer_is_the_component() {
        let layer = wasm_layer(&manifest(None, &["text/plain", WASM_LAYER])).unwrap();
        assert_eq!(layer.media_type, WASM_LAYER);
        assert!(refusal(wasm_layer(&manifest(None, &[WASM_LAYER, WASM_LAYER]))).contains("single"));
        assert!(refusal(wasm_layer(&manifest(None, &["text/plain"]))).contains("single"));
        assert!(refusal(wasm_layer(&manifest(Some(INDEX_TYPES[0]), &[]))).contains("index"));
        assert!(refusal(wasm_layer(b"not json")).contains("the manifest"));
    }

    #[test]
    fn content_must_hash_to_its_digest() {
        let digest = format!("sha256:{}", sha256_hex(b"component"));
        assert!(verified(b"component", &digest, "the component").is_ok());
        let changed = verified(b"changed", &digest, "the component").unwrap_err();
        assert!(!changed.is_transient());
        assert!(changed.to_string().contains("does not match"));
    }
}

//! An image uploaded to theme settings, and storing it for its owner.

use axum::extract::{FromRequest, Request};
use kc_crypto::sha256_hex;
use kc_model::{ImageDigest, ImageOwner, ImageType, ThemeImage};

use super::drawing::drawing;
use crate::error::AdminError;
use crate::extract::media_type;
use crate::request::AdminRequest;
use crate::scanning::admitted;
use crate::vocabulary::limit;

/// The image a request's body holds: in a format the pages show, as its `Content-Type` names
/// and its first bytes confirm, and at most [`limit::THEME_IMAGE_BYTES`] long; an SVG image
/// only draws.
pub(super) struct Upload {
    digest: ImageDigest,
    image_type: ImageType,
    content: Vec<u8>,
}

impl<S: Send + Sync> FromRequest<S> for Upload {
    type Rejection = AdminError;

    async fn from_request(request: Request, _: &S) -> Result<Self, Self::Rejection> {
        let declared = media_type(request.headers())
            .and_then(ImageType::of_media_type)
            .ok_or_else(AdminError::unsupported_media_type)?;
        let content = axum::body::to_bytes(request.into_body(), limit::THEME_IMAGE_BYTES)
            .await
            .map_err(|_| {
                AdminError::invalid_request(format!(
                    "an image of the theme has at most {} bytes",
                    limit::THEME_IMAGE_BYTES
                ))
            })?;
        if ImageType::of(&content) != Some(declared) {
            return Err(AdminError::unsupported_media_type());
        }
        if declared == ImageType::Svg {
            drawing(&content, limit::THEME_IMAGE_BYTES).map_err(|excess| {
                AdminError::invalid_request(format!("the SVG image {excess}; images only draw"))
            })?;
        }
        let digest =
            ImageDigest::parse(&sha256_hex(&content)).map_err(|_| AdminError::internal())?;
        Ok(Self {
            digest,
            image_type: declared,
            content: content.to_vec(),
        })
    }
}

impl Upload {
    /// Stores the image for `owner`; its digest.
    pub(super) async fn store<P>(
        self,
        request: &AdminRequest<P>,
        owner: ImageOwner,
    ) -> Result<ImageDigest, AdminError> {
        admitted(request.state.scanner(), &self.content).await?;
        let digest = self.digest.clone();
        request
            .tx
            .theme_images()
            .put(ThemeImage::new(
                request.context(),
                owner,
                self.digest,
                self.image_type,
                self.content,
            ))
            .await?;
        Ok(digest)
    }
}

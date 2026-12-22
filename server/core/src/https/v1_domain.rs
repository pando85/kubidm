use super::{
    apidocs::response_schema::{ApiResponseWithout200, DefaultApiResponse},
    errors::WebError,
    middleware::KOpId,
    ServerState,
};
use crate::https::extractors::{Branding, DomainInfo, VerifiedClientInformation};
use axum::{
    extract::{Path, State},
    http::{
        header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE},
        StatusCode,
    },
    response::{IntoResponse, Response},
    Extension, Json,
};
use kubidm_proto::branding::{BrandingImage, BrandingInfo, BrandingUpdate};
use kubidm_proto::internal::{ImageType, ImageValue};
use kubidmd_lib::prelude::*;

/// An SVG can hold scripts, which only run when the image is opened as a page of its own:
/// this policy blocks them there too.
const IMAGE_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; sandbox";

pub(crate) async fn image_get(DomainInfo(domain_info): DomainInfo) -> Response {
    match domain_info.image() {
        Some(image) => (
            StatusCode::OK,
            [
                (CONTENT_TYPE, image.filetype.as_content_type_str()),
                (CONTENT_SECURITY_POLICY, IMAGE_CSP),
            ],
            image.contents.clone(),
        )
            .into_response(),
        None => {
            warn!("No image set for domain");
            (StatusCode::NOT_FOUND, "").into_response()
        }
    }
}

#[utoipa::path(
    delete,
    path = "/v1/domain/_image",
    responses(
        DefaultApiResponse,
    ),
    security(("token_jwt" = [])),
    tag = "domain",
    operation_id = "domain_image_delete"
)]
pub(crate) async fn image_delete(
    State(state): State<ServerState>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
) -> Result<Json<()>, WebError> {
    image_update(&state, client_auth_info, BrandingImage::Logo, None).await
}

#[utoipa::path(
    post,
    path = "/v1/domain/_image",
    responses(
        DefaultApiResponse,
    ),
    security(("token_jwt" = [])),
    tag = "domain",
    operation_id = "domain_image_post"
)]
/// API endpoint for creating/replacing the image associated with an OAuth2 Resource Server.
///
/// It requires a multipart form with the image file, and the content type must be one of the
/// [VALID_IMAGE_UPLOAD_CONTENT_TYPES].
pub(crate) async fn image_post(
    State(state): State<ServerState>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    mut multipart: axum::extract::Multipart,
) -> Result<Json<()>, WebError> {
    let image = image_from_multipart(&mut multipart).await?;
    image_update(&state, client_auth_info, BrandingImage::Logo, Some(image)).await
}

/// The image of a multipart upload.
async fn image_from_multipart(
    multipart: &mut axum::extract::Multipart,
) -> Result<ImageValue, WebError> {
    // because we might not get an image
    let mut image: Option<ImageValue> = None;

    while let Some(field) = multipart.next_field().await.unwrap_or(None) {
        let filename = field.file_name().map(|f| f.to_string()).clone();
        if let Some(filename) = filename {
            let content_type = field.content_type().map(|f| f.to_string()).clone();

            let content_type = match content_type {
                Some(val) => {
                    if VALID_IMAGE_UPLOAD_CONTENT_TYPES.contains(&val.as_str()) {
                        val
                    } else {
                        debug!("Invalid content type: {}", val);
                        return Err(OperationError::InvalidRequestState.into());
                    }
                }
                None => {
                    debug!("No content type header provided");
                    return Err(OperationError::InvalidRequestState.into());
                }
            };
            let data = match field.bytes().await {
                Ok(val) => val,
                Err(_e) => return Err(OperationError::InvalidRequestState.into()),
            };

            let filetype = match ImageType::try_from_content_type(&content_type) {
                Ok(val) => val,
                Err(_err) => return Err(OperationError::InvalidRequestState.into()),
            };

            image = Some(ImageValue {
                filetype,
                filename: filename.to_string(),
                contents: data.to_vec(),
            });
        };
    }

    image.ok_or_else(|| {
        WebError::from(OperationError::InvalidAttribute(
            "No image included, did you mean to use the DELETE method?".to_string(),
        ))
    })
}

/// Set, or reset with `None`, an image of the domain entry.
async fn image_update(
    state: &ServerState,
    client_auth_info: ClientAuthInfo,
    image: BrandingImage,
    value: Option<ImageValue>,
) -> Result<Json<()>, WebError> {
    let f_uuid = filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(UUID_DOMAIN_INFO)));

    state
        .qe_w_ref
        .handle_image_update(client_auth_info, f_uuid, image.attribute(), value)
        .await
        .map(Json::from)
        .map_err(WebError::from)
}

fn parse_branding_image(name: &str) -> Result<BrandingImage, WebError> {
    name.parse()
        .map_err(|_| WebError::from(OperationError::NoMatchingEntries))
}

#[utoipa::path(
    get,
    path = "/v1/domain/_branding",
    responses(
        (status = 200, description = "Ok", content_type = APPLICATION_JSON, body = BrandingInfo),
        ApiResponseWithout200,
    ),
    tag = "domain",
    operation_id = "domain_branding_get"
)]
/// The effective branding of the web UI: the stored settings, then the defaults of this
/// server. Public, because unauthenticated pages show it.
pub(crate) async fn branding_get(Branding(branding): Branding) -> Json<BrandingInfo> {
    Json(branding.info())
}

#[utoipa::path(
    patch,
    path = "/v1/domain/_branding",
    request_body = BrandingUpdate,
    responses(
        DefaultApiResponse,
    ),
    security(("token_jwt" = [])),
    tag = "domain",
    operation_id = "domain_branding_patch"
)]
/// Set the settings that have a value, and reset the ones that are `null` to the defaults.
pub(crate) async fn branding_patch(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Json(update): Json<BrandingUpdate>,
) -> Result<Json<()>, WebError> {
    state
        .qe_w_ref
        .handle_branding_update(client_auth_info, update, kopid.eventid)
        .await
        .map(Json::from)
        .map_err(WebError::from)
}

#[utoipa::path(
    get,
    path = "/ui/images/branding/{image}",
    params(("image" = String, Path, description = "logo, logo_dark or favicon")),
    responses(
        (status = 200, description = "Ok", body = [u8]),
        (status = 404, description = "The built-in image is in use"),
    ),
    tag = "ui",
    operation_id = "branding_image_get"
)]
/// An effective branding image. Public, because unauthenticated pages show it.
pub(crate) async fn branding_image_get(
    Branding(branding): Branding,
    Path(image): Path<String>,
) -> Response {
    match image.parse().ok().and_then(|image| branding.image(image)) {
        Some(image) => (
            StatusCode::OK,
            [
                (CONTENT_TYPE, image.filetype.as_content_type_str()),
                (CONTENT_SECURITY_POLICY, IMAGE_CSP),
            ],
            image.contents.clone(),
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[utoipa::path(
    post,
    path = "/v1/domain/_branding/_image/{image}",
    params(("image" = String, Path, description = "logo, logo_dark or favicon")),
    responses(
        DefaultApiResponse,
    ),
    security(("token_jwt" = [])),
    tag = "domain",
    operation_id = "domain_branding_image_post"
)]
/// Set a branding image. It requires a multipart form with the image file, like the domain
/// image, which is the same as the `logo`.
pub(crate) async fn branding_image_post(
    State(state): State<ServerState>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(image): Path<String>,
    mut multipart: axum::extract::Multipart,
) -> Result<Json<()>, WebError> {
    let image = parse_branding_image(&image)?;
    let value = image_from_multipart(&mut multipart).await?;
    image_update(&state, client_auth_info, image, Some(value)).await
}

#[utoipa::path(
    delete,
    path = "/v1/domain/_branding/_image/{image}",
    params(("image" = String, Path, description = "logo, logo_dark or favicon")),
    responses(
        DefaultApiResponse,
    ),
    security(("token_jwt" = [])),
    tag = "domain",
    operation_id = "domain_branding_image_delete"
)]
/// Reset a branding image to the default.
pub(crate) async fn branding_image_delete(
    State(state): State<ServerState>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(image): Path<String>,
) -> Result<Json<()>, WebError> {
    image_update(
        &state,
        client_auth_info,
        parse_branding_image(&image)?,
        None,
    )
    .await
}

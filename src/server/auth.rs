//! Server-side MCP-aligned OAuth 2.1 helpers (RFC 9728, RFC 6750, RFC 8707).
//!
//! Provides:
//! - [`TokenInfo`] and [`TokenVerifier`] for bearer token verification
//! - [`format_www_authenticate`] for RFC 9728 / RFC 6750 `WWW-Authenticate` headers
//! - [`RequireBearerToken`] for runtime-neutral bearer validation
//! - Axum helpers (with the `axum` feature): [`protected_resource_metadata_handler`]
//!   and [`bearer_auth_middleware`]

#[cfg(feature = "axum")]
use crate::auth::oauth::ProtectedResourceMetadata;
use crate::{
    auth::oauth::{AuthError, now_unix_secs},
    client::LocalFuture,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Verified bearer token metadata returned by a [`TokenVerifier`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Unix timestamp in seconds when the token expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

/// Asynchronous bearer token verification interface for protected AHP servers.
pub trait TokenVerifier: Send + Sync {
    fn verify_token(&self, token: &str) -> LocalFuture<'_, Result<TokenInfo, AuthError>>;
}

/// Format an RFC 6750 / RFC 9728 `WWW-Authenticate: Bearer ...` header value.
pub fn format_www_authenticate(
    error: Option<&str>,
    error_description: Option<&str>,
    resource_metadata: Option<&str>,
    scope: Option<&str>,
) -> String {
    let mut params = Vec::new();
    if let Some(err) = error.filter(|s| !s.is_empty()) {
        params.push(format!("error=\"{}\"", escape_quoted(err)));
    }
    if let Some(desc) = error_description.filter(|s| !s.is_empty()) {
        params.push(format!("error_description=\"{}\"", escape_quoted(desc)));
    }
    if let Some(scope) = scope.filter(|s| !s.is_empty()) {
        params.push(format!("scope=\"{}\"", escape_quoted(scope)));
    }
    if let Some(meta) = resource_metadata.filter(|s| !s.is_empty()) {
        params.push(format!("resource_metadata=\"{}\"", escape_quoted(meta)));
    }
    if params.is_empty() {
        "Bearer".to_owned()
    } else {
        format!("Bearer {}", params.join(", "))
    }
}

fn escape_quoted(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        if ch >= ' ' && ch != '\x7f' {
            out.push(ch);
        }
    }
    out
}

/// HTTP rejection produced by [`RequireBearerToken::validate_authorization`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BearerAuthRejection {
    pub status: u16,
    pub www_authenticate: String,
    pub error: AuthError,
}

/// Server-side bearer token enforcement configuration.
#[derive(Clone)]
pub struct RequireBearerToken {
    pub verifier: Arc<dyn TokenVerifier>,
    pub required_scopes: Vec<String>,
    pub resource_metadata_url: Option<String>,
    pub expected_resource: Option<String>,
}

impl RequireBearerToken {
    pub fn new(verifier: Arc<dyn TokenVerifier>) -> Self {
        Self {
            verifier,
            required_scopes: Vec::new(),
            resource_metadata_url: None,
            expected_resource: None,
        }
    }

    pub fn required_scopes(mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.required_scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    pub fn resource_metadata_url(mut self, url: impl Into<String>) -> Self {
        self.resource_metadata_url = Some(url.into());
        self
    }

    pub fn expected_resource(mut self, resource: impl Into<String>) -> Self {
        self.expected_resource = Some(resource.into());
        self
    }

    /// Validate an HTTP `Authorization` header value.
    ///
    /// - Missing or malformed `Bearer` token -> `401` with `resource_metadata`
    /// - Expired or invalid token, or mismatched `expected_resource` -> `401` with `error="invalid_token"`
    /// - Missing required scope(s) -> `403` with `error="insufficient_scope"` and `scope="..."`
    pub async fn validate_authorization(
        &self,
        authorization_header: Option<&str>,
    ) -> Result<TokenInfo, BearerAuthRejection> {
        let meta = self.resource_metadata_url.as_deref();
        let Some(token) = extract_bearer_token(authorization_header) else {
            return Err(BearerAuthRejection {
                status: 401,
                www_authenticate: format_www_authenticate(None, None, meta, None),
                error: AuthError::NotAuthorized,
            });
        };

        let info = match self.verifier.verify_token(token).await {
            Ok(info) => info,
            Err(AuthError::TokenExpired) => {
                return Err(BearerAuthRejection {
                    status: 401,
                    www_authenticate: format_www_authenticate(
                        Some("invalid_token"),
                        Some("The access token expired"),
                        meta,
                        None,
                    ),
                    error: AuthError::TokenExpired,
                });
            }
            Err(err) => {
                return Err(BearerAuthRejection {
                    status: 401,
                    www_authenticate: format_www_authenticate(
                        Some("invalid_token"),
                        Some("The access token is invalid"),
                        meta,
                        None,
                    ),
                    error: err,
                });
            }
        };

        if let Some(exp) = info.expires_at
            && exp <= now_unix_secs()
        {
            return Err(BearerAuthRejection {
                status: 401,
                www_authenticate: format_www_authenticate(
                    Some("invalid_token"),
                    Some("The access token expired"),
                    meta,
                    None,
                ),
                error: AuthError::TokenExpired,
            });
        }

        if let Some(expected) = &self.expected_resource
            && info.resource.as_deref() != Some(expected.as_str())
        {
            return Err(BearerAuthRejection {
                status: 401,
                www_authenticate: format_www_authenticate(
                    Some("invalid_token"),
                    Some("The access token is not valid for this resource"),
                    meta,
                    None,
                ),
                error: AuthError::InvalidResource {
                    expected: expected.clone(),
                    actual: info.resource.clone(),
                },
            });
        }

        if !self.required_scopes.is_empty() {
            let missing: Vec<String> = self
                .required_scopes
                .iter()
                .filter(|req| !info.scopes.iter().any(|s| s == *req))
                .cloned()
                .collect();
            if !missing.is_empty() {
                let scope_param = self.required_scopes.join(" ");
                return Err(BearerAuthRejection {
                    status: 403,
                    www_authenticate: format_www_authenticate(
                        Some("insufficient_scope"),
                        Some("The access token does not have the required scope"),
                        meta,
                        Some(&scope_param),
                    ),
                    error: AuthError::InsufficientScope {
                        required_scopes: self.required_scopes.clone(),
                    },
                });
            }
        }

        Ok(info)
    }
}

fn extract_bearer_token(header: Option<&str>) -> Option<&str> {
    let value = header?.trim();
    let (scheme, token) = value.split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty()
        || token
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x21 || b == 0x7f)
    {
        return None;
    }
    Some(token)
}

#[cfg(feature = "axum")]
mod axum_support {
    use super::*;
    use axum::{
        body::Body,
        extract::State,
        http::{HeaderValue, Request, StatusCode, header},
        middleware::Next,
        response::Response,
        routing::{MethodRouter, get},
    };

    /// Build an Axum HTTP response for RFC 9728 Protected Resource Metadata
    /// with `Content-Type: application/json` and `Access-Control-Allow-Origin: *`.
    pub fn protected_resource_metadata_response(
        metadata: &ProtectedResourceMetadata,
    ) -> Response<Body> {
        let body = serde_json::to_vec(metadata).expect("ProtectedResourceMetadata serializes");
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
            .body(Body::from(body))
            .expect("valid metadata response")
    }

    /// Axum route handler serving RFC 9728 Protected Resource Metadata as JSON
    /// with `Access-Control-Allow-Origin: *`.
    ///
    /// Example:
    /// ```ignore
    /// let app = axum::Router::new().route(
    ///     "/.well-known/oauth-protected-resource",
    ///     protected_resource_metadata_handler(metadata),
    /// );
    /// ```
    pub fn protected_resource_metadata_handler(
        metadata: ProtectedResourceMetadata,
    ) -> MethodRouter {
        let metadata = Arc::new(metadata);
        get(move || {
            let metadata = Arc::clone(&metadata);
            async move { protected_resource_metadata_response(&metadata) }
        })
    }

    /// Axum middleware enforcing OAuth 2.1 bearer token validation via [`RequireBearerToken`].
    ///
    /// On success, inserts the verified [`TokenInfo`] into request extensions and forwards
    /// to `next`. On failure, returns `401 Unauthorized` or `403 Forbidden` with an
    /// RFC 9728 / RFC 6750 `WWW-Authenticate` header.
    ///
    /// Example:
    /// ```ignore
    /// let app = axum::Router::new()
    ///     .route("/hooks", axum::routing::post(handler))
    ///     .layer(axum::middleware::from_fn_with_state(require, bearer_auth_middleware));
    /// ```
    pub async fn bearer_auth_middleware(
        State(require): State<RequireBearerToken>,
        mut request: Request<Body>,
        next: Next,
    ) -> Response<Body> {
        let auth_header = request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        match require.validate_authorization(auth_header).await {
            Ok(info) => {
                request.extensions_mut().insert(info);
                next.run(request).await
            }
            Err(rejection) => {
                let status =
                    StatusCode::from_u16(rejection.status).unwrap_or(StatusCode::UNAUTHORIZED);
                let mut builder = Response::builder().status(status);
                if let Ok(value) = HeaderValue::from_str(&rejection.www_authenticate) {
                    builder = builder.header(header::WWW_AUTHENTICATE, value);
                }
                builder
                    .body(Body::empty())
                    .expect("valid auth rejection response")
            }
        }
    }
}

#[cfg(feature = "axum")]
pub use axum_support::{
    bearer_auth_middleware, protected_resource_metadata_handler,
    protected_resource_metadata_response,
};

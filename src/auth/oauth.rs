//! MCP-aligned OAuth 2.1 client implementation (spec 2025-11-25).
//!
//! Mirrors `rmcp::transport::auth` using `oauth2` v5 and `reqwest`:
//! - RFC 9728 Protected Resource Metadata discovery
//! - RFC 8414 + OIDC Discovery Authorization Server metadata discovery
//! - Client registration: pre-registered -> CIMD -> RFC 7591 DCR
//! - PKCE S256 Authorization Code flow + RFC 8707 `resource` parameter
//! - Loopback redirect URIs (`127.0.0.1`, `[::1]`, `localhost`)
//! - Token refresh & `client_credentials` grant (`client_secret` and RFC 7523 `private_key_jwt`)
//! - Workload identity & Enterprise-Managed Authorization (RFC 7523 `jwt-bearer` & RFC 8693 Token Exchange)
//! - Default SSRF / private-address guard on discovered metadata, registration, and token endpoints
//! - `CredentialStore` trait + `InMemoryCredentialStore`
//! - `AuthProvider` and `AuthorizedClient` integration for AHP HTTP transports

use crate::client::{HookError, LocalFuture};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

/// Errors produced by OAuth 2.1 client and server operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    InvalidMetadata(String),
    DiscoveryFailed(String),
    RegistrationFailed(String),
    InvalidRedirectUri(String),
    InvalidState,
    MissingPkceVerifier,
    TokenExchangeFailed(String),
    TokenRefreshFailed(String),
    /// Non-success token response, excluding the body and error description.
    TokenEndpoint {
        status: u16,
        /// Raw Retry-After header (seconds or HTTP date).
        retry_after: Option<String>,
        /// OAuth error code, if supplied.
        error: Option<String>,
        refresh: bool,
    },
    NoRefreshToken,
    NotAuthorized,
    InsufficientScope {
        required_scopes: Vec<String>,
    },
    InvalidToken(String),
    TokenExpired,
    InvalidResource {
        expected: String,
        actual: Option<String>,
    },
    CredentialStore(String),
    Http(String),
    Configuration(String),
    UntrustedEndpoint(String),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMetadata(msg) => write!(f, "invalid OAuth metadata: {msg}"),
            Self::DiscoveryFailed(msg) => write!(f, "OAuth discovery failed: {msg}"),
            Self::RegistrationFailed(msg) => write!(f, "OAuth client registration failed: {msg}"),
            Self::InvalidRedirectUri(msg) => write!(f, "invalid redirect URI: {msg}"),
            Self::InvalidState => write!(f, "OAuth state mismatch"),
            Self::MissingPkceVerifier => write!(f, "missing pending PKCE verifier"),
            Self::TokenExchangeFailed(msg) => write!(f, "OAuth token exchange failed: {msg}"),
            Self::TokenRefreshFailed(msg) => write!(f, "OAuth token refresh failed: {msg}"),
            Self::TokenEndpoint { status, .. } => {
                write!(f, "OAuth token endpoint returned HTTP {status}")
            }
            Self::NoRefreshToken => write!(f, "no refresh token available"),
            Self::NotAuthorized => write!(f, "client is not authorized"),
            Self::InsufficientScope { required_scopes } => {
                write!(f, "insufficient scope: {}", required_scopes.join(" "))
            }
            Self::InvalidToken(msg) => write!(f, "invalid bearer token: {msg}"),
            Self::TokenExpired => write!(f, "bearer token expired"),
            Self::InvalidResource { expected, actual } => {
                write!(
                    f,
                    "token resource mismatch: expected {expected}, got {actual:?}"
                )
            }
            Self::CredentialStore(msg) => write!(f, "credential store error: {msg}"),
            Self::Http(msg) => write!(f, "OAuth HTTP error: {msg}"),
            Self::Configuration(msg) => write!(f, "OAuth configuration error: {msg}"),
            Self::UntrustedEndpoint(msg) => write!(f, "untrusted OAuth endpoint: {msg}"),
        }
    }
}

impl std::error::Error for AuthError {}

impl From<AuthError> for HookError {
    fn from(error: AuthError) -> Self {
        use crate::auth::AuthErrorCode;
        match error {
            AuthError::InvalidMetadata(_) | AuthError::DiscoveryFailed(_) => {
                HookError::authentication(AuthErrorCode::DiscoveryFailed)
            }
            AuthError::RegistrationFailed(_)
            | AuthError::InvalidRedirectUri(_)
            | AuthError::Configuration(_) => {
                HookError::authentication(AuthErrorCode::InvalidConfiguration)
            }
            AuthError::NotAuthorized
            | AuthError::NoRefreshToken
            | AuthError::TokenExpired
            | AuthError::MissingPkceVerifier => {
                HookError::authentication(AuthErrorCode::InteractionRequired)
            }
            AuthError::InsufficientScope { required_scopes } => {
                HookError::authentication(AuthErrorCode::InteractionRequired)
                    .with_required_scopes(&required_scopes)
            }
            AuthError::TokenEndpoint {
                status,
                error,
                refresh,
                ..
            } => {
                // Only an explicit protocol rejection is terminal. Proxies can
                // throttle with a vendor code or even an invalid_grant body.
                let rejected = matches!(
                    error.as_deref(),
                    Some(
                        "invalid_request"
                            | "invalid_client"
                            | "invalid_grant"
                            | "unauthorized_client"
                            | "unsupported_grant_type"
                            | "invalid_scope"
                            | "invalid_target"
                            | "access_denied"
                    )
                );
                let code = if matches!(status, 408 | 429 | 500..=599) || !rejected {
                    AuthErrorCode::ProviderFailed
                } else if refresh {
                    AuthErrorCode::RefreshRejected
                } else {
                    AuthErrorCode::AccessDenied
                };
                HookError::authentication(code)
            }
            AuthError::TokenRefreshFailed(_) => {
                HookError::authentication(AuthErrorCode::RefreshRejected)
            }
            AuthError::InvalidState
            | AuthError::TokenExchangeFailed(_)
            | AuthError::InvalidToken(_)
            | AuthError::InvalidResource { .. } => {
                HookError::authentication(AuthErrorCode::AccessDenied)
            }
            AuthError::CredentialStore(_) | AuthError::Http(_) => {
                HookError::authentication(AuthErrorCode::ProviderFailed)
            }
            AuthError::UntrustedEndpoint(_) => {
                HookError::authentication(AuthErrorCode::UntrustedDestination)
            }
        }
    }
}

/// Persisted OAuth client registration and token state.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCredentials {
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// Unix timestamp in seconds when the access token expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

impl fmt::Debug for StoredCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredCredentials")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expires_at", &self.expires_at)
            .field("scope", &self.scope)
            .field("issuer", &self.issuer)
            .field("resource", &self.resource)
            .finish()
    }
}

impl StoredCredentials {
    /// Returns `true` if `expires_at` is set and within `leeway_secs` of `now`.
    pub fn is_expired(&self, now: u64, leeway_secs: u64) -> bool {
        self.expires_at
            .is_some_and(|exp| now.saturating_add(leeway_secs) >= exp)
    }

    /// Returns `true` if an access token is present and not expired (30s leeway).
    pub fn has_valid_token(&self) -> bool {
        self.access_token.as_ref().is_some_and(|t| !t.is_empty())
            && !self.is_expired(now_unix_secs(), 30)
    }

    /// Space-delimited scopes granted to the stored token.
    pub fn scopes(&self) -> Vec<&str> {
        self.scope
            .as_deref()
            .map(|s| s.split_whitespace().collect())
            .unwrap_or_default()
    }
}

/// Persistence interface for OAuth credentials, mirroring `rmcp::transport::auth::CredentialStore`.
pub trait CredentialStore: Send + Sync {
    fn load(&self) -> LocalFuture<'_, Result<Option<StoredCredentials>, AuthError>>;
    fn save(&self, credentials: StoredCredentials) -> LocalFuture<'_, Result<(), AuthError>>;
    fn clear(&self) -> LocalFuture<'_, Result<(), AuthError>>;
}

/// Thread-safe in-memory [`CredentialStore`].
#[derive(Clone, Default)]
pub struct InMemoryCredentialStore {
    inner: Arc<Mutex<Option<StoredCredentials>>>,
}

impl InMemoryCredentialStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_credentials(credentials: StoredCredentials) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Some(credentials))),
        }
    }
}

impl CredentialStore for InMemoryCredentialStore {
    fn load(&self) -> LocalFuture<'_, Result<Option<StoredCredentials>, AuthError>> {
        Box::pin(async move {
            self.inner
                .lock()
                .map(|guard| guard.clone())
                .map_err(|_| AuthError::CredentialStore("lock poisoned".into()))
        })
    }

    fn save(&self, credentials: StoredCredentials) -> LocalFuture<'_, Result<(), AuthError>> {
        Box::pin(async move {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| AuthError::CredentialStore("lock poisoned".into()))?;
            *guard = Some(credentials);
            Ok(())
        })
    }

    fn clear(&self) -> LocalFuture<'_, Result<(), AuthError>> {
        Box::pin(async move {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| AuthError::CredentialStore("lock poisoned".into()))?;
            *guard = None;
            Ok(())
        })
    }
}

/// RFC 9728 OAuth 2.0 Protected Resource Metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedResourceMetadata {
    pub resource: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorization_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes_supported: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_methods_supported: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_documentation: Option<String>,
}

/// RFC 8414 / OIDC Discovery Authorization Server Metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationMetadata {
    pub issuer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes_supported: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_types_supported: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_types_supported: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_challenge_methods_supported: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id_metadata_document_supported: Option<bool>,
    /// RFC 9207 issuer identification, from the selected discovery document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_response_iss_parameter_supported: Option<bool>,
}

/// RFC 7591 / CIMD OAuth Client Metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirect_uris: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_types: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_types: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_uri: Option<String>,
}

/// RFC 7591 Dynamic Client Registration Response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientRegistrationResponse {
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id_issued_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uris: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_types: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_types: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
}

/// Authorization URL and CSRF state returned by [`AuthorizationManager::get_authorization_url`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationUrl {
    pub url: String,
    pub state: String,
}

/// RFC 7523 client assertion type URN for JWT bearer assertions (`private_key_jwt`).
pub const CLIENT_ASSERTION_TYPE_JWT_BEARER: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// RFC 7523 grant type URN for JWT bearer authorization grants.
pub const GRANT_TYPE_JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
/// RFC 8693 grant type URN for OAuth 2.0 Token Exchange.
pub const GRANT_TYPE_TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
/// RFC 8693 token type URN for OAuth 2.0 access tokens.
pub const TOKEN_TYPE_ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";
/// RFC 8693 token type URN for OAuth 2.0 refresh tokens.
pub const TOKEN_TYPE_REFRESH_TOKEN: &str = "urn:ietf:params:oauth:token-type:refresh_token";
/// RFC 8693 token type URN for OpenID Connect ID tokens.
pub const TOKEN_TYPE_ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";
/// RFC 8693 token type URN for generic JWTs.
pub const TOKEN_TYPE_JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
/// Identity Assertion Authorization Grant (ID-JAG / EMA) token type URN.
pub const TOKEN_TYPE_ID_JAG: &str = "urn:ietf:params:oauth:token-type:id-jag";

/// Asymmetric JWT signing algorithms supported for RFC 7523 `private_key_jwt`,
/// mirroring `rmcp::transport::auth::JwtSigningAlgorithm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JwtSigningAlgorithm {
    RS256,
    RS384,
    RS512,
    ES256,
    ES384,
}

impl JwtSigningAlgorithm {
    /// JWS `alg` header string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RS256 => "RS256",
            Self::RS384 => "RS384",
            Self::RS512 => "RS512",
            Self::ES256 => "ES256",
            Self::ES384 => "ES384",
        }
    }

    #[cfg(feature = "oauth")]
    pub(crate) fn to_jsonwebtoken(self) -> jsonwebtoken::Algorithm {
        match self {
            Self::RS256 => jsonwebtoken::Algorithm::RS256,
            Self::RS384 => jsonwebtoken::Algorithm::RS384,
            Self::RS512 => jsonwebtoken::Algorithm::RS512,
            Self::ES256 => jsonwebtoken::Algorithm::ES256,
            Self::ES384 => jsonwebtoken::Algorithm::ES384,
        }
    }

    #[cfg(feature = "oauth")]
    pub(crate) const fn is_ec(self) -> bool {
        matches!(self, Self::ES256 | Self::ES384)
    }
}

/// Client credentials configuration for `client_credentials` and RFC 7523 `private_key_jwt`,
/// mirroring `rmcp::transport::auth::ClientCredentialsConfig`.
#[derive(Clone, PartialEq, Eq)]
pub enum ClientCredentialsConfig {
    /// Shared client secret authentication (`client_secret_basic` / `client_secret_post`).
    ClientSecret {
        client_id: String,
        client_secret: String,
        scopes: Vec<String>,
        resource: Option<String>,
    },
    /// Asymmetric JWT client assertion authentication (`private_key_jwt`, RFC 7523).
    PrivateKeyJwt {
        client_id: String,
        /// PEM-encoded (or DER-encoded) private key bytes matching `signing_algorithm`.
        signing_key: Vec<u8>,
        signing_algorithm: JwtSigningAlgorithm,
        key_id: Option<String>,
        token_endpoint_audience: Option<String>,
        scopes: Vec<String>,
        resource: Option<String>,
    },
}

impl ClientCredentialsConfig {
    /// Configured OAuth `client_id`.
    pub fn client_id(&self) -> &str {
        match self {
            Self::ClientSecret { client_id, .. } | Self::PrivateKeyJwt { client_id, .. } => {
                client_id
            }
        }
    }
}

impl fmt::Debug for ClientCredentialsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClientSecret {
                client_id,
                scopes,
                resource,
                ..
            } => f
                .debug_struct("ClientSecret")
                .field("client_id", client_id)
                .field("client_secret", &"[REDACTED]")
                .field("scopes", scopes)
                .field("resource", resource)
                .finish(),
            Self::PrivateKeyJwt {
                client_id,
                signing_algorithm,
                key_id,
                token_endpoint_audience,
                scopes,
                resource,
                ..
            } => f
                .debug_struct("PrivateKeyJwt")
                .field("client_id", client_id)
                .field("signing_key", &"[REDACTED]")
                .field("signing_algorithm", signing_algorithm)
                .field("key_id", key_id)
                .field("token_endpoint_audience", token_endpoint_audience)
                .field("scopes", scopes)
                .field("resource", resource)
                .finish(),
        }
    }
}

/// Configuration for RFC 7523 `jwt-bearer` grants (including clientless workload identity).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct JwtBearerConfig {
    /// Optional OAuth `client_id` (omit for clientless workload identity).
    pub client_id: Option<String>,
    /// Optional OAuth `client_secret` (used with `client_id` when the AS requires client auth).
    pub client_secret: Option<String>,
    /// Default scopes used when none are supplied to `request_jwt_bearer_token`.
    pub scopes: Vec<String>,
    /// Optional RFC 8707 `resource` override (defaults to `AuthorizationManager::resource_url()`).
    pub resource: Option<String>,
}

impl fmt::Debug for JwtBearerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtBearerConfig")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("scopes", &self.scopes)
            .field("resource", &self.resource)
            .finish()
    }
}

/// Request parameters for RFC 8693 OAuth 2.0 Token Exchange (including ID-JAG / EMA).
#[derive(Clone, PartialEq, Eq)]
pub struct TokenExchangeRequest {
    pub subject_token: String,
    pub subject_token_type: String,
    pub actor_token: Option<String>,
    pub actor_token_type: Option<String>,
    pub requested_token_type: Option<String>,
    pub resource: Option<String>,
    pub audience: Option<String>,
    pub scopes: Vec<String>,
}

impl TokenExchangeRequest {
    /// Construct a new RFC 8693 Token Exchange request with required subject token parameters.
    pub fn new(subject_token: impl Into<String>, subject_token_type: impl Into<String>) -> Self {
        Self {
            subject_token: subject_token.into(),
            subject_token_type: subject_token_type.into(),
            actor_token: None,
            actor_token_type: None,
            requested_token_type: None,
            resource: None,
            audience: None,
            scopes: Vec::new(),
        }
    }
}

impl fmt::Debug for TokenExchangeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenExchangeRequest")
            .field("subject_token", &"[REDACTED]")
            .field("subject_token_type", &self.subject_token_type)
            .field(
                "actor_token",
                &self.actor_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("actor_token_type", &self.actor_token_type)
            .field("requested_token_type", &self.requested_token_type)
            .field("resource", &self.resource)
            .field("audience", &self.audience)
            .field("scopes", &self.scopes)
            .finish()
    }
}

/// Response from an RFC 8693 OAuth 2.0 Token Exchange request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenExchangeResponse {
    pub access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_token_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
}

impl fmt::Debug for TokenExchangeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenExchangeResponse")
            .field("access_token", &"[REDACTED]")
            .field("issued_token_type", &self.issued_token_type)
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

#[cfg(feature = "oauth")]
fn is_blocked_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    let is_cgnat = a == 100 && (b & 0b1100_0000) == 64;
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || is_cgnat
}

#[cfg(feature = "oauth")]
fn is_blocked_ipv6(ip: std::net::Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    let is_ula = (first & 0xfe00) == 0xfc00;
    let is_link_local = (first & 0xffc0) == 0xfe80;
    let is_blocked_mapped_v4 = ip.to_ipv4_mapped().is_some_and(is_blocked_ipv4);
    let is_blocked_compat_v4 = ip.to_ipv4().is_some_and(is_blocked_ipv4);
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_ula
        || is_link_local
        || is_blocked_mapped_v4
        || is_blocked_compat_v4
}

/// Validate an OAuth endpoint URL against SSRF / private-address rules.
///
/// When `allow_private_addresses` is `false`, requires `https://`, forbids userinfo,
/// and rejects `localhost`, loopback (`127.0.0.0/8`, `::1`), RFC 1918 private ranges,
/// link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), and IPv6 ULA (`fc00::/7`).
#[cfg(feature = "oauth")]
pub(crate) fn validate_endpoint_url(
    raw_url: &str,
    allow_private_addresses: bool,
) -> Result<url::Url, AuthError> {
    let parsed = url::Url::parse(raw_url)
        .map_err(|e| AuthError::Configuration(format!("invalid URL '{raw_url}': {e}")))?;

    if allow_private_addresses {
        if !matches!(parsed.scheme(), "https" | "http") || parsed.host().is_none() {
            return Err(AuthError::Configuration(format!(
                "endpoint URL must be http or https with a host: {raw_url}"
            )));
        }
        return Ok(parsed);
    }

    if parsed.scheme() != "https" {
        return Err(AuthError::UntrustedEndpoint(format!(
            "non-HTTPS endpoint rejected by SSRF guard: {raw_url}"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AuthError::UntrustedEndpoint(format!(
            "endpoint URL with userinfo rejected by SSRF guard: {raw_url}"
        )));
    }

    match parsed.host() {
        None => Err(AuthError::UntrustedEndpoint(format!(
            "endpoint URL missing host: {raw_url}"
        ))),
        Some(url::Host::Ipv4(ip)) => {
            if is_blocked_ipv4(ip) {
                return Err(AuthError::UntrustedEndpoint(format!(
                    "private or reserved IPv4 address rejected by SSRF guard: {ip}"
                )));
            }
            Ok(parsed)
        }
        Some(url::Host::Ipv6(ip)) => {
            if is_blocked_ipv6(ip) {
                return Err(AuthError::UntrustedEndpoint(format!(
                    "private or reserved IPv6 address rejected by SSRF guard: {ip}"
                )));
            }
            Ok(parsed)
        }
        Some(url::Host::Domain(domain)) => {
            let host = domain.trim_end_matches('.');
            let lower = host.to_ascii_lowercase();
            if lower.is_empty()
                || lower == "localhost"
                || lower.ends_with(".localhost")
                || lower.ends_with(".local")
            {
                return Err(AuthError::UntrustedEndpoint(format!(
                    "localhost or local domain rejected by SSRF guard: {domain}"
                )));
            }
            if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                let blocked = match ip {
                    std::net::IpAddr::V4(v4) => is_blocked_ipv4(v4),
                    std::net::IpAddr::V6(v6) => is_blocked_ipv6(v6),
                };
                if blocked {
                    return Err(AuthError::UntrustedEndpoint(format!(
                        "private or reserved IP address rejected by SSRF guard: {ip}"
                    )));
                }
            }
            Ok(parsed)
        }
    }
}

pub(crate) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Validate a redirect URI per MCP 2025-11-25:
/// allows `https://` or loopback `http://` (`127.0.0.1`, `[::1]`, `localhost`).
pub fn validate_redirect_uri(redirect_uri: &str) -> Result<url::Url, AuthError> {
    let parsed =
        url::Url::parse(redirect_uri).map_err(|e| AuthError::InvalidRedirectUri(e.to_string()))?;
    if parsed.fragment().is_some() {
        return Err(AuthError::InvalidRedirectUri(
            "redirect_uri must not contain a fragment".into(),
        ));
    }
    match parsed.scheme() {
        "https" => {
            if parsed.host_str().is_none() {
                return Err(AuthError::InvalidRedirectUri(
                    "https redirect_uri must have a host".into(),
                ));
            }
            Ok(parsed)
        }
        "http" => {
            let is_loopback = matches!(
                parsed.host(),
                Some(url::Host::Ipv4(ip)) if ip.is_loopback()
            ) || matches!(
                parsed.host(),
                Some(url::Host::Ipv6(ip)) if ip.is_loopback()
            ) || parsed
                .host_str()
                .is_some_and(|h| h.eq_ignore_ascii_case("localhost"));
            if !is_loopback {
                return Err(AuthError::InvalidRedirectUri(
                    "http redirect_uri is only allowed for loopback hosts (127.0.0.1, [::1], localhost)".into(),
                ));
            }
            Ok(parsed)
        }
        other => Err(AuthError::InvalidRedirectUri(format!(
            "unsupported redirect_uri scheme: {other}"
        ))),
    }
}

/// Returns `true` if `client_id` is a valid HTTPS Client ID Metadata Document URL (with path).
#[cfg(feature = "oauth")]
fn is_cimd_url(client_id: &str) -> bool {
    let Ok(url) = url::Url::parse(client_id) else {
        return false;
    };
    url.scheme() == "https"
        && url.host_str().is_some()
        && !url.path().is_empty()
        && url.path() != "/"
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none()
}

#[cfg(feature = "oauth")]
mod manager {
    use super::*;
    use crate::{
        adapters::registered::{AuthChallenge, AuthContext, AuthProvider, BearerCredential},
        auth::{AuthErrorCode, challenge},
        transport::{Http, Request, Response, TransportError},
    };
    use oauth2::{
        AuthType, AuthUrl, AuthorizationCode, ClientId, ClientSecret, CsrfToken, PkceCodeChallenge,
        PkceCodeVerifier, RedirectUrl, RefreshToken, Scope, TokenResponse, TokenUrl,
        basic::BasicClient,
    };
    use std::{
        collections::BTreeMap,
        future::Future,
        pin::Pin,
        sync::atomic::{AtomicU64, Ordering},
    };
    use tokio::sync::RwLock;

    struct PendingAuth {
        pkce_verifier: PkceCodeVerifier,
        csrf_state: CsrfToken,
        redirect_uri: String,
    }

    #[derive(Default)]
    struct ManagerState {
        protected_resource_metadata: Option<ProtectedResourceMetadata>,
        authorization_metadata: Option<AuthorizationMetadata>,
        client_id: Option<String>,
        client_secret: Option<String>,
        token_endpoint_auth_method: Option<String>,
        client_credentials_config: Option<ClientCredentialsConfig>,
        jwt_bearer_config: Option<JwtBearerConfig>,
        pending_auth: Option<PendingAuth>,
    }

    #[derive(Deserialize)]
    struct RawTokenResponse {
        access_token: String,
        #[serde(default)]
        refresh_token: Option<String>,
        #[serde(default)]
        expires_in: Option<u64>,
        #[serde(default)]
        scope: Option<String>,
    }

    struct AttachedClientAuth {
        client_id: Option<String>,
        client_secret: Option<String>,
        basic_auth: Option<(String, String)>,
    }

    #[derive(Serialize)]
    struct ClientAssertionClaims<'a> {
        iss: &'a str,
        sub: &'a str,
        aud: &'a str,
        jti: String,
        iat: u64,
        exp: u64,
    }

    /// Async HTTP adapter bridging `oauth2` v5 to `reqwest` 0.13 without duplicate reqwest versions.
    #[derive(Clone)]
    struct ReqwestOAuthClient {
        client: reqwest::Client,
        refresh: bool,
    }

    async fn send_token_request(
        request: reqwest::RequestBuilder,
        refresh: bool,
    ) -> Result<oauth2::HttpResponse, AuthError> {
        let response = request
            .send()
            .await
            .map_err(|_| AuthError::Http("token request failed".into()))?;
        let status = response.status();
        if !status.is_success() {
            #[derive(Deserialize)]
            struct ErrorBody {
                error: String,
            }
            let retry_after = response
                .headers()
                .get(http::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            let error = response
                .json::<ErrorBody>()
                .await
                .ok()
                .map(|body| body.error);
            return Err(AuthError::TokenEndpoint {
                status: status.as_u16(),
                retry_after,
                error,
                refresh,
            });
        }
        let mut out = http::Response::new(Vec::new());
        *out.status_mut() = status;
        *out.headers_mut() = response.headers().clone();
        *out.body_mut() = response
            .bytes()
            .await
            .map_err(|_| AuthError::Http("token response read failed".into()))?
            .to_vec();
        Ok(out)
    }

    fn token_error(
        error: oauth2::RequestTokenError<AuthError, oauth2::basic::BasicErrorResponse>,
        invalid_response: fn(String) -> AuthError,
    ) -> AuthError {
        match error {
            oauth2::RequestTokenError::Request(error) => error,
            _ => invalid_response("invalid token response".into()),
        }
    }

    impl<'c> oauth2::AsyncHttpClient<'c> for ReqwestOAuthClient {
        type Error = AuthError;
        type Future =
            Pin<Box<dyn Future<Output = Result<oauth2::HttpResponse, Self::Error>> + Send + 'c>>;

        fn call(&'c self, request: oauth2::HttpRequest) -> Self::Future {
            let (parts, body) = request.into_parts();
            let request = self
                .client
                .request(parts.method, parts.uri.to_string())
                .headers(parts.headers)
                .body(body);
            Box::pin(send_token_request(request, self.refresh))
        }
    }

    /// A bounded refresh owned by the host's credential session, not a dispatch.
    /// Keep one owner per active grant. Dropping a wait cancels only that wait;
    /// dropping the owner requests cancellation of the exchange and publication.
    #[must_use = "retain the refresh owner until publication or shutdown"]
    pub struct RefreshTask {
        task: tokio::task::JoinHandle<()>,
        completion: tokio::sync::watch::Receiver<Option<Result<(), AuthError>>>,
    }

    impl Drop for RefreshTask {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl RefreshTask {
        /// Wait for publication, then reload the active grant from the host store.
        /// No token is cached here or returned to a late waiter after logout.
        pub async fn wait(&self) -> Result<(), AuthError> {
            let mut completion = self.completion.clone();
            let result = completion
                .wait_for(Option::is_some)
                .await
                .map_err(|_| AuthError::Http("refresh task stopped".into()))?;
            result.clone().ok_or(AuthError::NotAuthorized)?
        }
    }

    /// MCP-aligned OAuth 2.1 client manager, mirroring `rmcp::transport::auth::AuthorizationManager`.
    pub struct AuthorizationManager {
        server_url: url::Url,
        resource: String,
        allow_private_addresses: bool,
        http_client: reqwest::Client,
        credential_store: Arc<dyn CredentialStore>,
        state: RwLock<ManagerState>,
        preparations: AtomicU64,
    }

    impl AuthorizationManager {
        /// Create a new `AuthorizationManager` targeting `server_url` with default SSRF protection.
        ///
        /// Rejects non-HTTPS URLs and private, loopback, link-local, or cloud-metadata hosts
        /// (`localhost`, `127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
        /// `169.254.0.0/16`, `fe80::/10`, `fc00::/7`) on `server_url` and on discovered metadata,
        /// registration, and token endpoints.
        ///
        /// Use [`AuthorizationManager::new_allowing_private_addresses`] for local development,
        /// tests, or trusted intranet deployments.
        pub fn new(server_url: impl AsRef<str>) -> Result<Self, AuthError> {
            Self::build(server_url, false)
        }

        /// Create a new `AuthorizationManager` targeting `server_url` that allows `http://`
        /// and private/loopback addresses (for local development, tests, or trusted intranets).
        pub fn new_allowing_private_addresses(
            server_url: impl AsRef<str>,
        ) -> Result<Self, AuthError> {
            Self::build(server_url, true)
        }

        fn build(
            server_url: impl AsRef<str>,
            allow_private_addresses: bool,
        ) -> Result<Self, AuthError> {
            let raw = server_url.as_ref();
            let mut parsed = validate_endpoint_url(raw, allow_private_addresses)?;
            // Discovery needs a parsed URL. RFC 8707 audiences may be compared
            // literally, including the absence of a trailing slash or default port.
            let resource = raw.split_once('#').map_or(raw, |(uri, _)| uri);
            if resource
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            {
                return Err(AuthError::Configuration("invalid resource URI".into()));
            }
            parsed.set_fragment(None);
            let http_client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| AuthError::Http(e.to_string()))?;
            Ok(Self {
                server_url: parsed,
                resource: resource.to_owned(),
                allow_private_addresses,
                http_client,
                credential_store: Arc::new(InMemoryCredentialStore::new()),
                state: RwLock::new(ManagerState::default()),
                preparations: AtomicU64::new(0),
            })
        }

        /// Returns `true` if this manager allows `http://` and private/loopback addresses.
        pub fn allows_private_addresses(&self) -> bool {
            self.allow_private_addresses
        }

        /// Override the default RFC 8707 `resource` without changing the discovery server.
        ///
        /// The indicator must be an absolute URI without a fragment. It is sent verbatim
        /// (including case and percent escapes) and is never used as a network endpoint.
        pub fn with_resource_indicator(mut self, resource: &str) -> Result<Self, AuthError> {
            if !matches!(fluent_uri::Uri::parse(resource), Ok(uri) if uri.fragment().is_none()) {
                return Err(AuthError::Configuration("invalid resource URI".into()));
            }
            self.resource = resource.to_owned();
            Ok(self)
        }

        /// Configure a custom [`CredentialStore`].
        pub fn with_credential_store(mut self, store: Arc<dyn CredentialStore>) -> Self {
            self.credential_store = store;
            self
        }

        /// Configure a custom `reqwest::Client`.
        pub fn with_http_client(mut self, client: reqwest::Client) -> Self {
            self.http_client = client;
            self
        }

        /// Configure client credentials (`ClientSecret` or RFC 7523 `PrivateKeyJwt`),
        /// mirroring `rmcp::transport::auth::AuthorizationManager`.
        pub fn with_client_credentials_config(mut self, config: ClientCredentialsConfig) -> Self {
            let state = self.state.get_mut();
            match &config {
                ClientCredentialsConfig::ClientSecret {
                    client_id,
                    client_secret,
                    ..
                } => {
                    state.client_id = Some(client_id.clone());
                    state.client_secret = Some(client_secret.clone());
                }
                ClientCredentialsConfig::PrivateKeyJwt { client_id, .. } => {
                    state.client_id = Some(client_id.clone());
                    state.client_secret = None;
                    state.token_endpoint_auth_method = Some("private_key_jwt".into());
                }
            }
            state.client_credentials_config = Some(config);
            self
        }

        /// Pre-configure static client credentials (skips DCR).
        ///
        /// Convenience wrapper over [`AuthorizationManager::with_client_credentials_config`]
        /// when `client_secret` is `Some`.
        pub fn with_client_credentials(
            mut self,
            client_id: impl Into<String>,
            client_secret: Option<String>,
        ) -> Self {
            let client_id = client_id.into();
            if let Some(secret) = client_secret {
                self.with_client_credentials_config(ClientCredentialsConfig::ClientSecret {
                    client_id,
                    client_secret: secret,
                    scopes: Vec::new(),
                    resource: None,
                })
            } else {
                let state = self.state.get_mut();
                state.client_id = Some(client_id);
                state.client_secret = None;
                state.client_credentials_config = None;
                self
            }
        }

        /// Configure defaults and optional client credentials for RFC 7523 `jwt-bearer` grants.
        pub fn with_jwt_bearer_config(mut self, config: JwtBearerConfig) -> Self {
            self.state.get_mut().jwt_bearer_config = Some(config);
            self
        }

        /// Target resource server URL.
        pub fn server_url(&self) -> &url::Url {
            &self.server_url
        }

        /// Original RFC 8707 resource indicator, excluding any fragment.
        pub fn resource_url(&self) -> String {
            self.resource.clone()
        }

        /// Returns cached protected resource metadata, if discovered.
        pub async fn protected_resource_metadata(&self) -> Option<ProtectedResourceMetadata> {
            self.state.read().await.protected_resource_metadata.clone()
        }

        /// Returns cached authorization server metadata, if discovered.
        pub async fn authorization_metadata(&self) -> Option<AuthorizationMetadata> {
            self.state.read().await.authorization_metadata.clone()
        }

        /// Discover RFC 9728 Protected Resource Metadata.
        ///
        /// If `resource_metadata_url` is provided (for example, from a 401 `WWW-Authenticate`
        /// header's `resource_metadata` parameter), it is fetched directly. Otherwise, tries the
        /// path-specific well-known URL first, then falls back to the origin root.
        pub async fn discover_protected_resource_metadata(
            &self,
            resource_metadata_url: Option<&str>,
        ) -> Result<ProtectedResourceMetadata, AuthError> {
            let candidates = if let Some(explicit) = resource_metadata_url {
                vec![explicit.to_owned()]
            } else {
                let origin = self.server_url.origin().ascii_serialization();
                let path = self.server_url.path();
                let mut urls = Vec::new();
                if !path.is_empty() && path != "/" {
                    urls.push(format!(
                        "{origin}/.well-known/oauth-protected-resource{path}"
                    ));
                }
                urls.push(format!("{origin}/.well-known/oauth-protected-resource"));
                urls
            };

            let mut last_err = None;
            for url in candidates {
                match self.fetch_json::<ProtectedResourceMetadata>(&url).await {
                    Ok(metadata) => {
                        if metadata.resource.is_empty() {
                            last_err = Some(AuthError::InvalidMetadata(
                                "protected resource metadata missing resource".into(),
                            ));
                            continue;
                        }
                        self.state.write().await.protected_resource_metadata =
                            Some(metadata.clone());
                        return Ok(metadata);
                    }
                    Err(err @ AuthError::UntrustedEndpoint(_)) => return Err(err),
                    Err(err) => last_err = Some(err),
                }
            }

            Err(last_err.unwrap_or_else(|| {
                AuthError::DiscoveryFailed("failed to discover protected resource metadata".into())
            }))
        }

        /// Discover Authorization Server metadata using RFC 8414 with OIDC Discovery fallback.
        ///
        /// When `issuer` is `None`, uses the first `authorization_servers` entry from cached
        /// protected resource metadata, or falls back to the origin of `server_url`.
        pub async fn discover_metadata(
            &self,
            issuer: Option<&str>,
        ) -> Result<AuthorizationMetadata, AuthError> {
            let issuer_str = match issuer {
                Some(iss) => iss.to_owned(),
                None => {
                    let state = self.state.read().await;
                    if let Some(first) = state
                        .protected_resource_metadata
                        .as_ref()
                        .and_then(|prm| prm.authorization_servers.first())
                    {
                        first.clone()
                    } else {
                        self.server_url.origin().ascii_serialization()
                    }
                }
            };

            let issuer_url = self.validate_endpoint(&issuer_str)?;
            let origin = issuer_url.origin().ascii_serialization();
            let path = issuer_url.path().trim_end_matches('/');

            let candidates = if path.is_empty() {
                vec![
                    format!("{origin}/.well-known/oauth-authorization-server"),
                    format!("{origin}/.well-known/openid-configuration"),
                ]
            } else {
                vec![
                    format!("{origin}/.well-known/oauth-authorization-server{path}"),
                    format!("{origin}/.well-known/openid-configuration{path}"),
                    format!("{origin}{path}/.well-known/openid-configuration"),
                ]
            };

            let mut last_err = None;
            for url in candidates {
                match self.fetch_json::<AuthorizationMetadata>(&url).await {
                    Ok(metadata) => {
                        if metadata.issuer.trim_end_matches('/') != issuer_str.trim_end_matches('/')
                        {
                            return Err(AuthError::InvalidMetadata(format!(
                                "issuer mismatch: expected {issuer_str}, got {}",
                                metadata.issuer
                            )));
                        }
                        self.validate_endpoint(&metadata.token_endpoint)?;
                        if let Some(reg) = &metadata.registration_endpoint {
                            self.validate_endpoint(reg)?;
                        }
                        if let Some(authz) = &metadata.authorization_endpoint {
                            self.validate_endpoint(authz)?;
                        }
                        if let Some(jwks) = &metadata.jwks_uri {
                            self.validate_endpoint(jwks)?;
                        }
                        self.state.write().await.authorization_metadata = Some(metadata.clone());
                        return Ok(metadata);
                    }
                    Err(err @ AuthError::UntrustedEndpoint(_)) => return Err(err),
                    Err(err) => last_err = Some(err),
                }
            }

            Err(last_err.unwrap_or_else(|| {
                AuthError::DiscoveryFailed(format!(
                    "failed to discover authorization metadata for {issuer_str}"
                ))
            }))
        }

        /// Register or configure an OAuth client following MCP 2025-11-25 precedence:
        /// 1. Pre-registered client (`client_id` provided, non-CIMD or with secret)
        /// 2. CIMD (Client ID Metadata Document: HTTPS URL `client_id` when AS advertises
        ///    `client_id_metadata_document_supported: true`)
        /// 3. Dynamic Client Registration (RFC 7591 POST to `registration_endpoint`)
        pub async fn register_client(
            &self,
            client_metadata: ClientMetadata,
        ) -> Result<ClientRegistrationResponse, AuthError> {
            let as_metadata = self.state.read().await.authorization_metadata.clone();

            let response = if let Some(client_id) = client_metadata.client_id.clone() {
                let cimd_supported = as_metadata
                    .as_ref()
                    .and_then(|m| m.client_id_metadata_document_supported)
                    .unwrap_or(false);
                // A configured secret identifies a pre-registered client, even
                // when its opaque ID happens to be a valid metadata URL.
                let cimd = client_metadata.client_secret.is_none()
                    && cimd_supported
                    && is_cimd_url(&client_id);
                ClientRegistrationResponse {
                    client_id,
                    client_secret: client_metadata.client_secret.clone(),
                    client_id_issued_at: None,
                    client_secret_expires_at: None,
                    redirect_uris: (!client_metadata.redirect_uris.is_empty())
                        .then_some(client_metadata.redirect_uris.clone()),
                    token_endpoint_auth_method: if cimd {
                        Some("none".into())
                    } else {
                        client_metadata.token_endpoint_auth_method.clone()
                    },
                    grant_types: client_metadata.grant_types.clone(),
                    response_types: client_metadata.response_types.clone(),
                    client_name: client_metadata.client_name.clone(),
                }
            } else {
                // RFC 7591 Dynamic Client Registration.
                let registration_endpoint = as_metadata
                    .as_ref()
                    .and_then(|m| m.registration_endpoint.as_deref())
                    .ok_or_else(|| {
                        AuthError::RegistrationFailed(
                            "authorization server does not advertise a registration_endpoint"
                                .into(),
                        )
                    })?;
                self.validate_endpoint(registration_endpoint)?;

                let resp = self
                    .http_client
                    .post(registration_endpoint)
                    .json(&client_metadata)
                    .send()
                    .await
                    .map_err(|e| AuthError::RegistrationFailed(e.to_string()))?;

                if !resp.status().is_success() {
                    return Err(AuthError::RegistrationFailed(format!(
                        "registration endpoint returned HTTP {}",
                        resp.status().as_u16()
                    )));
                }

                resp.json::<ClientRegistrationResponse>()
                    .await
                    .map_err(|e| AuthError::RegistrationFailed(e.to_string()))?
            };

            let issuer = as_metadata.as_ref().map(|m| m.issuer.clone());
            {
                let mut state = self.state.write().await;
                state.client_id = Some(response.client_id.clone());
                state.client_secret = response.client_secret.clone();
                state.token_endpoint_auth_method = response
                    .token_endpoint_auth_method
                    .clone()
                    .or(client_metadata.token_endpoint_auth_method);
            }

            let existing = self.credential_store.load().await?.unwrap_or_default();
            self.credential_store
                .save(StoredCredentials {
                    client_id: response.client_id.clone(),
                    client_secret: response.client_secret.clone(),
                    issuer: issuer.or(existing.issuer),
                    resource: Some(self.resource_url()),
                    ..existing
                })
                .await?;

            Ok(response)
        }

        /// Generate an authorization URL with PKCE S256 and RFC 8707 `resource` indicator.
        ///
        /// Allows `https://` and loopback `http://` (`127.0.0.1`, `[::1]`, `localhost`)
        /// redirect URIs per MCP 2025-11-25.
        pub async fn get_authorization_url(
            &self,
            scopes: &[&str],
            redirect_uri: &str,
        ) -> Result<AuthorizationUrl, AuthError> {
            let validated_redirect = validate_redirect_uri(redirect_uri)?;
            let (client_id, client_secret, auth_endpoint, token_endpoint) = {
                let state = self.state.read().await;
                let meta = state.authorization_metadata.as_ref().ok_or_else(|| {
                    AuthError::Configuration("authorization metadata not discovered".into())
                })?;
                if let Some(methods) = &meta.code_challenge_methods_supported
                    && !methods.iter().any(|method| method == "S256")
                {
                    return Err(AuthError::InvalidMetadata(
                        "authorization server does not support PKCE S256".into(),
                    ));
                }
                let auth_endpoint = meta.authorization_endpoint.clone().ok_or_else(|| {
                    AuthError::InvalidMetadata("missing authorization_endpoint".into())
                })?;
                let client_id = state.client_id.clone().ok_or_else(|| {
                    AuthError::Configuration("client_id not configured or registered".into())
                })?;
                (
                    client_id,
                    state.client_secret.clone(),
                    auth_endpoint,
                    meta.token_endpoint.clone(),
                )
            };

            let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
            let mut client = BasicClient::new(ClientId::new(client_id))
                .set_auth_uri(
                    AuthUrl::new(auth_endpoint)
                        .map_err(|e| AuthError::InvalidMetadata(e.to_string()))?,
                )
                .set_token_uri(
                    TokenUrl::new(token_endpoint)
                        .map_err(|e| AuthError::InvalidMetadata(e.to_string()))?,
                )
                .set_redirect_uri(
                    RedirectUrl::new(validated_redirect.to_string())
                        .map_err(|e| AuthError::InvalidRedirectUri(e.to_string()))?,
                );
            if let Some(secret) = client_secret {
                client = client.set_client_secret(ClientSecret::new(secret));
            }

            let mut request = client
                .authorize_url(CsrfToken::new_random)
                .set_pkce_challenge(pkce_challenge)
                .add_extra_param("resource", self.resource_url());
            for scope in scopes {
                request = request.add_scope(Scope::new((*scope).to_owned()));
            }
            let (url, csrf_state) = request.url();
            let state_secret = csrf_state.secret().clone();

            self.state.write().await.pending_auth = Some(PendingAuth {
                pkce_verifier,
                csrf_state,
                redirect_uri: validated_redirect.to_string(),
            });

            Ok(AuthorizationUrl {
                url: url.to_string(),
                state: state_secret,
            })
        }

        /// Exchange an authorization `code` for tokens, verifying `state` and PKCE verifier.
        pub async fn exchange_code_for_token(
            &self,
            code: &str,
            state: &str,
        ) -> Result<StoredCredentials, AuthError> {
            let (pending, client_id, client_secret, token_endpoint, issuer, auth_method) = {
                let mut guard = self.state.write().await;
                let pending = guard
                    .pending_auth
                    .as_ref()
                    .ok_or(AuthError::MissingPkceVerifier)?;
                if pending.csrf_state.secret() != state {
                    return Err(AuthError::InvalidState);
                }
                let pending = guard.pending_auth.take().expect("checked");
                let meta = guard.authorization_metadata.as_ref().ok_or_else(|| {
                    AuthError::Configuration("authorization metadata not discovered".into())
                })?;
                let client_id = guard
                    .client_id
                    .clone()
                    .ok_or_else(|| AuthError::Configuration("client_id not configured".into()))?;
                (
                    pending,
                    client_id,
                    guard.client_secret.clone(),
                    meta.token_endpoint.clone(),
                    meta.issuer.clone(),
                    guard.token_endpoint_auth_method.clone(),
                )
            };

            self.validate_endpoint(&token_endpoint)?;
            let client = self.build_oauth_client(
                &client_id,
                client_secret.as_deref(),
                &token_endpoint,
                Some(&pending.redirect_uri),
                auth_method.as_deref(),
            )?;

            let http = ReqwestOAuthClient {
                client: self.http_client.clone(),
                refresh: false,
            };
            let token_response = client
                .exchange_code(AuthorizationCode::new(code.to_owned()))
                .set_pkce_verifier(pending.pkce_verifier)
                .add_extra_param("resource", self.resource_url())
                .request_async(&http)
                .await
                .map_err(|e| token_error(e, AuthError::TokenExchangeFailed))?;

            let creds = self.credentials_from_response(
                client_id,
                client_secret,
                Some(issuer),
                None,
                &token_response,
            );
            self.credential_store.save(creds.clone()).await?;
            self.preparations.fetch_add(1, Ordering::Relaxed);
            Ok(creds)
        }

        /// Refresh the stored access token using the stored `refresh_token`.
        pub async fn refresh_token(&self) -> Result<StoredCredentials, AuthError> {
            let stored = self
                .credential_store
                .load()
                .await?
                .ok_or(AuthError::NotAuthorized)?;
            let creds = self.exchange_refresh(stored).await?;
            self.credential_store.save(creds.clone()).await?;
            Ok(creds)
        }

        /// Start a host-owned refresh of an already leased grant on the current
        /// Tokio runtime. Unlike `refresh_token`, this does not write to the
        /// manager's store. `publish` must own the lease and atomically reject
        /// replacement after logout or a newer login. Async stores must check
        /// the deadline at commit as well. Retain the task in the host session,
        /// outside individual delivery futures.
        ///
        /// The deadline covers exchange and publication. Shutdown or expiry
        /// after the server rotates a token can still require a new sign-in.
        pub fn start_refresh<F, Fut>(
            self: &Arc<Self>,
            stored: StoredCredentials,
            deadline: tokio::time::Instant,
            publish: F,
        ) -> RefreshTask
        where
            F: FnOnce(StoredCredentials) -> Fut + Send + 'static,
            Fut: Future<Output = Result<(), AuthError>> + Send + 'static,
        {
            let manager = Arc::clone(self);
            let (sender, completion) = tokio::sync::watch::channel(None);
            let task = tokio::spawn(async move {
                let expired = || AuthError::Http("refresh deadline expired".into());
                let refresh = async {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(expired());
                    }
                    let replacement = manager.exchange_refresh(stored).await?;
                    if tokio::time::Instant::now() >= deadline {
                        return Err(expired());
                    }
                    publish(replacement).await
                };
                let result = tokio::time::timeout_at(deadline, refresh)
                    .await
                    .unwrap_or_else(|_| Err(expired()));
                let _ = sender.send(Some(result));
            });
            RefreshTask { task, completion }
        }

        async fn exchange_refresh(
            &self,
            stored: StoredCredentials,
        ) -> Result<StoredCredentials, AuthError> {
            let refresh_token_value = stored
                .refresh_token
                .clone()
                .ok_or(AuthError::NoRefreshToken)?;

            let (client_id, client_secret, token_endpoint, issuer, auth_method) = {
                let state = self.state.read().await;
                let meta = state.authorization_metadata.as_ref().ok_or_else(|| {
                    AuthError::Configuration("authorization metadata not discovered".into())
                })?;
                if stored
                    .issuer
                    .as_ref()
                    .is_some_and(|issuer| issuer != &meta.issuer)
                    || stored
                        .resource
                        .as_ref()
                        .is_some_and(|resource| resource != &self.resource)
                {
                    return Err(AuthError::NotAuthorized);
                }
                if !stored.client_id.is_empty()
                    && state
                        .client_id
                        .as_ref()
                        .is_some_and(|id| id != &stored.client_id)
                {
                    return Err(AuthError::NotAuthorized);
                }
                let client_id = if !stored.client_id.is_empty() {
                    stored.client_id.clone()
                } else {
                    state.client_id.clone().ok_or_else(|| {
                        AuthError::Configuration("client_id not configured".into())
                    })?
                };
                let client_secret = stored
                    .client_secret
                    .clone()
                    .or_else(|| state.client_secret.clone());
                (
                    client_id,
                    client_secret,
                    meta.token_endpoint.clone(),
                    meta.issuer.clone(),
                    state.token_endpoint_auth_method.clone(),
                )
            };

            self.validate_endpoint(&token_endpoint)?;
            let client = self.build_oauth_client(
                &client_id,
                client_secret.as_deref(),
                &token_endpoint,
                None,
                auth_method.as_deref(),
            )?;

            let http = ReqwestOAuthClient {
                client: self.http_client.clone(),
                refresh: true,
            };
            let token_response = client
                .exchange_refresh_token(&RefreshToken::new(refresh_token_value.clone()))
                .add_extra_param("resource", self.resource_url())
                .request_async(&http)
                .await
                .map_err(|e| token_error(e, AuthError::TokenRefreshFailed))?;

            let creds = self.credentials_from_response(
                client_id,
                client_secret,
                Some(issuer),
                Some(refresh_token_value),
                &token_response,
            );
            Ok(creds)
        }

        /// Request a token via the OAuth 2.0 `client_credentials` grant.
        ///
        /// Supports both `ClientCredentialsConfig::ClientSecret` and RFC 7523
        /// `ClientCredentialsConfig::PrivateKeyJwt`.
        pub async fn request_client_credentials_token(
            &self,
            scopes: &[&str],
        ) -> Result<StoredCredentials, AuthError> {
            let (config, client_id, client_secret, token_endpoint, issuer, auth_method) = {
                let state = self.state.read().await;
                let meta = state.authorization_metadata.as_ref().ok_or_else(|| {
                    AuthError::Configuration("authorization metadata not discovered".into())
                })?;
                let config = state.client_credentials_config.clone();
                let client_id = config
                    .as_ref()
                    .map(|c| c.client_id().to_owned())
                    .or_else(|| state.client_id.clone())
                    .ok_or_else(|| AuthError::Configuration("client_id not configured".into()))?;
                (
                    config,
                    client_id,
                    state.client_secret.clone(),
                    meta.token_endpoint.clone(),
                    meta.issuer.clone(),
                    state.token_endpoint_auth_method.clone(),
                )
            };

            self.validate_endpoint(&token_endpoint)?;

            if let Some(ClientCredentialsConfig::PrivateKeyJwt {
                client_id,
                signing_key,
                signing_algorithm,
                key_id,
                token_endpoint_audience,
                scopes: default_scopes,
                resource,
            }) = config
            {
                let audience = token_endpoint_audience
                    .as_deref()
                    .unwrap_or(&token_endpoint);
                let assertion = Self::sign_client_assertion(
                    &client_id,
                    &signing_key,
                    signing_algorithm,
                    key_id.as_deref(),
                    audience,
                )?;

                let effective_resource = resource.unwrap_or_else(|| self.resource_url());
                let effective_scopes = Self::resolve_scopes(scopes, &default_scopes);
                let mut params: Vec<(String, String)> = vec![
                    ("grant_type".into(), "client_credentials".into()),
                    (
                        "client_assertion_type".into(),
                        CLIENT_ASSERTION_TYPE_JWT_BEARER.into(),
                    ),
                    ("client_assertion".into(), assertion),
                    ("resource".into(), effective_resource.clone()),
                ];
                if let Some(scope_str) = effective_scopes {
                    params.push(("scope".into(), scope_str));
                }

                let raw: RawTokenResponse =
                    self.post_token_form(&token_endpoint, &params, None).await?;
                let creds = self.credentials_from_raw(
                    client_id,
                    None,
                    Some(issuer),
                    Some(effective_resource),
                    raw,
                );
                self.credential_store.save(creds.clone()).await?;
                self.preparations.fetch_add(1, Ordering::Relaxed);
                return Ok(creds);
            }

            let (effective_secret, default_scopes, resource_override) = match config {
                Some(ClientCredentialsConfig::ClientSecret {
                    client_secret,
                    scopes,
                    resource,
                    ..
                }) => (Some(client_secret), scopes, resource),
                _ => (client_secret, Vec::new(), None),
            };
            let effective_resource = resource_override.unwrap_or_else(|| self.resource_url());

            let client = self.build_oauth_client(
                &client_id,
                effective_secret.as_deref(),
                &token_endpoint,
                None,
                auth_method.as_deref(),
            )?;

            let mut request = client
                .exchange_client_credentials()
                .add_extra_param("resource", effective_resource.clone());
            if scopes.is_empty() {
                for scope in &default_scopes {
                    request = request.add_scope(Scope::new(scope.clone()));
                }
            } else {
                for scope in scopes {
                    request = request.add_scope(Scope::new((*scope).to_owned()));
                }
            }

            let http = ReqwestOAuthClient {
                client: self.http_client.clone(),
                refresh: false,
            };
            let token_response = request
                .request_async(&http)
                .await
                .map_err(|e| token_error(e, AuthError::TokenExchangeFailed))?;

            let mut creds = self.credentials_from_response(
                client_id,
                effective_secret,
                Some(issuer),
                None,
                &token_response,
            );
            creds.resource = Some(effective_resource);
            self.credential_store.save(creds.clone()).await?;
            self.preparations.fetch_add(1, Ordering::Relaxed);
            Ok(creds)
        }

        /// Request a token via the RFC 7523 `jwt-bearer` grant
        /// (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`).
        ///
        /// Supports clientless workload identity (no client credentials configured) as well
        /// as optional client authentication via [`JwtBearerConfig`], static client credentials,
        /// or `ClientCredentialsConfig::PrivateKeyJwt`.
        pub async fn request_jwt_bearer_token(
            &self,
            assertion: &str,
            scopes: &[&str],
        ) -> Result<StoredCredentials, AuthError> {
            if assertion.trim().is_empty() {
                return Err(AuthError::Configuration(
                    "jwt-bearer assertion must not be empty".into(),
                ));
            }

            let (token_endpoint, issuer, jwt_cfg, cc_cfg, client_id, client_secret, auth_method) = {
                let state = self.state.read().await;
                let meta = state.authorization_metadata.as_ref().ok_or_else(|| {
                    AuthError::Configuration("authorization metadata not discovered".into())
                })?;
                (
                    meta.token_endpoint.clone(),
                    meta.issuer.clone(),
                    state.jwt_bearer_config.clone(),
                    state.client_credentials_config.clone(),
                    state.client_id.clone(),
                    state.client_secret.clone(),
                    state.token_endpoint_auth_method.clone(),
                )
            };

            self.validate_endpoint(&token_endpoint)?;

            let effective_resource = jwt_cfg
                .as_ref()
                .and_then(|c| c.resource.clone())
                .unwrap_or_else(|| self.resource_url());
            let default_scopes = jwt_cfg.as_ref().map(|c| c.scopes.as_slice()).unwrap_or(&[]);
            let effective_scopes = Self::resolve_scopes(scopes, default_scopes);

            let mut params: Vec<(String, String)> = vec![
                ("grant_type".into(), GRANT_TYPE_JWT_BEARER.into()),
                ("assertion".into(), assertion.to_owned()),
                ("resource".into(), effective_resource.clone()),
            ];
            if let Some(scope_str) = effective_scopes {
                params.push(("scope".into(), scope_str));
            }

            let attached = Self::attach_optional_client_auth(
                &token_endpoint,
                jwt_cfg.as_ref(),
                cc_cfg.as_ref(),
                client_id.as_deref(),
                client_secret.as_deref(),
                auth_method.as_deref(),
                &mut params,
            )?;

            let raw: RawTokenResponse = self
                .post_token_form(&token_endpoint, &params, attached.basic_auth.as_ref())
                .await?;
            let creds = self.credentials_from_raw(
                attached.client_id.unwrap_or_default(),
                attached.client_secret,
                Some(issuer),
                Some(effective_resource),
                raw,
            );
            self.credential_store.save(creds.clone()).await?;
            self.preparations.fetch_add(1, Ordering::Relaxed);
            Ok(creds)
        }

        /// Exchange a subject token via RFC 8693 OAuth 2.0 Token Exchange
        /// (`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`), including
        /// Enterprise-Managed Authorization / ID-JAG flows.
        pub async fn exchange_token(
            &self,
            request: TokenExchangeRequest,
        ) -> Result<TokenExchangeResponse, AuthError> {
            if request.subject_token.trim().is_empty() {
                return Err(AuthError::Configuration(
                    "token exchange subject_token must not be empty".into(),
                ));
            }
            if request.subject_token_type.trim().is_empty() {
                return Err(AuthError::Configuration(
                    "token exchange subject_token_type must not be empty".into(),
                ));
            }
            match (&request.actor_token, &request.actor_token_type) {
                (Some(_), None) => {
                    return Err(AuthError::Configuration(
                        "actor_token_type is required when actor_token is provided".into(),
                    ));
                }
                (None, Some(_)) => {
                    return Err(AuthError::Configuration(
                        "actor_token_type must not be set without actor_token".into(),
                    ));
                }
                _ => {}
            }

            let (token_endpoint, cc_cfg, client_id, client_secret, auth_method) = {
                let state = self.state.read().await;
                let meta = state.authorization_metadata.as_ref().ok_or_else(|| {
                    AuthError::Configuration("authorization metadata not discovered".into())
                })?;
                (
                    meta.token_endpoint.clone(),
                    state.client_credentials_config.clone(),
                    state.client_id.clone(),
                    state.client_secret.clone(),
                    state.token_endpoint_auth_method.clone(),
                )
            };

            self.validate_endpoint(&token_endpoint)?;

            let mut params: Vec<(String, String)> = vec![
                ("grant_type".into(), GRANT_TYPE_TOKEN_EXCHANGE.into()),
                ("subject_token".into(), request.subject_token),
                ("subject_token_type".into(), request.subject_token_type),
            ];
            if let (Some(actor_token), Some(actor_token_type)) =
                (request.actor_token, request.actor_token_type)
            {
                params.push(("actor_token".into(), actor_token));
                params.push(("actor_token_type".into(), actor_token_type));
            }
            if let Some(requested_token_type) = request.requested_token_type {
                params.push(("requested_token_type".into(), requested_token_type));
            }
            if let Some(resource) = request.resource {
                params.push(("resource".into(), resource));
            } else if request.audience.is_none() {
                params.push(("resource".into(), self.resource_url()));
            }
            if let Some(audience) = request.audience {
                params.push(("audience".into(), audience));
            }
            if !request.scopes.is_empty() {
                params.push(("scope".into(), request.scopes.join(" ")));
            }

            let attached = Self::attach_optional_client_auth(
                &token_endpoint,
                None,
                cc_cfg.as_ref(),
                client_id.as_deref(),
                client_secret.as_deref(),
                auth_method.as_deref(),
                &mut params,
            )?;

            self.post_token_form(&token_endpoint, &params, attached.basic_auth.as_ref())
                .await
        }

        /// Return a valid access token from the credential store, refreshing automatically
        /// when expired and a refresh token is present.
        pub async fn get_access_token(&self) -> Result<String, AuthError> {
            let stored = self
                .credential_store
                .load()
                .await?
                .ok_or(AuthError::NotAuthorized)?;
            if stored.has_valid_token()
                && let Some(token) = stored.access_token
            {
                return Ok(token);
            }
            if stored.refresh_token.is_some() {
                let refreshed = self.refresh_token().await?;
                if let Some(token) = refreshed.access_token {
                    return Ok(token);
                }
            }
            Err(AuthError::NotAuthorized)
        }

        /// Parse a 401 `WWW-Authenticate` header and discover protected resource + authorization
        /// server metadata.
        pub async fn handle_unauthorized(
            &self,
            www_authenticate: Option<&str>,
        ) -> Result<ProtectedResourceMetadata, AuthError> {
            let resource_metadata_url = www_authenticate
                .and_then(|header| challenge::parse(header).ok())
                .and_then(|c| c.resource_metadata);
            let prm = self
                .discover_protected_resource_metadata(resource_metadata_url.as_deref())
                .await?;
            let issuer = prm.authorization_servers.first().map(String::as_str);
            self.discover_metadata(issuer).await?;
            Ok(prm)
        }

        /// Parse required scopes from a 403 `WWW-Authenticate: Bearer error="insufficient_scope"` header.
        pub fn parse_insufficient_scope(www_authenticate: &str) -> Option<Vec<String>> {
            let parsed = challenge::parse(www_authenticate).ok()?;
            if parsed.bearer && parsed.insufficient_scope {
                Some(parsed.scopes)
            } else {
                None
            }
        }

        fn validate_endpoint(&self, raw_url: &str) -> Result<url::Url, AuthError> {
            validate_endpoint_url(raw_url, self.allow_private_addresses)
        }

        fn resolve_scopes(explicit: &[&str], defaults: &[String]) -> Option<String> {
            if !explicit.is_empty() {
                Some(explicit.join(" "))
            } else if !defaults.is_empty() {
                Some(defaults.join(" "))
            } else {
                None
            }
        }

        fn sign_client_assertion(
            client_id: &str,
            signing_key: &[u8],
            algorithm: JwtSigningAlgorithm,
            key_id: Option<&str>,
            audience: &str,
        ) -> Result<String, AuthError> {
            let is_pem = signing_key
                .iter()
                .position(|b| !b.is_ascii_whitespace())
                .is_some_and(|i| signing_key[i..].starts_with(b"-----"));
            let encoding_key = if algorithm.is_ec() {
                if is_pem {
                    jsonwebtoken::EncodingKey::from_ec_pem(signing_key).map_err(|e| {
                        AuthError::Configuration(format!("invalid EC PEM signing key: {e}"))
                    })?
                } else {
                    jsonwebtoken::EncodingKey::from_ec_der(signing_key)
                }
            } else if is_pem {
                jsonwebtoken::EncodingKey::from_rsa_pem(signing_key).map_err(|e| {
                    AuthError::Configuration(format!("invalid RSA PEM signing key: {e}"))
                })?
            } else {
                jsonwebtoken::EncodingKey::from_rsa_der(signing_key)
            };

            let mut header = jsonwebtoken::Header::new(algorithm.to_jsonwebtoken());
            header.typ = Some("JWT".into());
            header.kid = key_id.map(str::to_owned);

            let now = now_unix_secs();
            let claims = ClientAssertionClaims {
                iss: client_id,
                sub: client_id,
                aud: audience,
                jti: CsrfToken::new_random().secret().clone(),
                iat: now,
                exp: now.saturating_add(300),
            };

            jsonwebtoken::encode(&header, &claims, &encoding_key).map_err(|e| {
                AuthError::TokenExchangeFailed(format!("failed to sign client assertion: {e}"))
            })
        }

        fn attach_optional_client_auth(
            token_endpoint: &str,
            jwt_cfg: Option<&JwtBearerConfig>,
            cc_cfg: Option<&ClientCredentialsConfig>,
            state_client_id: Option<&str>,
            state_client_secret: Option<&str>,
            auth_method: Option<&str>,
            params: &mut Vec<(String, String)>,
        ) -> Result<AttachedClientAuth, AuthError> {
            // 1. Explicit JwtBearerConfig client credentials take precedence.
            if let Some(cfg) = jwt_cfg
                && let Some(cid) = cfg.client_id.as_deref()
            {
                return Ok(Self::apply_secret_or_public_auth(
                    cid,
                    cfg.client_secret.as_deref(),
                    auth_method,
                    params,
                ));
            }

            // 2. Configured PrivateKeyJwt client assertion.
            if let Some(ClientCredentialsConfig::PrivateKeyJwt {
                client_id,
                signing_key,
                signing_algorithm,
                key_id,
                token_endpoint_audience,
                ..
            }) = cc_cfg
            {
                let audience = token_endpoint_audience.as_deref().unwrap_or(token_endpoint);
                let assertion = Self::sign_client_assertion(
                    client_id,
                    signing_key,
                    *signing_algorithm,
                    key_id.as_deref(),
                    audience,
                )?;
                params.push((
                    "client_assertion_type".into(),
                    CLIENT_ASSERTION_TYPE_JWT_BEARER.into(),
                ));
                params.push(("client_assertion".into(), assertion));
                return Ok(AttachedClientAuth {
                    client_id: Some(client_id.clone()),
                    client_secret: None,
                    basic_auth: None,
                });
            }

            // 3. Configured ClientSecret or static client_id/client_secret.
            if let Some(ClientCredentialsConfig::ClientSecret {
                client_id,
                client_secret,
                ..
            }) = cc_cfg
            {
                return Ok(Self::apply_secret_or_public_auth(
                    client_id,
                    Some(client_secret.as_str()),
                    auth_method,
                    params,
                ));
            }

            if let Some(cid) = state_client_id {
                return Ok(Self::apply_secret_or_public_auth(
                    cid,
                    state_client_secret,
                    auth_method,
                    params,
                ));
            }

            // 4. Clientless (no client authentication attached).
            Ok(AttachedClientAuth {
                client_id: None,
                client_secret: None,
                basic_auth: None,
            })
        }

        fn apply_secret_or_public_auth(
            client_id: &str,
            client_secret: Option<&str>,
            auth_method: Option<&str>,
            params: &mut Vec<(String, String)>,
        ) -> AttachedClientAuth {
            match client_secret {
                Some(secret) if auth_method == Some("client_secret_post") => {
                    params.push(("client_id".into(), client_id.to_owned()));
                    params.push(("client_secret".into(), secret.to_owned()));
                    AttachedClientAuth {
                        client_id: Some(client_id.to_owned()),
                        client_secret: Some(secret.to_owned()),
                        basic_auth: None,
                    }
                }
                Some(secret) => {
                    let encoded_id: String =
                        url::form_urlencoded::byte_serialize(client_id.as_bytes()).collect();
                    let encoded_secret: String =
                        url::form_urlencoded::byte_serialize(secret.as_bytes()).collect();
                    AttachedClientAuth {
                        client_id: Some(client_id.to_owned()),
                        client_secret: Some(secret.to_owned()),
                        basic_auth: Some((encoded_id, encoded_secret)),
                    }
                }
                None => {
                    params.push(("client_id".into(), client_id.to_owned()));
                    AttachedClientAuth {
                        client_id: Some(client_id.to_owned()),
                        client_secret: None,
                        basic_auth: None,
                    }
                }
            }
        }

        async fn post_token_form<T: serde::de::DeserializeOwned>(
            &self,
            token_endpoint: &str,
            params: &[(String, String)],
            basic_auth: Option<&(String, String)>,
        ) -> Result<T, AuthError> {
            self.validate_endpoint(token_endpoint)?;
            // Drop the non-Send serializer before awaiting the HTTP response.
            let body = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(params.iter().map(|(key, value)| (key, value)))
                .finish();

            let mut builder = self
                .http_client
                .post(token_endpoint)
                .header("content-type", "application/x-www-form-urlencoded")
                .header("accept", "application/json")
                .body(body);
            if let Some((user, pass)) = basic_auth {
                builder = builder.basic_auth(user, Some(pass));
            }

            let response = send_token_request(builder, false).await?;
            serde_json::from_slice(response.body())
                .map_err(|_| AuthError::TokenExchangeFailed("invalid token response".into()))
        }

        fn credentials_from_raw(
            &self,
            client_id: String,
            client_secret: Option<String>,
            issuer: Option<String>,
            resource: Option<String>,
            response: RawTokenResponse,
        ) -> StoredCredentials {
            let expires_at = response
                .expires_in
                .map(|secs| now_unix_secs().saturating_add(secs));
            StoredCredentials {
                client_id,
                client_secret,
                access_token: Some(response.access_token),
                refresh_token: response.refresh_token,
                expires_at,
                scope: response.scope,
                issuer,
                resource: resource.or_else(|| Some(self.resource_url())),
            }
        }

        async fn fetch_json<T: serde::de::DeserializeOwned>(
            &self,
            url: &str,
        ) -> Result<T, AuthError> {
            self.validate_endpoint(url)?;
            let resp = self
                .http_client
                .get(url)
                .header("accept", "application/json")
                .send()
                .await
                .map_err(|e| AuthError::DiscoveryFailed(e.to_string()))?;
            if !resp.status().is_success() {
                return Err(AuthError::DiscoveryFailed(format!(
                    "{url} returned HTTP {}",
                    resp.status().as_u16()
                )));
            }
            resp.json::<T>()
                .await
                .map_err(|e| AuthError::InvalidMetadata(e.to_string()))
        }

        fn build_oauth_client(
            &self,
            client_id: &str,
            client_secret: Option<&str>,
            token_endpoint: &str,
            redirect_uri: Option<&str>,
            auth_method: Option<&str>,
        ) -> Result<
            BasicClient<
                oauth2::EndpointNotSet,
                oauth2::EndpointNotSet,
                oauth2::EndpointNotSet,
                oauth2::EndpointNotSet,
                oauth2::EndpointSet,
            >,
            AuthError,
        > {
            let mut client = BasicClient::new(ClientId::new(client_id.to_owned())).set_token_uri(
                TokenUrl::new(token_endpoint.to_owned())
                    .map_err(|e| AuthError::InvalidMetadata(e.to_string()))?,
            );
            if let Some(secret) = client_secret {
                client = client.set_client_secret(ClientSecret::new(secret.to_owned()));
            }
            if let Some(uri) = redirect_uri {
                client = client.set_redirect_uri(
                    RedirectUrl::new(uri.to_owned())
                        .map_err(|e| AuthError::InvalidRedirectUri(e.to_string()))?,
                );
            }
            if auth_method == Some("client_secret_post") {
                client = client.set_auth_type(AuthType::RequestBody);
            }
            Ok(client)
        }

        fn credentials_from_response<T: TokenResponse>(
            &self,
            client_id: String,
            client_secret: Option<String>,
            issuer: Option<String>,
            fallback_refresh_token: Option<String>,
            response: &T,
        ) -> StoredCredentials {
            let expires_at = response
                .expires_in()
                .map(|dur| now_unix_secs().saturating_add(dur.as_secs()));
            let refresh_token = response
                .refresh_token()
                .map(|t| t.secret().clone())
                .or(fallback_refresh_token);
            let scope = response.scopes().map(|scopes| {
                scopes
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            });
            StoredCredentials {
                client_id,
                client_secret,
                access_token: Some(response.access_token().secret().clone()),
                refresh_token,
                expires_at,
                scope,
                issuer,
                resource: Some(self.resource_url()),
            }
        }
    }

    impl AuthProvider for AuthorizationManager {
        fn credential(
            &self,
            _context: AuthContext,
        ) -> LocalFuture<'_, Result<Option<BearerCredential>, HookError>> {
            Box::pin(async move {
                match self.get_access_token().await {
                    Ok(token) => Ok(Some(BearerCredential {
                        token,
                        attempt_id: format!("oauth-{}", self.preparations.load(Ordering::Relaxed)),
                    })),
                    Err(err) => Err(err.into()),
                }
            })
        }

        fn challenge(
            &self,
            _context: AuthContext,
            auth_challenge: AuthChallenge,
        ) -> LocalFuture<'_, Result<(), HookError>> {
            Box::pin(async move {
                let www_auth = auth_challenge
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("www-authenticate"))
                    .map(|(_, v)| v.as_str());

                if auth_challenge.status == 403 {
                    if let Some(header) = www_auth
                        && let Some(scopes) = Self::parse_insufficient_scope(header)
                    {
                        return Err(
                            HookError::authentication(AuthErrorCode::InteractionRequired)
                                .with_required_scopes(&scopes),
                        );
                    }
                    return Err(HookError::authentication(AuthErrorCode::AccessDenied));
                }

                if auth_challenge.status == 401 {
                    if let Ok(Some(stored)) = self.credential_store.load().await
                        && stored.refresh_token.is_some()
                        && self.refresh_token().await.is_ok()
                    {
                        return Ok(());
                    }
                    if let Some(header) = www_auth {
                        let _ = self.handle_unauthorized(Some(header)).await;
                    }
                    return Err(HookError::authentication(
                        AuthErrorCode::InteractionRequired,
                    ));
                }

                Err(HookError::authentication(AuthErrorCode::AccessDenied))
            })
        }

        fn preparations(&self, _context: &AuthContext) -> u64 {
            self.preparations.load(Ordering::Relaxed)
        }
    }

    /// HTTP client wrapper that injects OAuth bearer tokens from [`AuthorizationManager`]
    /// and retries once on `401 Unauthorized` after refreshing.
    ///
    /// Explicit `Authorization` headers already present on a request take precedence and
    /// bypass OAuth token injection and challenge handling.
    #[derive(Clone)]
    pub struct AuthorizedClient {
        manager: Arc<AuthorizationManager>,
        http: reqwest::Client,
    }

    impl AuthorizedClient {
        pub fn new(manager: Arc<AuthorizationManager>) -> Result<Self, AuthError> {
            let http = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| AuthError::Http(e.to_string()))?;
            Ok(Self { manager, http })
        }

        pub fn with_http_client(manager: Arc<AuthorizationManager>, http: reqwest::Client) -> Self {
            Self { manager, http }
        }

        pub fn manager(&self) -> &Arc<AuthorizationManager> {
            &self.manager
        }

        async fn send_once(&self, request: &Request) -> Result<Response, TransportError> {
            let method = reqwest::Method::from_bytes(request.method.as_bytes())
                .map_err(|e| TransportError(e.to_string()))?;
            let mut builder = self
                .http
                .request(method, &request.uri)
                .body(request.body.clone());
            for (k, v) in &request.headers {
                builder = builder.header(k.as_str(), v.as_str());
            }
            let resp = builder
                .send()
                .await
                .map_err(|e| TransportError(e.to_string()))?;
            let status = resp.status().as_u16();
            let mut headers = BTreeMap::new();
            for (k, v) in resp.headers() {
                if let Ok(s) = v.to_str() {
                    headers.insert(k.as_str().to_ascii_lowercase(), s.to_owned());
                }
            }
            let body = resp
                .bytes()
                .await
                .map_err(|e| TransportError(e.to_string()))?
                .to_vec();
            Ok(Response {
                status,
                headers,
                body,
            })
        }
    }

    impl Http for AuthorizedClient {
        fn send(
            &self,
            mut request: Request,
        ) -> Pin<Box<dyn Future<Output = Result<Response, TransportError>> + Send + '_>> {
            Box::pin(async move {
                let has_explicit_auth = request
                    .headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("authorization"));
                if has_explicit_auth {
                    return self.send_once(&request).await;
                }

                let token = self
                    .manager
                    .get_access_token()
                    .await
                    .map_err(|e| TransportError(e.to_string()))?;
                request
                    .headers
                    .insert("authorization".into(), format!("Bearer {token}"));

                let response = self.send_once(&request).await?;
                if response.status == 401
                    && let Ok(refreshed) = self.manager.refresh_token().await
                    && let Some(new_token) = refreshed.access_token
                {
                    request
                        .headers
                        .insert("authorization".into(), format!("Bearer {new_token}"));
                    return self.send_once(&request).await;
                }
                Ok(response)
            })
        }
    }
}

#[cfg(feature = "oauth")]
pub use manager::{AuthorizationManager, AuthorizedClient, RefreshTask};

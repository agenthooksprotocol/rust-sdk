//! MCP-aligned OAuth 2.1 client implementation (spec 2025-11-25).
//!
//! Mirrors `rmcp::transport::auth` using `oauth2` v5 and `reqwest`:
//! - RFC 9728 Protected Resource Metadata discovery
//! - RFC 8414 + OIDC Discovery Authorization Server metadata discovery
//! - Client registration: pre-registered -> CIMD -> RFC 7591 DCR
//! - PKCE S256 Authorization Code flow + RFC 8707 `resource` parameter
//! - Loopback redirect URIs (`127.0.0.1`, `[::1]`, `localhost`)
//! - Token refresh & `client_credentials` grant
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
        pending_auth: Option<PendingAuth>,
    }

    /// Async HTTP adapter bridging `oauth2` v5 to `reqwest` 0.13 without duplicate reqwest versions.
    #[derive(Clone)]
    struct ReqwestOAuthClient(reqwest::Client);

    #[derive(Debug)]
    struct OAuthHttpError(String);

    impl fmt::Display for OAuthHttpError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.0)
        }
    }

    impl std::error::Error for OAuthHttpError {}

    impl<'c> oauth2::AsyncHttpClient<'c> for ReqwestOAuthClient {
        type Error = OAuthHttpError;
        type Future =
            Pin<Box<dyn Future<Output = Result<oauth2::HttpResponse, Self::Error>> + Send + 'c>>;

        fn call(&'c self, request: oauth2::HttpRequest) -> Self::Future {
            let client = self.0.clone();
            Box::pin(async move {
                let (parts, body) = request.into_parts();
                let method = reqwest::Method::from_bytes(parts.method.as_str().as_bytes())
                    .map_err(|e| OAuthHttpError(e.to_string()))?;
                let mut builder = client.request(method, parts.uri.to_string()).body(body);
                for (name, value) in &parts.headers {
                    builder = builder.header(name.as_str(), value.as_bytes());
                }
                let response = builder
                    .send()
                    .await
                    .map_err(|e| OAuthHttpError(e.to_string()))?;
                let status = http::StatusCode::from_u16(response.status().as_u16())
                    .map_err(|e| OAuthHttpError(e.to_string()))?;
                let mut out = http::Response::builder().status(status);
                for (name, value) in response.headers() {
                    out = out.header(name.as_str(), value.as_bytes());
                }
                let bytes = response
                    .bytes()
                    .await
                    .map_err(|e| OAuthHttpError(e.to_string()))?
                    .to_vec();
                out.body(bytes).map_err(|e| OAuthHttpError(e.to_string()))
            })
        }
    }

    /// MCP-aligned OAuth 2.1 client manager, mirroring `rmcp::transport::auth::AuthorizationManager`.
    pub struct AuthorizationManager {
        server_url: url::Url,
        http_client: reqwest::Client,
        credential_store: Arc<dyn CredentialStore>,
        state: RwLock<ManagerState>,
        preparations: AtomicU64,
    }

    impl AuthorizationManager {
        /// Create a new `AuthorizationManager` targeting `server_url`.
        pub fn new(server_url: impl AsRef<str>) -> Result<Self, AuthError> {
            let mut parsed = url::Url::parse(server_url.as_ref())
                .map_err(|e| AuthError::Configuration(format!("invalid server_url: {e}")))?;
            if !matches!(parsed.scheme(), "https" | "http") || parsed.host_str().is_none() {
                return Err(AuthError::Configuration(
                    "server_url must be an http or https URL with a host".into(),
                ));
            }
            parsed.set_fragment(None);
            let http_client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| AuthError::Http(e.to_string()))?;
            Ok(Self {
                server_url: parsed,
                http_client,
                credential_store: Arc::new(InMemoryCredentialStore::new()),
                state: RwLock::new(ManagerState::default()),
                preparations: AtomicU64::new(0),
            })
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

        /// Pre-configure static client credentials (skips DCR).
        pub fn with_client_credentials(
            mut self,
            client_id: impl Into<String>,
            client_secret: Option<String>,
        ) -> Self {
            let state = self.state.get_mut();
            state.client_id = Some(client_id.into());
            state.client_secret = client_secret;
            self
        }

        /// Target resource server URL.
        pub fn server_url(&self) -> &url::Url {
            &self.server_url
        }

        /// Canonical RFC 8707 `resource` URI (without fragment).
        pub fn resource_url(&self) -> String {
            let mut url = self.server_url.clone();
            url.set_fragment(None);
            url.into()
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

            let issuer_url = url::Url::parse(&issuer_str)
                .map_err(|e| AuthError::InvalidMetadata(format!("invalid issuer URL: {e}")))?;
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
                        if let Some(methods) = &metadata.code_challenge_methods_supported
                            && !methods.iter().any(|m| m == "S256")
                        {
                            return Err(AuthError::InvalidMetadata(
                                "authorization server does not support PKCE S256".into(),
                            ));
                        }
                        self.state.write().await.authorization_metadata = Some(metadata.clone());
                        return Ok(metadata);
                    }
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
                if is_cimd_url(&client_id) && cimd_supported {
                    // CIMD: HTTPS URL client_id used directly without DCR.
                    ClientRegistrationResponse {
                        client_id,
                        client_secret: None,
                        client_id_issued_at: None,
                        client_secret_expires_at: None,
                        redirect_uris: (!client_metadata.redirect_uris.is_empty())
                            .then_some(client_metadata.redirect_uris.clone()),
                        token_endpoint_auth_method: Some("none".into()),
                        grant_types: client_metadata.grant_types.clone(),
                        response_types: client_metadata.response_types.clone(),
                        client_name: client_metadata.client_name.clone(),
                    }
                } else {
                    // Pre-registered client.
                    ClientRegistrationResponse {
                        client_id,
                        client_secret: client_metadata.client_secret.clone(),
                        client_id_issued_at: None,
                        client_secret_expires_at: None,
                        redirect_uris: (!client_metadata.redirect_uris.is_empty())
                            .then_some(client_metadata.redirect_uris.clone()),
                        token_endpoint_auth_method: client_metadata
                            .token_endpoint_auth_method
                            .clone(),
                        grant_types: client_metadata.grant_types.clone(),
                        response_types: client_metadata.response_types.clone(),
                        client_name: client_metadata.client_name.clone(),
                    }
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

            let client = self.build_oauth_client(
                &client_id,
                client_secret.as_deref(),
                &token_endpoint,
                Some(&pending.redirect_uri),
                auth_method.as_deref(),
            )?;

            let http = ReqwestOAuthClient(self.http_client.clone());
            let token_response = client
                .exchange_code(AuthorizationCode::new(code.to_owned()))
                .set_pkce_verifier(pending.pkce_verifier)
                .add_extra_param("resource", self.resource_url())
                .request_async(&http)
                .await
                .map_err(|e| AuthError::TokenExchangeFailed(e.to_string()))?;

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
            let refresh_token_value = stored
                .refresh_token
                .clone()
                .ok_or(AuthError::NoRefreshToken)?;

            let (client_id, client_secret, token_endpoint, issuer, auth_method) = {
                let state = self.state.read().await;
                let meta = state.authorization_metadata.as_ref().ok_or_else(|| {
                    AuthError::Configuration("authorization metadata not discovered".into())
                })?;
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

            let client = self.build_oauth_client(
                &client_id,
                client_secret.as_deref(),
                &token_endpoint,
                None,
                auth_method.as_deref(),
            )?;

            let http = ReqwestOAuthClient(self.http_client.clone());
            let token_response = client
                .exchange_refresh_token(&RefreshToken::new(refresh_token_value.clone()))
                .add_extra_param("resource", self.resource_url())
                .request_async(&http)
                .await
                .map_err(|e| AuthError::TokenRefreshFailed(e.to_string()))?;

            let creds = self.credentials_from_response(
                client_id,
                client_secret,
                Some(issuer),
                Some(refresh_token_value),
                &token_response,
            );
            self.credential_store.save(creds.clone()).await?;
            Ok(creds)
        }

        /// Request a token via the OAuth 2.0 `client_credentials` grant.
        pub async fn request_client_credentials_token(
            &self,
            scopes: &[&str],
        ) -> Result<StoredCredentials, AuthError> {
            let (client_id, client_secret, token_endpoint, issuer, auth_method) = {
                let state = self.state.read().await;
                let meta = state.authorization_metadata.as_ref().ok_or_else(|| {
                    AuthError::Configuration("authorization metadata not discovered".into())
                })?;
                let client_id = state
                    .client_id
                    .clone()
                    .ok_or_else(|| AuthError::Configuration("client_id not configured".into()))?;
                (
                    client_id,
                    state.client_secret.clone(),
                    meta.token_endpoint.clone(),
                    meta.issuer.clone(),
                    state.token_endpoint_auth_method.clone(),
                )
            };

            let client = self.build_oauth_client(
                &client_id,
                client_secret.as_deref(),
                &token_endpoint,
                None,
                auth_method.as_deref(),
            )?;

            let mut request = client
                .exchange_client_credentials()
                .add_extra_param("resource", self.resource_url());
            for scope in scopes {
                request = request.add_scope(Scope::new((*scope).to_owned()));
            }

            let http = ReqwestOAuthClient(self.http_client.clone());
            let token_response = request
                .request_async(&http)
                .await
                .map_err(|e| AuthError::TokenExchangeFailed(e.to_string()))?;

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

        async fn fetch_json<T: serde::de::DeserializeOwned>(
            &self,
            url: &str,
        ) -> Result<T, AuthError> {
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
pub use manager::{AuthorizationManager, AuthorizedClient};

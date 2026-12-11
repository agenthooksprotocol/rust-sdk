#![cfg(all(feature = "oauth", feature = "axum"))]

use agenthooksprotocol::{
    adapters::registered::{AuthChallenge, AuthContext, AuthProvider, AuthPurpose},
    auth::{
        AuthError, AuthErrorCode, AuthorizationManager, AuthorizationMetadata, AuthorizedClient,
        ClientMetadata, CredentialStore, InMemoryCredentialStore, ProtectedResourceMetadata,
        StoredCredentials, validate_redirect_uri,
    },
    client::LocalFuture,
    server::{
        RequireBearerToken, TokenInfo, TokenVerifier, bearer_auth_middleware,
        format_www_authenticate, protected_resource_metadata_handler,
    },
    transport::{Http, Request as AhpRequest},
};
use axum::{
    Extension, Json, Router,
    extract::State,
    http::StatusCode,
    middleware,
    routing::{get, post},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::net::TcpListener;

#[derive(Default)]
struct MockAsState {
    issuer: String,
    token_calls: AtomicUsize,
    dcr_calls: AtomicUsize,
    last_token_form: Mutex<HashMap<String, String>>,
    expected_code_challenge: Mutex<Option<String>>,
    oidc_only: bool,
    cimd_supported: bool,
    omit_s256: bool,
}

async fn spawn_router(router: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (format!("http://{addr}"), handle)
}

async fn spawn_mock_as(
    oidc_only: bool,
    cimd_supported: bool,
    omit_s256: bool,
) -> (String, Arc<MockAsState>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");

    let state = Arc::new(MockAsState {
        issuer: base.clone(),
        oidc_only,
        cimd_supported,
        omit_s256,
        ..Default::default()
    });

    let as_metadata = |st: Arc<MockAsState>| {
        let mut meta = json!({
            "issuer": st.issuer,
            "authorization_endpoint": format!("{}/authorize", st.issuer),
            "token_endpoint": format!("{}/token", st.issuer),
            "registration_endpoint": format!("{}/register", st.issuer),
            "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
            "response_types_supported": ["code"],
            "client_id_metadata_document_supported": st.cimd_supported,
        });
        if st.omit_s256 {
            meta["code_challenge_methods_supported"] = json!(["plain"]);
        } else {
            meta["code_challenge_methods_supported"] = json!(["S256"]);
        }
        meta
    };

    let router = Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get({
                let st = Arc::clone(&state);
                move || {
                    let st = Arc::clone(&st);
                    async move {
                        if st.oidc_only {
                            (StatusCode::NOT_FOUND, Json(json!({"error": "not_found"})))
                        } else {
                            (StatusCode::OK, Json(as_metadata(st)))
                        }
                    }
                }
            }),
        )
        .route(
            "/.well-known/openid-configuration",
            get({
                let st = Arc::clone(&state);
                move || {
                    let st = Arc::clone(&st);
                    async move { (StatusCode::OK, Json(as_metadata(st))) }
                }
            }),
        )
        .route(
            "/register",
            post({
                let st = Arc::clone(&state);
                move |Json(payload): Json<Value>| {
                    let st = Arc::clone(&st);
                    async move {
                        st.dcr_calls.fetch_add(1, Ordering::SeqCst);
                        let name = payload
                            .get("client_name")
                            .and_then(Value::as_str)
                            .unwrap_or("registered-client");
                        (
                            StatusCode::CREATED,
                            Json(json!({
                                "client_id": "dcr-client-123",
                                "client_secret": "dcr-secret-456",
                                "client_name": name,
                                "token_endpoint_auth_method": "client_secret_basic",
                            })),
                        )
                    }
                }
            }),
        )
        .route(
            "/token",
            post(
                |State(st): State<Arc<MockAsState>>, body: String| async move {
                    let call_num = st.token_calls.fetch_add(1, Ordering::SeqCst) + 1;
                    let params: HashMap<String, String> =
                        url::form_urlencoded::parse(body.as_bytes())
                            .into_owned()
                            .collect();
                    *st.last_token_form.lock().unwrap() = params.clone();

                    match params.get("grant_type").map(String::as_str) {
                        Some("authorization_code") => {
                            if let Some(expected) =
                                st.expected_code_challenge.lock().unwrap().as_ref()
                            {
                                let verifier =
                                    params.get("code_verifier").expect("code_verifier required");
                                let computed = oauth2::PkceCodeChallenge::from_code_verifier_sha256(
                                    &oauth2::PkceCodeVerifier::new(verifier.clone()),
                                );
                                assert_eq!(
                                    computed.as_str(),
                                    expected.as_str(),
                                    "PKCE S256 verifier mismatch"
                                );
                            }
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "access_token": format!("access-tok-{call_num}"),
                                    "token_type": "Bearer",
                                    "expires_in": 3600,
                                    "refresh_token": format!("refresh-tok-{call_num}"),
                                    "scope": "hooks:read hooks:write",
                                })),
                            )
                        }
                        Some("refresh_token") => (
                            StatusCode::OK,
                            Json(json!({
                                "access_token": format!("refreshed-tok-{call_num}"),
                                "token_type": "Bearer",
                                "expires_in": 3600,
                                "refresh_token": format!("rotated-refresh-{call_num}"),
                                "scope": "hooks:read hooks:write",
                            })),
                        ),
                        Some("client_credentials") => (
                            StatusCode::OK,
                            Json(json!({
                                "access_token": format!("cc-tok-{call_num}"),
                                "token_type": "Bearer",
                                "expires_in": 1800,
                                "scope": params.get("scope").cloned().unwrap_or_default(),
                            })),
                        ),
                        _ => (
                            StatusCode::BAD_REQUEST,
                            Json(json!({"error": "unsupported_grant_type"})),
                        ),
                    }
                },
            ),
        )
        .with_state(Arc::clone(&state));

    let handle = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (base, state, handle)
}

#[tokio::test]
async fn prm_discovery_path_specific_fallback_and_explicit_url() {
    let prm = ProtectedResourceMetadata {
        resource: "https://hooks.example/api/v1".into(),
        authorization_servers: vec!["https://auth.example".into()],
        scopes_supported: Some(vec!["hooks:read".into()]),
        bearer_methods_supported: Some(vec!["header".into()]),
        resource_name: Some("AHP Hooks".into()),
        resource_documentation: None,
    };

    // Server exposes only origin-root well-known (path-specific returns 404) + custom explicit URL.
    let app = Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            protected_resource_metadata_handler(prm.clone()),
        )
        .route(
            "/custom-prm",
            protected_resource_metadata_handler(ProtectedResourceMetadata {
                resource_name: Some("Custom PRM".into()),
                ..prm.clone()
            }),
        );
    let (base, handle) = spawn_router(app).await;

    let manager = AuthorizationManager::new(format!("{base}/api/v1")).unwrap();
    let discovered = manager
        .discover_protected_resource_metadata(None)
        .await
        .unwrap();
    assert_eq!(discovered, prm);

    let explicit = manager
        .discover_protected_resource_metadata(Some(&format!("{base}/custom-prm")))
        .await
        .unwrap();
    assert_eq!(explicit.resource_name.as_deref(), Some("Custom PRM"));

    handle.abort();
}

#[tokio::test]
async fn as_discovery_rfc8414_oidc_fallback_and_s256_enforcement() {
    // 1. OIDC fallback when RFC 8414 returns 404.
    let (as_url, _st, h1) = spawn_mock_as(true, false, false).await;
    let manager = AuthorizationManager::new("https://hooks.example/mcp").unwrap();
    let meta: AuthorizationMetadata = manager.discover_metadata(Some(&as_url)).await.unwrap();
    assert_eq!(meta.issuer, as_url);
    assert_eq!(meta.token_endpoint, format!("{as_url}/token"));
    h1.abort();

    // 2. Rejects AS that advertises code_challenge_methods_supported without S256.
    let (as_url_no_s256, _st2, h2) = spawn_mock_as(false, false, true).await;
    let err = manager
        .discover_metadata(Some(&as_url_no_s256))
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::InvalidMetadata(_)));
    h2.abort();
}

#[tokio::test]
async fn client_registration_preregistered_cimd_and_dcr() {
    let (as_url, as_state, handle) = spawn_mock_as(false, true, false).await;
    let manager = AuthorizationManager::new("https://hooks.example/mcp").unwrap();
    manager.discover_metadata(Some(&as_url)).await.unwrap();

    // 1. Pre-registered client (does not call DCR).
    let prereg = manager
        .register_client(ClientMetadata {
            client_id: Some("static-client".into()),
            client_secret: Some("static-secret".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(prereg.client_id, "static-client");
    assert_eq!(prereg.client_secret.as_deref(), Some("static-secret"));
    assert_eq!(as_state.dcr_calls.load(Ordering::SeqCst), 0);

    // 2. CIMD (HTTPS URL client_id with path when AS advertises cimd_supported: true).
    let cimd = manager
        .register_client(ClientMetadata {
            client_id: Some("https://client.example/oauth/metadata.json".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(cimd.client_id, "https://client.example/oauth/metadata.json");
    assert_eq!(cimd.token_endpoint_auth_method.as_deref(), Some("none"));
    assert_eq!(as_state.dcr_calls.load(Ordering::SeqCst), 0);

    // 3. DCR (RFC 7591 POST to registration_endpoint).
    let dcr = manager
        .register_client(ClientMetadata {
            client_name: Some("AHP Rust Client".into()),
            redirect_uris: vec!["http://127.0.0.1:8080/callback".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(dcr.client_id, "dcr-client-123");
    assert_eq!(dcr.client_secret.as_deref(), Some("dcr-secret-456"));
    assert_eq!(as_state.dcr_calls.load(Ordering::SeqCst), 1);

    handle.abort();
}

#[tokio::test]
async fn pkce_s256_authorization_exchange_refresh_and_credential_store() {
    let (as_url, as_state, handle) = spawn_mock_as(false, false, false).await;
    let store = Arc::new(InMemoryCredentialStore::new());
    let manager = AuthorizationManager::new("https://hooks.example/mcp")
        .unwrap()
        .with_credential_store(store.clone());

    manager.discover_metadata(Some(&as_url)).await.unwrap();
    manager
        .register_client(ClientMetadata {
            client_name: Some("Test Client".into()),
            redirect_uris: vec!["http://localhost:9000/cb".into()],
            ..Default::default()
        })
        .await
        .unwrap();

    // Redirect URI validation per MCP 2025-11-25: 127.0.0.1, [::1], localhost, https allowed.
    for valid in [
        "http://127.0.0.1:8080/cb",
        "http://[::1]:8080/cb",
        "http://localhost:8080/cb",
        "https://app.example/cb",
    ] {
        assert!(validate_redirect_uri(valid).is_ok(), "should allow {valid}");
    }
    for invalid in [
        "http://example.com/cb",
        "https://app.example/cb#frag",
        "ftp://127.0.0.1/cb",
    ] {
        assert!(
            validate_redirect_uri(invalid).is_err(),
            "should reject {invalid}"
        );
    }

    let auth_url = manager
        .get_authorization_url(&["hooks:read", "hooks:write"], "http://localhost:9000/cb")
        .await
        .unwrap();
    let parsed = url::Url::parse(&auth_url.url).unwrap();
    let query: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
    assert_eq!(
        query.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert_eq!(
        query.get("resource").map(String::as_str),
        Some("https://hooks.example/mcp")
    );
    assert_eq!(
        query.get("state").map(String::as_str),
        Some(auth_url.state.as_str())
    );
    *as_state.expected_code_challenge.lock().unwrap() = query.get("code_challenge").cloned();

    // Wrong state fails closed.
    let state_err = manager
        .exchange_code_for_token("auth-code-1", "wrong-state")
        .await
        .unwrap_err();
    assert_eq!(state_err, AuthError::InvalidState);

    // Valid exchange verifies PKCE S256 verifier and persists credentials.
    let creds = manager
        .exchange_code_for_token("auth-code-1", &auth_url.state)
        .await
        .unwrap();
    assert_eq!(creds.access_token.as_deref(), Some("access-tok-1"));
    assert_eq!(creds.refresh_token.as_deref(), Some("refresh-tok-1"));
    assert_eq!(
        as_state
            .last_token_form
            .lock()
            .unwrap()
            .get("resource")
            .map(String::as_str),
        Some("https://hooks.example/mcp")
    );

    // Debug output redacts secrets.
    let debug = format!("{creds:?}");
    assert!(!debug.contains("access-tok-1"));
    assert!(!debug.contains("refresh-tok-1"));
    assert!(!debug.contains("dcr-secret-456"));

    // Cached valid token returned without hitting token endpoint again.
    let tok = manager.get_access_token().await.unwrap();
    assert_eq!(tok, "access-tok-1");
    assert_eq!(as_state.token_calls.load(Ordering::SeqCst), 1);

    // Force expiry in store -> get_access_token() automatically refreshes!
    let mut expired = store.load().await.unwrap().unwrap();
    expired.expires_at = Some(1);
    store.save(expired).await.unwrap();

    let refreshed = manager.get_access_token().await.unwrap();
    assert_eq!(refreshed, "refreshed-tok-2");
    assert_eq!(as_state.token_calls.load(Ordering::SeqCst), 2);
    let stored_after = store.load().await.unwrap().unwrap();
    assert_eq!(
        stored_after.refresh_token.as_deref(),
        Some("rotated-refresh-2")
    );

    // Clearing store makes manager unauthorized.
    store.clear().await.unwrap();
    assert_eq!(
        manager.get_access_token().await.unwrap_err(),
        AuthError::NotAuthorized
    );

    handle.abort();
}

#[tokio::test]
async fn client_credentials_and_insufficient_scope_challenge() {
    let (as_url, as_state, handle) = spawn_mock_as(false, false, false).await;
    let manager = AuthorizationManager::new("https://hooks.example/mcp")
        .unwrap()
        .with_client_credentials("svc-client", Some("svc-secret".into()));
    manager.discover_metadata(Some(&as_url)).await.unwrap();

    let creds = manager
        .request_client_credentials_token(&["hooks:admin"])
        .await
        .unwrap();
    assert_eq!(creds.access_token.as_deref(), Some("cc-tok-1"));
    assert_eq!(
        as_state
            .last_token_form
            .lock()
            .unwrap()
            .get("resource")
            .map(String::as_str),
        Some("https://hooks.example/mcp")
    );

    // 403 insufficient_scope via AuthProvider::challenge.
    let ctx = AuthContext {
        backend_id: "org.example.hooks".into(),
        authentication: None,
        destination: "https://hooks.example/mcp".into(),
        purpose: AuthPurpose::Event,
        deadline: Instant::now(),
    };
    let challenge = AuthChallenge {
        status: 403,
        headers: BTreeMap::from([(
            "www-authenticate".into(),
            format_www_authenticate(
                Some("insufficient_scope"),
                Some("need write scope"),
                Some("https://hooks.example/.well-known/oauth-protected-resource"),
                Some("hooks:read hooks:write"),
            ),
        )]),
        attempt_id: Some("oauth-1".into()),
    };
    let err = manager.challenge(ctx, challenge).await.unwrap_err();
    assert_eq!(err.auth_code(), Some(AuthErrorCode::InteractionRequired));
    assert_eq!(err.required_scopes(), ["hooks:read", "hooks:write"]);

    handle.abort();
}

struct StaticVerifier {
    tokens: HashMap<String, TokenInfo>,
}

impl TokenVerifier for StaticVerifier {
    fn verify_token(&self, token: &str) -> LocalFuture<'_, Result<TokenInfo, AuthError>> {
        let result = self
            .tokens
            .get(token)
            .cloned()
            .ok_or_else(|| AuthError::InvalidToken("unknown token".into()));
        Box::pin(async move { result })
    }
}

#[tokio::test]
async fn server_prm_handler_and_require_bearer_token_middleware() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let mut tokens = HashMap::new();
    tokens.insert(
        "valid-token".into(),
        TokenInfo {
            user_id: Some("user-42".into()),
            client_id: Some("client-1".into()),
            scopes: vec!["hooks:read".into(), "hooks:write".into()],
            expires_at: Some(now + 3600),
            resource: Some("https://hooks.example/api".into()),
        },
    );
    tokens.insert(
        "expired-token".into(),
        TokenInfo {
            user_id: Some("user-42".into()),
            client_id: Some("client-1".into()),
            scopes: vec!["hooks:read".into(), "hooks:write".into()],
            expires_at: Some(now - 10),
            resource: Some("https://hooks.example/api".into()),
        },
    );
    tokens.insert(
        "readonly-token".into(),
        TokenInfo {
            user_id: Some("user-42".into()),
            client_id: Some("client-1".into()),
            scopes: vec!["hooks:read".into()],
            expires_at: Some(now + 3600),
            resource: Some("https://hooks.example/api".into()),
        },
    );
    tokens.insert(
        "wrong-resource-token".into(),
        TokenInfo {
            user_id: Some("user-42".into()),
            client_id: Some("client-1".into()),
            scopes: vec!["hooks:read".into(), "hooks:write".into()],
            expires_at: Some(now + 3600),
            resource: Some("https://other.example/api".into()),
        },
    );

    let verifier = Arc::new(StaticVerifier { tokens });
    let prm_url = "https://hooks.example/.well-known/oauth-protected-resource";
    let prm = ProtectedResourceMetadata {
        resource: "https://hooks.example/api".into(),
        authorization_servers: vec!["https://auth.example".into()],
        scopes_supported: Some(vec!["hooks:read".into(), "hooks:write".into()]),
        bearer_methods_supported: Some(vec!["header".into()]),
        resource_name: Some("Protected AHP Server".into()),
        resource_documentation: None,
    };

    let require = RequireBearerToken::new(verifier)
        .required_scopes(["hooks:read", "hooks:write"])
        .resource_metadata_url(prm_url)
        .expected_resource("https://hooks.example/api");

    let protected = Router::new()
        .route(
            "/hooks",
            post(|Extension(info): Extension<TokenInfo>| async move {
                Json(json!({
                    "user_id": info.user_id,
                    "scopes": info.scopes,
                }))
            }),
        )
        .layer(middleware::from_fn_with_state(
            require,
            bearer_auth_middleware,
        ));

    let app = Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            protected_resource_metadata_handler(prm.clone()),
        )
        .merge(protected);

    let (base, handle) = spawn_router(app).await;
    let client = reqwest::Client::new();

    // 1. PRM endpoint serves JSON with Access-Control-Allow-Origin: *.
    let prm_resp = client
        .get(format!("{base}/.well-known/oauth-protected-resource"))
        .send()
        .await
        .unwrap();
    assert_eq!(prm_resp.status(), 200);
    assert_eq!(
        prm_resp
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );
    let parsed_prm: ProtectedResourceMetadata = prm_resp.json().await.unwrap();
    assert_eq!(parsed_prm, prm);

    // 2. Missing Authorization -> 401 + WWW-Authenticate with resource_metadata.
    let missing = client.post(format!("{base}/hooks")).send().await.unwrap();
    assert_eq!(missing.status(), 401);
    let www_auth = missing
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(www_auth.contains(&format!("resource_metadata=\"{prm_url}\"")));

    // 3. Expired token -> 401 + invalid_token.
    let expired = client
        .post(format!("{base}/hooks"))
        .header("authorization", "Bearer expired-token")
        .send()
        .await
        .unwrap();
    assert_eq!(expired.status(), 401);
    assert!(
        expired
            .headers()
            .get("www-authenticate")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("error=\"invalid_token\"")
    );

    // 4. Wrong resource -> 401 + invalid_token.
    let wrong_res = client
        .post(format!("{base}/hooks"))
        .header("authorization", "Bearer wrong-resource-token")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_res.status(), 401);

    // 5. Missing scope -> 403 + insufficient_scope + required scopes.
    let insufficient = client
        .post(format!("{base}/hooks"))
        .header("authorization", "Bearer readonly-token")
        .send()
        .await
        .unwrap();
    assert_eq!(insufficient.status(), 403);
    let www_auth = insufficient
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(www_auth.contains("error=\"insufficient_scope\""));
    assert!(www_auth.contains("scope=\"hooks:read hooks:write\""));
    assert!(www_auth.contains(&format!("resource_metadata=\"{prm_url}\"")));

    // 6. Valid token -> 200 with TokenInfo extracted from request extensions.
    let ok = client
        .post(format!("{base}/hooks"))
        .header("authorization", "Bearer valid-token")
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
    let body: Value = ok.json().await.unwrap();
    assert_eq!(body["user_id"], "user-42");

    handle.abort();
}

#[tokio::test]
async fn authorized_client_refreshes_on_401_and_respects_explicit_authorization() {
    let (as_url, _as_state, as_handle) = spawn_mock_as(false, false, false).await;

    let resource_app = Router::new().route(
        "/hooks",
        post(|headers: axum::http::HeaderMap| async move {
            match headers.get("authorization").and_then(|v| v.to_str().ok()) {
                Some("Bearer refreshed-tok-1") => (StatusCode::OK, "refreshed-ok"),
                Some("Bearer explicit-override") => (StatusCode::OK, "explicit-ok"),
                _ => (StatusCode::UNAUTHORIZED, "unauthorized"),
            }
        }),
    );
    let (resource_base, res_handle) = spawn_router(resource_app).await;

    let store = Arc::new(InMemoryCredentialStore::with_credentials(
        StoredCredentials {
            client_id: "client-1".into(),
            client_secret: Some("secret-1".into()),
            access_token: Some("stale-token".into()),
            refresh_token: Some("refresh-1".into()),
            expires_at: None,
            scope: Some("hooks:read".into()),
            issuer: Some(as_url.clone()),
            resource: Some(format!("{resource_base}/hooks")),
        },
    ));

    let manager = Arc::new(
        AuthorizationManager::new(format!("{resource_base}/hooks"))
            .unwrap()
            .with_credential_store(store),
    );
    manager.discover_metadata(Some(&as_url)).await.unwrap();

    let client = AuthorizedClient::new(manager).unwrap();

    // Stale token gets 401 -> refreshes automatically -> retries once -> 200 OK!
    let resp = client
        .send(AhpRequest {
            method: "POST".into(),
            uri: format!("{resource_base}/hooks"),
            headers: BTreeMap::new(),
            body: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"refreshed-ok");

    // Explicit Authorization header takes precedence and is not overwritten.
    let explicit = client
        .send(AhpRequest {
            method: "POST".into(),
            uri: format!("{resource_base}/hooks"),
            headers: BTreeMap::from([("Authorization".into(), "Bearer explicit-override".into())]),
            body: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(explicit.status, 200);
    assert_eq!(explicit.body, b"explicit-ok");

    as_handle.abort();
    res_handle.abort();
}

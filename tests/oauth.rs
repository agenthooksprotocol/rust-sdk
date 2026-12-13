#![cfg(all(feature = "oauth", feature = "axum"))]

#[path = "oauth/token_errors.rs"]
mod token_errors;

use agenthooksprotocol::{
    adapters::registered::{AuthChallenge, AuthContext, AuthProvider, AuthPurpose},
    auth::{
        AuthError, AuthErrorCode, AuthorizationManager, AuthorizationMetadata, AuthorizedClient,
        CLIENT_ASSERTION_TYPE_JWT_BEARER, ClientCredentialsConfig, ClientMetadata, CredentialStore,
        GRANT_TYPE_JWT_BEARER, GRANT_TYPE_TOKEN_EXCHANGE, InMemoryCredentialStore, JwtBearerConfig,
        JwtSigningAlgorithm, ProtectedResourceMetadata, StoredCredentials, TOKEN_TYPE_ID_JAG,
        TOKEN_TYPE_ID_TOKEN, TokenExchangeRequest, validate_redirect_uri,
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
    last_token_auth_header: Mutex<Option<String>>,
    expected_code_challenge: Mutex<Option<String>>,
    oidc_only: bool,
    cimd_supported: bool,
    omit_s256: bool,
    refresh_gate: tokio::sync::Mutex<()>,
    refresh_started: tokio::sync::Notify,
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
            "authorization_response_iss_parameter_supported": true,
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
                |State(st): State<Arc<MockAsState>>,
                 headers: axum::http::HeaderMap,
                 body: String| async move {
                    let call_num = st.token_calls.fetch_add(1, Ordering::SeqCst) + 1;
                    let params: HashMap<String, String> =
                        url::form_urlencoded::parse(body.as_bytes())
                            .into_owned()
                            .collect();
                    *st.last_token_form.lock().unwrap() = params.clone();
                    *st.last_token_auth_header.lock().unwrap() = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);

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
                        Some("refresh_token") => {
                            st.refresh_started.notify_one();
                            let _guard = st.refresh_gate.lock().await;
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "access_token": format!("refreshed-tok-{call_num}"),
                                    "token_type": "Bearer",
                                    "expires_in": 3600,
                                    "refresh_token": format!("rotated-refresh-{call_num}"),
                                    "scope": "hooks:read hooks:write",
                                })),
                            )
                        }
                        Some("client_credentials") => (
                            StatusCode::OK,
                            Json(json!({
                                "access_token": format!("cc-tok-{call_num}"),
                                "token_type": "Bearer",
                                "expires_in": 1800,
                                "scope": params.get("scope").cloned().unwrap_or_default(),
                            })),
                        ),
                        Some(GRANT_TYPE_JWT_BEARER) => (
                            StatusCode::OK,
                            Json(json!({
                                "access_token": format!("jwt-bearer-tok-{call_num}"),
                                "token_type": "Bearer",
                                "expires_in": 900,
                                "scope": params.get("scope").cloned().unwrap_or_default(),
                            })),
                        ),
                        Some(GRANT_TYPE_TOKEN_EXCHANGE) => {
                            let issued_type = params
                                .get("requested_token_type")
                                .cloned()
                                .unwrap_or_else(|| {
                                    "urn:ietf:params:oauth:token-type:access_token".into()
                                });
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "access_token": format!("exchanged-tok-{call_num}"),
                                    "issued_token_type": issued_type,
                                    "token_type": "N_A",
                                    "expires_in": 300,
                                    "scope": params.get("scope").cloned().unwrap_or_default(),
                                })),
                            )
                        }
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

    let manager =
        AuthorizationManager::new_allowing_private_addresses(format!("{base}/api/v1")).unwrap();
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
    let manager =
        AuthorizationManager::new_allowing_private_addresses("https://hooks.example/mcp").unwrap();
    let meta: AuthorizationMetadata = manager.discover_metadata(Some(&as_url)).await.unwrap();
    assert_eq!(meta.issuer, as_url);
    assert_eq!(meta.token_endpoint, format!("{as_url}/token"));
    h1.abort();

    assert_eq!(
        meta.authorization_response_iss_parameter_supported,
        Some(true)
    );
    assert_eq!(manager.authorization_metadata().await.as_ref(), Some(&meta));

    // PKCE capabilities constrain browser login, not machine grants.
    let (issuer, _, h2) = spawn_mock_as(false, false, true).await;
    let manager = manager.with_client_credentials("svc", Some("secret".into()));
    manager.discover_metadata(Some(&issuer)).await.unwrap();
    let err = manager
        .get_authorization_url(&[], "http://localhost:9000/cb")
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::InvalidMetadata(_)));
    // AuthProvider::credential requires a Send future.
    let request = manager.request_client_credentials_token(&[]);
    fn assert_send(_: &impl Send) {}
    assert_send(&request);
    request.await.unwrap();
    h2.abort();
}

#[tokio::test]
async fn client_registration_preregistered_cimd_and_dcr() {
    let (as_url, as_state, handle) = spawn_mock_as(false, true, false).await;
    let manager =
        AuthorizationManager::new_allowing_private_addresses("https://hooks.example/mcp").unwrap();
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

    let confidential = manager
        .register_client(ClientMetadata {
            client_id: Some(cimd.client_id),
            client_secret: Some("registered-secret".into()),
            token_endpoint_auth_method: Some("client_secret_post".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        confidential.client_secret.as_deref(),
        Some("registered-secret")
    );
    assert_eq!(
        confidential.token_endpoint_auth_method.as_deref(),
        Some("client_secret_post")
    );
    manager.request_client_credentials_token(&[]).await.unwrap();
    assert_eq!(
        as_state
            .last_token_form
            .lock()
            .unwrap()
            .get("client_secret")
            .map(String::as_str),
        Some("registered-secret")
    );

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

#[test]
fn explicit_resource_requires_an_absolute_uri_without_a_fragment() {
    for invalid in [
        "",
        "/hooks",
        "//hooks.example",
        "urn:example:a b",
        "urn:example:%zz",
        "https://hooks.example/#",
        "urn:example:a#b",
    ] {
        let manager = AuthorizationManager::new("https://hooks.example").unwrap();
        assert!(
            matches!(
                manager.with_resource_indicator(invalid),
                Err(AuthError::Configuration(_))
            ),
            "accepted {invalid:?}"
        );
    }
}

#[tokio::test]
async fn explicit_resource_is_preserved_across_grants_and_independent_of_discovery() {
    let (as_url, state, handle) = spawn_mock_as(false, false, false).await;
    let server = format!("{as_url}/hooks");
    let resource = "URN:example:Hooks%2fTeam";
    let manager = AuthorizationManager::new_allowing_private_addresses(&server)
        .unwrap()
        .with_resource_indicator(resource)
        .unwrap()
        .with_client_credentials("svc-client", Some("svc-secret".into()));
    assert_eq!(manager.server_url().as_str(), server);
    manager.discover_metadata(None).await.unwrap();

    let auth = manager
        .get_authorization_url(&["hooks:read"], "http://localhost:9000/cb")
        .await
        .unwrap();
    let url = url::Url::parse(&auth.url).unwrap();
    assert!(
        url.query_pairs()
            .any(|(k, v)| k == "resource" && v == resource)
    );

    let check_form = |grant: &str| {
        let form = state.last_token_form.lock().unwrap();
        assert_eq!(form["grant_type"], grant);
        assert_eq!(form["resource"], resource);
    };
    manager
        .exchange_code_for_token("auth-code-1", &auth.state)
        .await
        .unwrap();
    check_form("authorization_code");
    manager.refresh_token().await.unwrap();
    check_form("refresh_token");
    manager
        .request_client_credentials_token(&["hooks:admin"])
        .await
        .unwrap();
    check_form("client_credentials");
    handle.abort();
}

#[tokio::test]
async fn pkce_s256_authorization_exchange_refresh_and_credential_store() {
    let (as_url, as_state, handle) = spawn_mock_as(false, false, false).await;
    let store = Arc::new(InMemoryCredentialStore::new());
    let manager = AuthorizationManager::new_allowing_private_addresses("https://hooks.example")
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
        Some("https://hooks.example")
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
        Some("https://hooks.example")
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

    assert_eq!(
        as_state
            .last_token_form
            .lock()
            .unwrap()
            .get("resource")
            .map(String::as_str),
        Some("https://hooks.example")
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
async fn host_refresh_survives_waiter_cancellation_but_cannot_undo_logout() {
    let (issuer, state, server) = spawn_mock_as(false, false, false).await;
    let manager = Arc::new(
        AuthorizationManager::new_allowing_private_addresses("https://hooks.example").unwrap(),
    );
    manager.discover_metadata(Some(&issuer)).await.unwrap();
    let grant = StoredCredentials {
        client_id: "client".into(),
        refresh_token: Some("original".into()),
        issuer: Some(issuer),
        ..Default::default()
    };
    for generation in [Some(1), None, Some(2)] {
        let active = Arc::new(Mutex::new(Some((1, grant.clone()))));
        let store = active.clone();
        let gate = state.refresh_gate.lock().await;
        let task = manager.start_refresh(
            grant.clone(),
            tokio::time::Instant::now() + std::time::Duration::from_secs(10),
            move |replacement| async move {
                let mut current = store.lock().unwrap();
                let Some((1, credentials)) = current.as_mut() else {
                    return Err(AuthError::NotAuthorized);
                };
                *credentials = replacement;
                Ok(())
            },
        );
        tokio::select! {
            _ = state.refresh_started.notified() => (),
            result = task.wait() => panic!("unexpected early completion {result:?}"),
        }
        *active.lock().unwrap() = generation.map(|g| (g, grant.clone()));
        drop(gate);
        let result = task.wait().await;
        let stored = active.lock().unwrap().clone();
        if generation == Some(1) {
            result.unwrap();
            assert_eq!(
                stored.unwrap().1.refresh_token.as_deref(),
                Some("rotated-refresh-1")
            );
        } else {
            assert_eq!(result, Err(AuthError::NotAuthorized));
            assert_eq!(stored, generation.map(|g| (g, grant.clone())));
        }
    }
    manager
        .register_client(ClientMetadata {
            client_id: Some(grant.client_id.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
    for mismatched in [
        StoredCredentials {
            client_id: "other".into(),
            ..grant.clone()
        },
        StoredCredentials {
            issuer: Some("https://other.example".into()),
            ..grant.clone()
        },
        StoredCredentials {
            resource: Some("https://hooks.example/".into()),
            ..grant.clone()
        },
    ] {
        let task = manager.start_refresh(
            mismatched,
            tokio::time::Instant::now() + std::time::Duration::from_secs(10),
            |_| async { panic!("mismatched binding published") },
        );
        assert_eq!(task.wait().await, Err(AuthError::NotAuthorized));
    }
    let expired = manager.start_refresh(grant, tokio::time::Instant::now(), |_| async {
        panic!("expired publication")
    });
    assert!(expired.wait().await.is_err());
    assert_eq!(state.token_calls.load(Ordering::SeqCst), 3);
    server.abort();
}

#[tokio::test]
async fn refresh_deadline_and_owner_drop_cancel_pending_work() {
    use tokio::time::{Duration, Instant, timeout};
    let (issuer, state, server) = spawn_mock_as(false, false, false).await;
    let manager = Arc::new(
        AuthorizationManager::new_allowing_private_addresses("https://hooks.example").unwrap(),
    );
    manager.discover_metadata(Some(&issuer)).await.unwrap();
    let grant = StoredCredentials {
        client_id: "client".into(),
        refresh_token: Some("original".into()),
        issuer: Some(issuer),
        ..Default::default()
    };
    let gate = state.refresh_gate.lock().await;
    let task = manager.start_refresh(
        grant.clone(),
        Instant::now() + Duration::from_secs(1),
        |_| async { panic!("blocked exchange published") },
    );
    timeout(Duration::from_secs(5), state.refresh_started.notified())
        .await
        .unwrap();
    assert!(matches!(
        timeout(Duration::from_secs(5), task.wait()).await.unwrap(),
        Err(AuthError::Http(_))
    ));
    drop(gate);

    for shutdown in [false, true] {
        let (entered, publishing) = tokio::sync::oneshot::channel();
        let (release, blocked) = tokio::sync::oneshot::channel::<()>();
        let budget = Duration::from_secs(if shutdown { 30 } else { 1 });
        let task = manager.start_refresh(
            grant.clone(),
            Instant::now() + budget,
            move |_| async move {
                entered.send(()).unwrap();
                blocked.await.unwrap();
                Ok(())
            },
        );
        publishing.await.unwrap();
        if shutdown {
            drop(task);
        } else {
            assert!(matches!(
                timeout(Duration::from_secs(5), task.wait()).await.unwrap(),
                Err(AuthError::Http(_))
            ));
        }
        let mut release = release;
        timeout(Duration::from_secs(5), release.closed())
            .await
            .unwrap();
    }
    server.abort();
}

#[tokio::test]
async fn client_credentials_and_insufficient_scope_challenge() {
    let (as_url, as_state, handle) = spawn_mock_as(false, false, false).await;
    let manager = AuthorizationManager::new_allowing_private_addresses("https://hooks.example")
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
        Some("https://hooks.example")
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
        AuthorizationManager::new_allowing_private_addresses(format!("{resource_base}/hooks"))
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

// Test-only RSA-2048 and EC P-256 keypairs for RFC 7523 private_key_jwt verification.
const TEST_RSA_PRIVATE_PEM: &[u8] = b"\
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7P2CI2nekHe77
8uhe9chyb+tA9hjG6VaxfrDdIN7kxdi4WxAVNypdM+Mgylpg8Oq++7FgZOBaOqDp
uFLVQkQEIc7MI7R0Gzvd2Qy91fTDIT0azc1Fah3VSx9Z9fD2VGNZ+1gG3uPTNzBO
a1PXJutWD84Y00nlZn2yBwuaXkQ4IrdEWsdDNo0TBnfP9wbJj6ej8GjX/GkmdbzH
IJEdc3jhHbkOTE/OwLOR/Eh8w/fW+JmbJDU2Ed2Yrf3Sk8OkpCKRv43efPBmqdA3
eTuBCHAdgjR7Kp55hQw4B5USvOVZ3ZdrOnNSEEYsKHF8zBKJBuR50DMjiCGwhrrS
4dVCS5JhAgMBAAECggEAAy6QMQ3Sq1BIPQcjWbxq0T8DoWaihHwh7qw3dy/Vec++
32B0xSzbJHBQSMCyM87Zk7CVPWJuyY8Q0vKV6G0oLhB2V35if6KYLCyXDIFz7P5F
7+GqvlDk/DiQP31wFc+DTLElDXYrgEMCKCL8xBLePD0n2cDQEvzgipjst+J9iEf5
9a7RIH15JRNPpnOnwX1Mg1itx/fIt/iTYPGAJ1qgHB6mME8fj7dUdYbFXq4o7EDY
9hp2+M4Ln+kjAdR+v4YHuedNRxZbrB4QG73unmrettbky4LEkl2HDRTEkdEcVwDT
32Xsx54KJb1MyS5212WkkaWfFnUUgeGY2fJsec180QKBgQDlR9wBxpTh1E/2J6pg
ew/+NMaSZsFNqByofRR9nXwQoh6o4lFvjv4C44gUZntf8VO3QqvV0dn70s67948j
imzjS2/wg7zuzykNRNFeI2k1ovgyTPhHeCutXllvIPTkE7+B0wHf21JS9f7SlJdn
kh0any6xCZ8zoOIxaf3Gz7i03QKBgQDREYqdfsrSu7wWIdTDKRf9Q/rqI6JkRAvW
t7k5O3Bduwdrvy3cTTHUukcYjU/Pge7G2VR+0mY3mgWC6q/mXLMXI5gPIMDARpKQ
HVNrROnUZ+7aUdm+aq8X6PhS3WVuSIfuKHk0odiXsmuMtpKachbtfnxA4FOsyVrP
Pf6zcW7JVQKBgEFfcc1Xz49sN7hZquyDahXy+kM35Rm9Ox6XO0ZtprgfYVqJ3OpP
/QDZ2yzl43uBlXsFGXWHtf1lJ+jUNw3NJCrSkYIkLbRxgKT14DRVKGRQqS++XnQS
QXHXGuzimrCFKO9dOIWZRSm+Vf+4ukqfkIjMpkV4Ftpjntqz+9W52FJJAoGBALnY
PwDrob4cFgESh8AIOoPvNw+FJ6i7eE6hOKxwct1PETStWEX59O7lu6dOjoCmPqxS
qrKlsyl/56BNoJlFFAngoR3pfo4s7cHf37R+KOGglglKMyX6TbUSahO3LKARJ4wE
PGIV8KRAfSwzazSRcGIjSq6c+qSgxPFuaYf3sISVAoGANeHVIvpZdMe8nyTuYZh5
QJnr6jOWE/1rdqup1T5GlBrEy+kIjorRuW2uVFEcW4HAoDnHsbXtmKyMogB7mY09
/HcjKIiwvZCeZ0xYpRDgrLmG6iETnSh2MkwQhv/dCsxZZXrZKXXft2ghNkMdBnLx
27Z9L0cYhY5SYciSCJU+nws=
-----END PRIVATE KEY-----
";

const TEST_RSA_PUBLIC_PEM: &[u8] = b"\
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuz9giNp3pB3u+/LoXvXI
cm/rQPYYxulWsX6w3SDe5MXYuFsQFTcqXTPjIMpaYPDqvvuxYGTgWjqg6bhS1UJE
BCHOzCO0dBs73dkMvdX0wyE9Gs3NRWod1UsfWfXw9lRjWftYBt7j0zcwTmtT1ybr
Vg/OGNNJ5WZ9sgcLml5EOCK3RFrHQzaNEwZ3z/cGyY+no/Bo1/xpJnW8xyCRHXN4
4R25DkxPzsCzkfxIfMP31viZmyQ1NhHdmK390pPDpKQikb+N3nzwZqnQN3k7gQhw
HYI0eyqeeYUMOAeVErzlWd2XazpzUhBGLChxfMwSiQbkedAzI4ghsIa60uHVQkuS
YQIDAQAB
-----END PUBLIC KEY-----
";

const TEST_EC_PRIVATE_PEM: &[u8] = b"\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgs9FSY+IbYbZO7l+i
c1uxjOuOeDaL5/+e+dDxZ4/aqt+hRANCAARaZr2JdZ43BG1bfiHMhvYMqOlOMZPu
Q+1Vic3C1JCcjvZt5aQq8wQOvv32Y0csaXgZVF8A0KmVbPkS1JyIDYLS
-----END PRIVATE KEY-----
";

const TEST_EC_PUBLIC_PEM: &[u8] = b"\
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWma9iXWeNwRtW34hzIb2DKjpTjGT
7kPtVYnNwtSQnI72beWkKvMEDr799mNHLGl4GVRfANCplWz5EtSciA2C0g==
-----END PUBLIC KEY-----
";

#[tokio::test]
async fn private_key_jwt_rs256_and_es256_signature_verification() {
    let (as_url, as_state, handle) = spawn_mock_as(false, false, false).await;

    // 1. RS256 with default token_endpoint audience and kid.
    let rs256_cfg = ClientCredentialsConfig::PrivateKeyJwt {
        client_id: "workload-rs256".into(),
        signing_key: TEST_RSA_PRIVATE_PEM.to_vec(),
        signing_algorithm: JwtSigningAlgorithm::RS256,
        key_id: Some("rsa-key-1".into()),
        token_endpoint_audience: None,
        scopes: vec!["hooks:read".into()],
        resource: None,
    };
    assert!(!format!("{rs256_cfg:?}").contains("BEGIN PRIVATE KEY"));

    let rs_manager =
        AuthorizationManager::new_allowing_private_addresses("https://hooks.example/mcp")
            .unwrap()
            .with_client_credentials_config(rs256_cfg);
    rs_manager.discover_metadata(Some(&as_url)).await.unwrap();

    let rs_creds = rs_manager
        .request_client_credentials_token(&[])
        .await
        .unwrap();
    assert_eq!(rs_creds.access_token.as_deref(), Some("cc-tok-1"));
    assert_eq!(rs_creds.client_id, "workload-rs256");

    let form = as_state.last_token_form.lock().unwrap().clone();
    assert_eq!(
        form.get("grant_type").map(String::as_str),
        Some("client_credentials")
    );
    assert_eq!(
        form.get("client_assertion_type").map(String::as_str),
        Some(CLIENT_ASSERTION_TYPE_JWT_BEARER)
    );
    assert_eq!(
        form.get("resource").map(String::as_str),
        Some("https://hooks.example/mcp")
    );
    assert_eq!(form.get("scope").map(String::as_str), Some("hooks:read"));

    let rs_jwt = form.get("client_assertion").expect("client_assertion sent");
    let mut rs_val = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    rs_val.set_audience(&[format!("{as_url}/token")]);
    rs_val.set_issuer(&["workload-rs256"]);
    let decoded_rs = jsonwebtoken::decode::<Value>(
        rs_jwt,
        &jsonwebtoken::DecodingKey::from_rsa_pem(TEST_RSA_PUBLIC_PEM).unwrap(),
        &rs_val,
    )
    .expect("RS256 client_assertion must verify");
    assert_eq!(decoded_rs.header.kid.as_deref(), Some("rsa-key-1"));
    assert_eq!(decoded_rs.claims["iss"], "workload-rs256");
    assert_eq!(decoded_rs.claims["sub"], "workload-rs256");
    assert_eq!(decoded_rs.claims["aud"], format!("{as_url}/token"));
    assert!(
        decoded_rs.claims["jti"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    let iat = decoded_rs.claims["iat"].as_u64().unwrap();
    let exp = decoded_rs.claims["exp"].as_u64().unwrap();
    assert!(exp > iat && exp - iat <= 300);

    // 2. ES256 with custom token_endpoint_audience and resource override.
    let es256_cfg = ClientCredentialsConfig::PrivateKeyJwt {
        client_id: "workload-es256".into(),
        signing_key: TEST_EC_PRIVATE_PEM.to_vec(),
        signing_algorithm: JwtSigningAlgorithm::ES256,
        key_id: Some("ec-key-2".into()),
        token_endpoint_audience: Some("https://auth.custom.example".into()),
        scopes: vec!["hooks:default".into()],
        resource: Some("https://override.example/mcp".into()),
    };
    let es_manager =
        AuthorizationManager::new_allowing_private_addresses("https://hooks.example/mcp")
            .unwrap()
            .with_client_credentials_config(es256_cfg);
    es_manager.discover_metadata(Some(&as_url)).await.unwrap();

    let es_creds = es_manager
        .request_client_credentials_token(&["hooks:write"])
        .await
        .unwrap();
    assert_eq!(es_creds.access_token.as_deref(), Some("cc-tok-2"));
    assert_eq!(
        es_creds.resource.as_deref(),
        Some("https://override.example/mcp")
    );

    let es_form = as_state.last_token_form.lock().unwrap().clone();
    assert_eq!(
        es_form.get("resource").map(String::as_str),
        Some("https://override.example/mcp")
    );
    assert_eq!(
        es_form.get("scope").map(String::as_str),
        Some("hooks:write")
    );

    let es_jwt = es_form
        .get("client_assertion")
        .expect("ES256 client_assertion sent");
    let mut es_val = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
    es_val.set_audience(&["https://auth.custom.example"]);
    es_val.set_issuer(&["workload-es256"]);
    let decoded_es = jsonwebtoken::decode::<Value>(
        es_jwt,
        &jsonwebtoken::DecodingKey::from_ec_pem(TEST_EC_PUBLIC_PEM).unwrap(),
        &es_val,
    )
    .expect("ES256 client_assertion must verify");
    assert_eq!(decoded_es.header.kid.as_deref(), Some("ec-key-2"));
    assert_eq!(decoded_es.claims["aud"], "https://auth.custom.example");

    handle.abort();
}

#[tokio::test]
async fn jwt_bearer_clientless_and_with_client_auth() {
    let (as_url, as_state, handle) = spawn_mock_as(false, false, false).await;

    // 1. Clientless workload identity: no client_id, no client_secret, no Authorization header.
    let manager =
        AuthorizationManager::new_allowing_private_addresses("https://hooks.example/mcp").unwrap();
    manager.discover_metadata(Some(&as_url)).await.unwrap();

    let creds = manager
        .request_jwt_bearer_token("eyJ.workload.assertion", &["hooks:read"])
        .await
        .unwrap();
    assert_eq!(creds.access_token.as_deref(), Some("jwt-bearer-tok-1"));
    assert_eq!(
        manager.get_access_token().await.unwrap(),
        "jwt-bearer-tok-1"
    );

    let form = as_state.last_token_form.lock().unwrap().clone();
    assert_eq!(
        form.get("grant_type").map(String::as_str),
        Some(GRANT_TYPE_JWT_BEARER)
    );
    assert_eq!(
        form.get("assertion").map(String::as_str),
        Some("eyJ.workload.assertion")
    );
    assert_eq!(
        form.get("resource").map(String::as_str),
        Some("https://hooks.example/mcp")
    );
    assert_eq!(form.get("scope").map(String::as_str), Some("hooks:read"));
    assert!(!form.contains_key("client_id"));
    assert!(as_state.last_token_auth_header.lock().unwrap().is_none());

    // 2. With JwtBearerConfig (optional client auth + default scopes + resource override).
    let cfg = JwtBearerConfig {
        client_id: Some("ema-client".into()),
        client_secret: Some("ema-secret".into()),
        scopes: vec!["hooks:read".into(), "hooks:write".into()],
        resource: Some("https://ema.example/api".into()),
    };
    assert!(!format!("{cfg:?}").contains("ema-secret"));

    let manager_with_cfg =
        AuthorizationManager::new_allowing_private_addresses("https://hooks.example/mcp")
            .unwrap()
            .with_jwt_bearer_config(cfg);
    manager_with_cfg
        .discover_metadata(Some(&as_url))
        .await
        .unwrap();

    let creds2 = manager_with_cfg
        .request_jwt_bearer_token("eyJ.id-jag.assertion", &[])
        .await
        .unwrap();
    assert_eq!(creds2.access_token.as_deref(), Some("jwt-bearer-tok-2"));
    assert_eq!(creds2.client_id, "ema-client");

    let form2 = as_state.last_token_form.lock().unwrap().clone();
    assert_eq!(
        form2.get("resource").map(String::as_str),
        Some("https://ema.example/api")
    );
    assert_eq!(
        form2.get("scope").map(String::as_str),
        Some("hooks:read hooks:write")
    );
    let auth_hdr = as_state.last_token_auth_header.lock().unwrap().clone();
    assert!(
        auth_hdr.as_deref().is_some_and(|h| h.starts_with("Basic ")),
        "expected HTTP Basic auth header, got {auth_hdr:?}"
    );

    handle.abort();
}

#[tokio::test]
async fn rfc8693_token_exchange_and_id_jag_ema_flow() {
    let (as_url, as_state, handle) = spawn_mock_as(false, false, false).await;

    let manager = AuthorizationManager::new_allowing_private_addresses("https://hooks.example/mcp")
        .unwrap()
        .with_client_credentials("ema-app", Some("ema-secret".into()));
    manager.discover_metadata(Some(&as_url)).await.unwrap();

    // Actor token validation: actor_token without actor_token_type fails closed.
    let mut bad_req = TokenExchangeRequest::new("subj-tok", TOKEN_TYPE_ID_TOKEN);
    bad_req.actor_token = Some("actor-tok".into());
    assert!(matches!(
        manager.exchange_token(bad_req).await.unwrap_err(),
        AuthError::Configuration(_)
    ));

    // Step 1 (EMA / ID-JAG): Exchange IdP ID token for an ID-JAG via RFC 8693.
    let mut req = TokenExchangeRequest::new("idp-id-token-xyz", TOKEN_TYPE_ID_TOKEN);
    req.requested_token_type = Some(TOKEN_TYPE_ID_JAG.into());
    req.audience = Some(as_url.clone());
    req.resource = Some("https://hooks.example/mcp".into());
    req.actor_token = Some("act-jwt-1".into());
    req.actor_token_type = Some("urn:ietf:params:oauth:token-type:jwt".into());
    req.scopes = vec!["hooks:read".into()];
    assert!(!format!("{req:?}").contains("idp-id-token-xyz"));
    assert!(!format!("{req:?}").contains("act-jwt-1"));

    let exchanged = manager.exchange_token(req).await.unwrap();
    assert_eq!(exchanged.access_token, "exchanged-tok-1");
    assert_eq!(
        exchanged.issued_token_type.as_deref(),
        Some(TOKEN_TYPE_ID_JAG)
    );
    assert!(!format!("{exchanged:?}").contains("exchanged-tok-1"));

    let form = as_state.last_token_form.lock().unwrap().clone();
    assert_eq!(
        form.get("grant_type").map(String::as_str),
        Some(GRANT_TYPE_TOKEN_EXCHANGE)
    );
    assert_eq!(
        form.get("subject_token").map(String::as_str),
        Some("idp-id-token-xyz")
    );
    assert_eq!(
        form.get("subject_token_type").map(String::as_str),
        Some(TOKEN_TYPE_ID_TOKEN)
    );
    assert_eq!(
        form.get("requested_token_type").map(String::as_str),
        Some(TOKEN_TYPE_ID_JAG)
    );
    assert_eq!(
        form.get("actor_token").map(String::as_str),
        Some("act-jwt-1")
    );
    assert_eq!(
        form.get("actor_token_type").map(String::as_str),
        Some("urn:ietf:params:oauth:token-type:jwt")
    );
    assert_eq!(
        form.get("audience").map(String::as_str),
        Some(as_url.as_str())
    );
    assert_eq!(
        form.get("resource").map(String::as_str),
        Some("https://hooks.example/mcp")
    );
    assert_eq!(form.get("scope").map(String::as_str), Some("hooks:read"));

    // Step 2 (EMA / ID-JAG): Present the ID-JAG to the AS via RFC 7523 jwt-bearer grant.
    let final_creds = manager
        .request_jwt_bearer_token(&exchanged.access_token, &["hooks:read"])
        .await
        .unwrap();
    assert_eq!(
        final_creds.access_token.as_deref(),
        Some("jwt-bearer-tok-2")
    );
    assert_eq!(
        as_state
            .last_token_form
            .lock()
            .unwrap()
            .get("assertion")
            .map(String::as_str),
        Some("exchanged-tok-1")
    );

    handle.abort();
}

#[tokio::test]
async fn ssrf_guard_blocks_private_and_http_by_default_and_allows_opt_in() {
    // 1. AuthorizationManager::new enforces SSRF guard by default.
    for blocked in [
        "http://hooks.example/mcp",
        "http://127.0.0.1:8080/mcp",
        "https://127.0.0.1/mcp",
        "https://localhost/mcp",
        "https://sub.localhost/mcp",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/mcp",
        "https://172.16.0.1/mcp",
        "https://192.168.1.1/mcp",
        "https://[::1]/mcp",
        "https://[fe80::1]/mcp",
        "https://[fc00::1]/mcp",
        "https://[::ffff:169.254.169.254]/mcp",
    ] {
        let err = match AuthorizationManager::new(blocked) {
            Ok(_) => panic!("AuthorizationManager::new must reject {blocked}"),
            Err(err) => err,
        };
        assert!(
            matches!(err, AuthError::UntrustedEndpoint(_)),
            "expected UntrustedEndpoint for {blocked}, got {err:?}"
        );
        let hook_err: agenthooksprotocol::client::HookError = err.into();
        assert_eq!(
            hook_err.auth_code(),
            Some(AuthErrorCode::UntrustedDestination)
        );
    }

    // 2. Public HTTPS server_url succeeds, and still blocks SSRF targets on discovered endpoints.
    let manager = AuthorizationManager::new("https://hooks.example/mcp").unwrap();
    assert!(!manager.allows_private_addresses());

    for malicious_url in [
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/.well-known/oauth-protected-resource",
        "http://127.0.0.1:8080/.well-known/oauth-protected-resource",
        "http://auth.example/.well-known/oauth-protected-resource",
    ] {
        let prm_err = manager
            .discover_protected_resource_metadata(Some(malicious_url))
            .await
            .unwrap_err();
        assert!(
            matches!(prm_err, AuthError::UntrustedEndpoint(_)),
            "PRM discovery must block {malicious_url}, got {prm_err:?}"
        );
    }

    for malicious_issuer in [
        "https://169.254.169.254",
        "https://10.0.0.1",
        "https://127.0.0.1",
        "http://auth.example",
    ] {
        let as_err = manager
            .discover_metadata(Some(malicious_issuer))
            .await
            .unwrap_err();
        assert!(
            matches!(as_err, AuthError::UntrustedEndpoint(_)),
            "AS discovery must block {malicious_issuer}, got {as_err:?}"
        );
    }

    // 3. Explicit opt-in allows local/private http:// endpoints.
    let local =
        AuthorizationManager::new_allowing_private_addresses("http://127.0.0.1:8080/mcp").unwrap();
    assert!(local.allows_private_addresses());
}

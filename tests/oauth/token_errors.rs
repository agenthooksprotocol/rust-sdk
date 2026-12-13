use super::{
    AuthError, AuthErrorCode, AuthorizationManager, InMemoryCredentialStore, StoredCredentials,
    TOKEN_TYPE_ID_TOKEN, TokenExchangeRequest,
};
use agenthooksprotocol::client::HookError;
use axum::{
    Json, Router,
    http::{StatusCode, header::RETRY_AFTER},
    routing::{get, post},
};
use std::sync::Arc;
use tokio::net::TcpListener;

async fn manager(
    status: u16,
    retry_after: &'static str,
    body: &'static str,
) -> (AuthorizationManager, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let metadata =
        serde_json::json!({"issuer": issuer, "token_endpoint": format!("{issuer}/token")});
    let router = Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(move || async move { ([("connection", "close")], Json(metadata)) }),
        )
        .route(
            "/token",
            post(move || async move {
                (
                    StatusCode::from_u16(status).unwrap(),
                    [(RETRY_AFTER, retry_after)],
                    body,
                )
            }),
        );
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let store = InMemoryCredentialStore::with_credentials(StoredCredentials {
        client_id: "client".into(),
        refresh_token: Some("refresh".into()),
        ..Default::default()
    });
    let manager = AuthorizationManager::new_allowing_private_addresses(&issuer)
        .unwrap()
        .with_client_credentials("client", Some("secret".into()))
        .with_credential_store(Arc::new(store));
    manager.discover_metadata(Some(&issuer)).await.unwrap();
    (manager, server)
}

const BODY: &str = r#"{"error":"invalid_grant","error_description":"sensitive"}"#;

#[tokio::test]
async fn refresh_distinguishes_rejection_from_temporary_failure() {
    for (status, code) in [
        (400, AuthErrorCode::RefreshRejected),
        (429, AuthErrorCode::ProviderFailed),
        (503, AuthErrorCode::ProviderFailed),
    ] {
        let (client, _server) = manager(status, "30", BODY).await;
        let err = client.refresh_token().await.unwrap_err();
        assert_eq!(
            err,
            AuthError::TokenEndpoint {
                status,
                retry_after: Some("30".into()),
                error: Some("invalid_grant".into()),
                refresh: true,
            }
        );
        assert!(!format!("{err} {err:?}").contains("sensitive"));
        assert_eq!(HookError::from(err).auth_code(), Some(code));
    }
}

#[tokio::test]
async fn custom_exchange_preserves_http_date_without_description() {
    let date = "Wed, 21 Oct 2015 07:28:00 GMT";
    let (client, _server) = manager(400, date, BODY).await;
    let err = client
        .exchange_token(TokenExchangeRequest::new("subject", TOKEN_TYPE_ID_TOKEN))
        .await
        .unwrap_err();
    assert_eq!(
        err,
        AuthError::TokenEndpoint {
            status: 400,
            retry_after: Some(date.into()),
            error: Some("invalid_grant".into()),
            refresh: false,
        }
    );
    assert_eq!(
        HookError::from(err).auth_code(),
        Some(AuthErrorCode::AccessDenied)
    );
}

#[tokio::test]
async fn transport_failure_remains_retryable() {
    let (manager, server) = manager(503, "5", BODY).await;
    server.abort();
    let _ = server.await;
    let err = manager.refresh_token().await.unwrap_err();
    assert!(matches!(err, AuthError::Http(_)));
    assert_eq!(
        HookError::from(err).auth_code(),
        Some(AuthErrorCode::ProviderFailed)
    );
}

#[tokio::test]
async fn client_credentials_discards_non_json_error_body() {
    let (client, _server) = manager(502, "5", "sensitive").await;
    let err = client
        .request_client_credentials_token(&[])
        .await
        .unwrap_err();
    assert_eq!(
        err,
        AuthError::TokenEndpoint {
            status: 502,
            retry_after: Some("5".into()),
            error: None,
            refresh: false,
        }
    );
    assert_eq!(
        HookError::from(err).auth_code(),
        Some(AuthErrorCode::ProviderFailed)
    );
}

#[tokio::test]
async fn temporary_codes_are_not_terminal_rejections() {
    for body in [
        r#"{"error":"temporarily_unavailable"}"#,
        r#"{"error":"vendor_throttle","error_description":"invalid_client"}"#,
    ] {
        let (client, _server) = manager(400, "10", body).await;
        let err = client.refresh_token().await.unwrap_err();
        assert_eq!(
            HookError::from(err).auth_code(),
            Some(AuthErrorCode::ProviderFailed)
        );
    }
}

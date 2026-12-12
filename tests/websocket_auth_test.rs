mod common;

use common::{receive, TestServer, JWT_SECRET, TIMEOUT};
use futures_util::StreamExt;
use rusty_socks::auth::token::{Claims, TokenManager};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;

#[tokio::test]
async fn test_anonymous_connection() {
    let server = TestServer::start().await;
    let mut client = server.connect(None).await;
    let data = receive(&mut client).await;
    assert_eq!(data["type"], "connected");
    assert_eq!(data["authenticated"], false);
    assert!(data["client_id"].is_string());
}

#[tokio::test]
async fn test_authenticated_connection() {
    let server = TestServer::start().await;
    let claims = Claims::new("test-user-id".into(), "testuser".into(), None).unwrap();
    let token = TokenManager::new(JWT_SECRET)
        .generate_token(&claims)
        .unwrap();
    let mut client = server.connect(Some(&token)).await;
    let data = receive(&mut client).await;
    assert_eq!(data["type"], "connected");
    assert_eq!(data["authenticated"], true);
    assert_eq!(data["username"], "testuser");
    assert_eq!(data["client_id"], "test-user-id");
}

async fn assert_rejected(token: &str) {
    let server = TestServer::start().await;
    let mut client = server.connect(Some(token)).await;
    let data = receive(&mut client).await;
    assert_eq!(data["type"], "error");
    assert_eq!(data["message"], "Authentication failed");
    let close = timeout(TIMEOUT, client.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(close, Message::Close(Some(frame)) if u16::from(frame.code) == 1008));
}

#[tokio::test]
async fn test_invalid_token_rejection() {
    assert_rejected("invalid.token.here").await;
}

#[tokio::test]
async fn test_expired_token_rejection() {
    let mut claims = Claims::new("test-user-id".into(), "testuser".into(), None).unwrap();
    claims.iat -= 7200;
    claims.nbf = claims.iat;
    claims.exp = claims.iat + 3600;
    let token = TokenManager::new(JWT_SECRET)
        .generate_token(&claims)
        .unwrap();
    assert_rejected(&token).await;
}

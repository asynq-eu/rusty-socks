mod common;

use common::{receive, TestServer, TIMEOUT};
use futures_util::SinkExt;
use serde_json::json;
use tokio_tungstenite::tungstenite::Message;

#[tokio::test]
async fn test_websocket_connection_and_messaging() {
    let server = TestServer::start().await;
    let mut client = server.connect(None).await;
    assert_eq!(receive(&mut client).await["type"], "connected");

    let request = json!({ "type": "list_rooms" });
    client
        .send(Message::Text(request.to_string()))
        .await
        .unwrap();
    let reply = receive(&mut client).await;
    assert_eq!(reply["type"], "room_list");
    assert!(reply["rooms"]
        .as_array()
        .unwrap()
        .iter()
        .any(|room| room["name"] == "lobby"));
    client.close(None).await.unwrap();
}

#[tokio::test]
async fn test_server_health_endpoint() {
    let server = TestServer::start().await;
    let response = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .get(format!("http://{}/health", server.addr))
        .timeout(TIMEOUT)
        .send()
        .await
        .unwrap();
    assert!(response.status().is_success());
    assert_eq!(response.text().await.unwrap(), "OK");
}

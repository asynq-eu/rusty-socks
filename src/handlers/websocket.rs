use futures_util::sink::SinkExt;
use futures_util::stream::StreamExt;
use log::{debug, error, info};
use serde_json;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::timeout;
use uuid::Uuid;
use warp::ws::{Message, WebSocket};

use crate::auth::token::TokenManager;
use crate::core::message::SocketMessage;
use crate::core::{MessageHandler, SharedServerManager};
use crate::handlers::auth::authenticate_connection;

/// Guard that calls `unregister_ip_connection` when dropped (e.g. on any return path or panic).
/// Uses `tokio::spawn` in `Drop` because `Drop` cannot be async.
struct IpConnectionGuard {
    server_manager: SharedServerManager,
    ip: IpAddr,
}

impl Drop for IpConnectionGuard {
    fn drop(&mut self) {
        let server_manager = self.server_manager.clone();
        let ip = self.ip;
        tokio::spawn(async move {
            server_manager.unregister_ip_connection(ip).await;
        });
    }
}

// Handle a WebSocket connection
pub async fn handle_ws_client(
    ws: WebSocket,
    server_manager: SharedServerManager,
    token: Option<String>,
    token_manager: Arc<TokenManager>,
    config: Arc<crate::config::ServerConfig>,
    client_ip: IpAddr,
) {
    let _ip_guard = IpConnectionGuard {
        server_manager: server_manager.clone(),
        ip: client_ip,
    };

    let (mut ws_tx, mut ws_rx) = ws.split();

    // Authenticate the connection
    let user =
        match authenticate_connection(token, &token_manager, config.allow_anonymous_access).await {
            Ok(user_opt) => {
                if let Some(u) = user_opt {
                    info!("Authenticated user: {}", u.username);
                    Some(u)
                } else {
                    info!("Anonymous connection");
                    None
                }
            }
            Err(e) => {
                // Log authentication failure with limited detail for security
                info!("Authentication failed for connection: invalid token");
                debug!("Authentication error details: {}", e);

                // Send generic error message to client (no detailed error info)
                let error_msg = serde_json::json!({
                    "type": "error",
                    "message": "Authentication failed"
                });
                let _ = timeout(Duration::from_secs(1), async {
                    ws_tx.send(Message::text(error_msg.to_string())).await?;
                    ws_tx
                        .send(Message::close_with(1008u16, "Authentication failed"))
                        .await
                })
                .await;
                return;
            }
        };

    // Generate client ID (use user ID if authenticated, otherwise generate new one)
    let client_id = user
        .as_ref()
        .map(|u| u.id.clone())
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let queue = match server_manager
        .register_socket(client_id.clone(), user.clone(), client_ip)
        .await
    {
        Ok(queue) => queue,
        Err(e) => {
            debug!("Client registration error for {}: {}", client_id, e);
            return;
        }
    };
    info!("Client connected: {}", client_id);

    // Send a welcome message to the client
    let welcome_data = if let Some(user) = &user {
        serde_json::json!({
            "type": "connected",
            "client_id": client_id.clone(),
            "authenticated": true,
            "username": user.username,
            "global_role": user.global_role
        })
    } else {
        serde_json::json!({
            "type": "connected",
            "client_id": client_id.clone(),
            "authenticated": false
        })
    };

    let write = async {
        ws_tx.send(Message::text(welcome_data.to_string())).await?;
        match server_manager.get_recent_messages(10).await {
            Ok(messages) => {
                for msg in messages {
                    match serde_json::to_string(&SocketMessage::Chat(msg)) {
                        Ok(text) => ws_tx.send(Message::text(text)).await?,
                        Err(e) => debug!("Failed to serialize recent message: {}", e),
                    }
                }
            }
            Err(e) => debug!("Failed to get recent messages: {}", e),
        }
        loop {
            if let Err(e) = ws_tx.send(queue.recv().await).await {
                break Err::<(), _>(e);
            }
        }
    };

    let read = async {
        let handler = MessageHandler::new(server_manager.clone());
        while let Some(result) = ws_rx.next().await {
            let msg = result?;
            if msg.is_close() {
                break;
            }
            if msg.is_text() {
                if let Ok(text) = msg.to_str() {
                    if let Err(e) = handler.handle_client_message(&client_id, text).await {
                        debug!("Message handling error from {}: {}", client_id, e);
                    }
                }
            } else if msg.is_binary() || msg.is_ping() || msg.is_pong() {
                server_manager.record_activity(&client_id);
            }
        }
        Ok::<(), warp::Error>(())
    };

    let overflow = tokio::select! {
        biased;
        _ = queue.overflowed() => true,
        result = write => {
            if let Err(e) = result {
                error!("Failed to send WebSocket message: {}", e);
            }
            false
        }
        result = read => {
            if let Err(e) = result {
                debug!("WebSocket connection error: {}", e);
            }
            false
        }
    };

    // Cleanup on disconnect
    if let Err(e) = server_manager.unregister_socket(&client_id, &queue).await {
        info!("Failed to cleanup client: connection cleanup error");
        debug!("Cleanup error for client {}: {}", client_id, e);
    } else {
        info!("Client disconnected successfully");
        debug!("Client {} disconnected", client_id);
        info!(
            "Current connections: {}",
            server_manager.connection_count().await
        );
    }

    if overflow {
        let close = Message::close_with(1013u16, "Outbound queue full");
        let _ = timeout(Duration::from_secs(1), ws_tx.send(close)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{core::ServerManager, ServerConfig};
    use tokio::sync::mpsc;
    use tokio_tungstenite::{connect_async, tungstenite::Message as Frame};
    use warp::Filter;

    #[tokio::test]
    async fn full_queue_closes_only_the_slow_client() {
        let server = Arc::new(ServerManager::new());
        let manager = server.clone();
        let routes = warp::ws().map(move |ws: warp::ws::Ws| {
            let mut config = ServerConfig::for_testing();
            config.allow_anonymous_access = true;
            let tokens = Arc::new(TokenManager::new(&config.jwt_secret));
            ws.on_upgrade({
                let manager = manager.clone();
                move |socket| {
                    handle_ws_client(
                        socket,
                        manager,
                        None,
                        tokens,
                        Arc::new(config),
                        "127.0.0.1".parse().unwrap(),
                    )
                }
            })
        });
        let (addr, run) = warp::serve(routes).bind_ephemeral(([127, 0, 0, 1], 0));
        let listener = tokio::spawn(run);
        let (mut slow, _) = connect_async(format!("ws://{addr}/")).await.unwrap();
        let welcome = slow.next().await.unwrap().unwrap();
        let data: serde_json::Value = serde_json::from_str(welcome.to_text().unwrap()).unwrap();
        let id = data["client_id"].as_str().unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        server
            .register_anonymous_user("fast-user".into(), tx, addr.ip())
            .await
            .unwrap();

        for _ in 0..64 {
            assert!(server.send_to_user(id, "queued").await.unwrap());
        }
        assert!(!server.send_to_user(id, "overflow").await.unwrap());
        assert!(server.send_to_user("fast-user", "delivered").await.unwrap());
        assert_eq!(rx.recv().await.unwrap().to_str().unwrap(), "delivered");

        let close = timeout(Duration::from_secs(2), slow.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let Frame::Close(Some(frame)) = close else {
            panic!("expected close frame")
        };
        assert_eq!(u16::from(frame.code), 1013);
        assert_eq!(server.connection_count().await, 1);
        listener.abort();
    }
}

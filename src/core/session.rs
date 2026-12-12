use log::{debug, error};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Weak;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use warp::ws::Message as WsMessage;

use crate::auth::user::User;
use crate::core::connection::Connection;
use crate::core::outbound::{Delivery, Outbound};
use crate::core::message::SocketMessage;
use crate::error::Result;
use crate::storage::{self, message_store};

pub(crate) enum Session {
    External(Connection),
    Socket {
        queue: Weak<Outbound>,
        user: Option<User>,
        client_ip: IpAddr,
        last_activity: Instant,
    },
}

impl Session {
    pub(crate) fn send(&self, message: WsMessage, delivery: Delivery) -> bool {
        match self {
            Self::External(conn) => conn.sender.send(message).is_ok(),
            Self::Socket { queue, .. } => queue.upgrade().is_some_and(|q| q.send(message, delivery)),
        }
    }

    pub(crate) fn user(&self) -> Option<&User> {
        match self {
            Self::External(conn) => conn.user.as_ref(),
            Self::Socket { user, .. } => user.as_ref(),
        }
    }

    pub(crate) fn ip(&self) -> IpAddr {
        match self {
            Self::External(conn) => conn.client_ip,
            Self::Socket { client_ip, .. } => *client_ip,
        }
    }

    fn expired(&self, timeout: Duration) -> bool {
        match self {
            Self::External(conn) => conn.sender.is_closed() && conn.is_stale(timeout),
            Self::Socket { queue, last_activity, .. } => {
                queue.strong_count() == 0 && last_activity.elapsed() > timeout
            }
        }
    }
}

// Manages multiple client connections and their state
pub struct SessionManager {
    connections: HashMap<String, Session>,
    message_store: Option<storage::message_store::SharedMessageStore>,
}

impl SessionManager {
    pub fn new() -> Self {
        Self {
            connections: HashMap::new(),
            message_store: None,
        }
    }

    // Set the message store
    pub fn set_message_store(&mut self, message_store: storage::message_store::SharedMessageStore) {
        self.message_store = Some(message_store);
    }

    // Get the message store
    pub fn get_message_store(&self) -> Option<&storage::message_store::SharedMessageStore> {
        self.message_store.as_ref()
    }

    /// Store a message in the message store (async).
    pub async fn store_message(&self, message: crate::core::message::Message) -> Result<bool> {
        if let Some(store) = &self.message_store {
            message_store::add_message_async(store, message).await;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    // Parameterized constructor (controls the way store is injected)
    pub fn with_message_store(message_store: storage::message_store::SharedMessageStore) -> Self {
        Self {
            connections: HashMap::new(),
            message_store: Some(message_store),
        }
    }

    /// Get recent messages from the message store (async).
    pub async fn get_recent_messages(&self, limit: usize) -> Result<Vec<crate::core::message::Message>> {
        if let Some(store) = &self.message_store {
            Ok(message_store::recent_messages_async(store, limit).await)
        } else {
            Ok(Vec::new())
        }
    }

    pub(crate) fn insert(&mut self, id: String, session: Session) {
        self.connections.insert(id, session);
    }

    pub(crate) fn session(&self, id: &str) -> Option<&Session> {
        self.connections.get(id)
    }

    pub(crate) fn record_activity(&mut self, id: &str) {
        match self.connections.get_mut(id) {
            Some(Session::External(conn)) => conn.update_ping(),
            Some(Session::Socket { last_activity, .. }) => *last_activity = Instant::now(),
            None => {}
        }
    }

    // Register a new client connection
    pub fn register(&mut self, id: String, sender: mpsc::UnboundedSender<WsMessage>, client_ip: std::net::IpAddr) -> Result<()> {
        let connection = Connection::with_id(id.clone(), sender, client_ip);
        self.insert(connection.id.clone(), Session::External(connection));
        debug!("Client registered: {} from IP {}", id, client_ip);
        Ok(())
    }

    // Register an authenticated client connection
    pub fn register_authenticated(
        &mut self,
        user: crate::auth::user::User,
        sender: mpsc::UnboundedSender<WsMessage>,
        client_ip: std::net::IpAddr,
    ) -> Result<()> {
        let connection = Connection::authenticated(user.clone(), sender, client_ip);
        self.insert(connection.id.clone(), Session::External(connection));
        debug!(
            "Authenticated client registered: {} ({}) from IP {}",
            user.id, user.username, client_ip
        );
        Ok(())
    }

    // Get connection by ID
    pub fn get_connection(&self, id: &str) -> Option<&Connection> {
        match self.session(id)? {
            Session::External(conn) => Some(conn),
            Session::Socket { .. } => None,
        }
    }

    // Get mutable connection by ID
    pub fn get_connection_mut(&mut self, id: &str) -> Option<&mut Connection> {
        match self.connections.get_mut(id)? {
            Session::External(conn) => Some(conn),
            Session::Socket { .. } => None,
        }
    }

    // Remove a client connection
    pub fn unregister(&mut self, id: &str) -> Result<bool> {
        let was_present = self.connections.remove(id).is_some();
        if was_present {
            debug!("Client unregistered: {}", id);
        }
        Ok(was_present)
    }
    
    // Get user information (username) for display purposes
    pub fn get_user_info(&self, user_id: &str) -> Option<String> {
        // Return a placeholder since we don't store user data in sessions
        // Integrate with proper user storage/authentication system in production
        if self.connections.contains_key(user_id) {
            Some(format!("User_{:.8}", user_id))
        } else {
            None
        }
    }

    // Broadcast a message to all connected clients
    pub fn broadcast(&self, message: &SocketMessage, sender_id: &str) -> usize {
        let message_str = match serde_json::to_string(message) {
            Ok(s) => s,
            Err(e) => {
                error!("Failed to serialize message: {}", e);
                return 0;
            }
        };
        let ws_message = WsMessage::text(message_str);

        let mut success_count = 0;

        for (id, connection) in &self.connections {
            // Don't send the message back to its sender
            if id != sender_id {
                if connection.send(ws_message.clone(), Delivery::Required) {
                    success_count += 1;
                }
            }
        }

        success_count
    }

    // Get current clients count
    pub fn client_count(&self) -> usize {
        self.connections.len()
    }

    /// Check for stale connections and return their IDs
    pub fn check_stale_connections(&self, timeout: std::time::Duration) -> Vec<String> {
        self.connections
            .iter()
            .filter(|(_, conn)| conn.expired(timeout))
            .map(|(id, _)| id.clone())
            .collect()
    }
}

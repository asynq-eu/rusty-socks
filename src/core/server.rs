//! Integrated server service that coordinates sessions and rooms

use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::interval;
use warp::ws::Message as WsMessage;

use crate::auth::user::User;
use crate::config::OutboundConfig;
use crate::core::outbound::{Delivery, Outbound};
use crate::core::connection::Connection;
use crate::core::multi_tier_rate_limiter::{MultiTierRateLimiter, UserTier, OperationType};
use crate::core::rate_limiter::RateLimiterManager;
use crate::core::room::RoomManager;
use crate::core::session::{Session, SessionManager};
use crate::error::{Result, RustySocksError};
use crate::storage::message_store::SharedMessageStore;

/// Integrated server service that manages sessions and rooms together
pub struct ServerManager {
    sessions: RwLock<SessionManager>,
    rooms: RoomManager,
    rate_limiter: Arc<RateLimiterManager>,
    multi_tier_rate_limiter: Arc<MultiTierRateLimiter>,
    outbound: OutboundConfig,
}

impl ServerManager {
    /// Create a new server manager
    pub fn new() -> Self {
        // Default rate limits
        let rate_limiter = Arc::new(RateLimiterManager::new(10, 60));
        
        // Create multi-tier rate limiter
        let multi_tier_rate_limiter = Arc::new(MultiTierRateLimiter::new());
        multi_tier_rate_limiter.clone().start_cleanup_task();
        
        Self {
            sessions: RwLock::new(SessionManager::new()),
            rooms: RoomManager::new(),
            rate_limiter,
            multi_tier_rate_limiter,
            outbound: OutboundConfig::default(),
        }
    }

    /// Create with message store
    pub fn with_message_store(message_store: SharedMessageStore) -> Self {
        // Default rate limits
        let rate_limiter = Arc::new(RateLimiterManager::new(10, 60));
        
        // Create multi-tier rate limiter
        let multi_tier_rate_limiter = Arc::new(MultiTierRateLimiter::new());
        multi_tier_rate_limiter.clone().start_cleanup_task();
        
        Self {
            sessions: RwLock::new(SessionManager::with_message_store(message_store)),
            rooms: RoomManager::new(),
            rate_limiter,
            multi_tier_rate_limiter,
            outbound: OutboundConfig::default(),
        }
    }
    
    /// Create with rate limiting configuration
    pub fn with_rate_limits(max_connections_per_ip: usize, max_messages_per_minute: u32) -> Self {
        let rate_limiter = Arc::new(RateLimiterManager::new(max_connections_per_ip, max_messages_per_minute));
        
        // Start cleanup task
        rate_limiter.clone().start_cleanup_task();
        
        // Create multi-tier rate limiter
        let multi_tier_rate_limiter = Arc::new(MultiTierRateLimiter::new());
        multi_tier_rate_limiter.clone().start_cleanup_task();
        
        Self {
            sessions: RwLock::new(SessionManager::new()),
            rooms: RoomManager::new(),
            rate_limiter,
            multi_tier_rate_limiter,
            outbound: OutboundConfig::default(),
        }
    }

    fn sessions(&self) -> RwLockReadGuard<'_, SessionManager> {
        self.sessions.read().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn sessions_mut(&self) -> RwLockWriteGuard<'_, SessionManager> {
        self.sessions.write().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn with_outbound_config(mut self, config: OutboundConfig) -> Self {
        self.outbound = config;
        self
    }

    async fn register(&self, id: String, session: Session) -> Result<()> {
        let mut rooms = self.rooms.state.write().await;
        let mut sessions = self.sessions_mut();
        rooms.join(id.clone(), self.rooms.default_room_id().to_string())?;
        sessions.insert(id, session);
        Ok(())
    }

    pub(crate) async fn register_socket(
        &self,
        id: String,
        user: Option<User>,
        client_ip: std::net::IpAddr,
    ) -> Result<Arc<Outbound>> {
        let queue = Arc::new(Outbound::new(self.outbound));
        let session = Session::Socket {
            queue: Arc::downgrade(&queue),
            user,
            client_ip,
            last_activity: std::time::Instant::now(),
        };
        self.register(id, session).await?;
        Ok(queue)
    }

    pub(crate) async fn unregister_socket(&self, id: &str, socket: &Arc<Outbound>) -> Result<()> {
        let mut rooms = self.rooms.state.write().await;
        let mut sessions = self.sessions_mut();
        if let Some(Session::Socket { queue, .. }) = sessions.session(id) {
            if queue.ptr_eq(&Arc::downgrade(socket)) {
                sessions.unregister(id)?;
                rooms.remove_client(id);
            }
        }
        Ok(())
    }

    pub async fn register_authenticated_user(
        &self,
        user: User,
        sender: mpsc::UnboundedSender<WsMessage>,
        client_ip: std::net::IpAddr,
    ) -> Result<()> {
        let connection = Connection::authenticated(user, sender, client_ip);
        self.register(connection.id.clone(), Session::External(connection)).await
    }

    pub async fn register_anonymous_user(
        &self,
        client_id: String,
        sender: mpsc::UnboundedSender<WsMessage>,
        client_ip: std::net::IpAddr,
    ) -> Result<()> {
        let connection = Connection::with_id(client_id.clone(), sender, client_ip);
        self.register(client_id, Session::External(connection)).await
    }

    pub(crate) fn record_activity(&self, id: &str) {
        self.sessions_mut().record_activity(id);
    }

    pub async fn unregister_user(&self, user_id: &str) -> Result<()> {
        let mut rooms = self.rooms.state.write().await;
        let mut sessions = self.sessions_mut();
        sessions.unregister(user_id)?;
        rooms.remove_client(user_id);
        Ok(())
    }

    pub async fn join_room(&self, user_id: String, room_id: String) -> Result<()> {
        let mut rooms = self.rooms.state.write().await;
        if self.sessions().session(&user_id).is_none() {
            return Err(RustySocksError::SessionNotFound(user_id));
        }
        rooms.join(user_id, room_id)
    }

    pub async fn leave_room(&self, user_id: &str, room_id: &str) -> Result<()> {
        if room_id == self.rooms.default_room_id() {
            return Err(RustySocksError::CannotDeleteDefaultRoom);
        }
        self.rooms.leave_room_atomic(user_id, room_id).await
    }

    /// Broadcast message to all users in a room (optimized)
    pub async fn broadcast_to_room(
        &self,
        room_id: &str,
        message: &str,
        exclude_user: Option<&str>,
    ) -> Result<usize> {
        self.broadcast(room_id, message, exclude_user, Delivery::Required).await
    }

    pub(crate) async fn broadcast(
        &self,
        room_id: &str,
        message: &str,
        exclude_user: Option<&str>,
        delivery: Delivery,
    ) -> Result<usize> {
        let members = self.rooms.get_room_members(room_id).await?;
        let message = WsMessage::text(message);
        let sessions = self.sessions();
        Ok(members.iter()
            .filter(|id| Some(id.as_str()) != exclude_user)
            .filter_map(|id| sessions.session(id))
            .filter(|session| session.send(message.clone(), delivery))
            .count())
    }

    /// Check if user is in room and has permission to send messages
    /// Check if user can send messages in a room (TOCTOU-safe)
    pub async fn can_user_send_message(&self, user_id: &str, room_id: &str) -> Result<bool> {
        // SECURITY: Use atomic permission check to prevent TOCTOU race conditions
        self.rooms.check_user_send_permission_atomic(user_id, room_id).await
    }
    
    /// Get user information from session
    pub async fn get_user_info(&self, user_id: &str) -> Option<String> {
        let sessions = self.sessions();
        sessions.get_user_info(user_id)
    }

    /// Check if user has permission to perform moderation action (TOCTOU-safe)
    pub async fn can_user_moderate(&self, user_id: &str, room_id: &str, required_permission: crate::auth::user::Permission) -> Result<bool> {
        // SECURITY: Use atomic permission check to prevent TOCTOU race conditions
        self.rooms.check_user_moderation_permission_atomic(user_id, room_id, required_permission).await
    }
    
    /// Ban user from room
    pub async fn ban_user(&self, _moderator_id: &str, room_id: &str, user_id: &str, duration_hours: Option<u64>) -> Result<()> {
        self.rooms.ban_user(room_id, user_id, duration_hours).await
    }
    
    /// Kick user from room (temporary removal without ban)
    pub async fn kick_user(&self, _moderator_id: &str, room_id: &str, user_id: &str) -> Result<()> {
        self.rooms.kick_user(room_id, user_id).await
    }
    
    /// Set user role in room
    pub async fn set_user_role(&self, _moderator_id: &str, room_id: &str, user_id: &str, role: crate::auth::user::UserRole) -> Result<()> {
        self.rooms.set_user_role(room_id, user_id, role).await
    }

    /// Send message to specific user
    pub async fn send_to_user(&self, user_id: &str, message: &str) -> Result<bool> {
        let sessions = self.sessions();
        match sessions.session(user_id) {
            Some(session) => Ok(session.send(WsMessage::text(message), Delivery::Required)),
            None => Err(RustySocksError::SessionNotFound(user_id.to_string())),
        }
    }

    /// Get user's rooms
    pub async fn get_user_rooms(&self, user_id: &str) -> Result<Vec<String>> {
        Ok(self.rooms.get_client_rooms(user_id).await)
    }

    /// Get room members
    pub async fn get_room_members(&self, room_id: &str) -> Result<Vec<String>> {
        self.rooms.get_room_members(room_id).await
    }

    /// Create a new room
    pub async fn create_room(&self, name: String, max_members: Option<usize>) -> Result<String> {
        self.rooms.create_room(name, max_members).await
    }

    /// List all rooms
    pub async fn list_rooms(&self) -> Vec<(String, String, usize)> {
        self.rooms.list_rooms().await
    }

    /// Get connection count
    pub async fn connection_count(&self) -> usize {
        let sessions = self.sessions();
        sessions.client_count()
    }
    
    /// Start automatic cleanup of stale connections
    pub fn start_cleanup_task(self: Arc<Self>, cleanup_interval: Duration, connection_timeout: Duration) {
        let server = Arc::downgrade(&self);
        tokio::spawn(async move {
            let mut interval = interval(cleanup_interval);
            loop {
                interval.tick().await;
                let Some(server) = server.upgrade() else { break };
                if let Err(e) = server.cleanup_stale_connections(connection_timeout).await {
                    log::error!("Failed to clean up stale connections: {}", e);
                }
            }
        });
    }

    async fn cleanup_stale_connections(&self, timeout: Duration) -> Result<()> {
        const MAX_CLEANUP_OPERATIONS_PER_CYCLE: usize = 50;

        let mut rooms = self.rooms.state.write().await;
        let mut sessions = self.sessions_mut();
        let stale = sessions.check_stale_connections(timeout);
        for id in stale.into_iter().take(MAX_CLEANUP_OPERATIONS_PER_CYCLE) {
            sessions.unregister(&id)?;
            rooms.remove_client(&id);
        }
        Ok(())
    }

    /// Check if a user can send a message (rate limiting)
    pub async fn can_user_send_message_rate_limit(&self, user_id: &str) -> bool {
        self.rate_limiter.message_limiter.allow_message(user_id).await
    }
    
    /// Check if a connection from this IP is allowed
    pub async fn can_ip_connect(&self, ip: std::net::IpAddr) -> bool {
        self.rate_limiter.connection_limiter.allow_connection(ip).await
    }
    
    /// Register a new connection from an IP
    pub async fn register_ip_connection(&self, ip: std::net::IpAddr) -> bool {
        self.rate_limiter.connection_limiter.add_connection(ip).await
    }
    
    /// Remove a connection from an IP
    pub async fn unregister_ip_connection(&self, ip: std::net::IpAddr) {
        self.rate_limiter.connection_limiter.remove_connection(ip).await
    }

    /// Check if a user can perform an operation using multi-tier rate limiting
    pub async fn can_user_perform_operation(
        &self,
        user_id: &str,
        user_ip: std::net::IpAddr,
        user_tier: UserTier,
        operation: OperationType,
    ) -> bool {
        self.multi_tier_rate_limiter
            .allow_request(user_id, user_ip, user_tier, operation)
            .await
    }

    /// Get multi-tier rate limit status for a user
    pub async fn get_user_rate_status(&self, user_id: &str) -> Option<crate::core::multi_tier_rate_limiter::RateLimitStatus> {
        self.multi_tier_rate_limiter.get_user_status(user_id).await
    }

    /// Get server load factor for monitoring
    pub fn get_server_load_factor(&self) -> f64 {
        self.multi_tier_rate_limiter.get_server_load_factor()
    }

    /// Determine user tier based on authentication and role
    pub async fn determine_user_tier(&self, user_id: &str) -> UserTier {
        let sessions = self.sessions();
        if let Some(connection) = sessions.session(user_id) {
            if let Some(user) = connection.user() {
                match user.global_role {
                    Some(crate::auth::user::UserRole::Owner) |
                    Some(crate::auth::user::UserRole::Admin) => UserTier::Privileged,
                    Some(crate::auth::user::UserRole::Moderator) => UserTier::Premium,
                    Some(crate::auth::user::UserRole::Member) => UserTier::Authenticated,
                    _ => UserTier::Authenticated, // Default for authenticated users
                }
            } else {
                UserTier::Anonymous
            }
        } else {
            UserTier::Anonymous // User not found
        }
    }

    /// Get user's IP address from connection
    pub async fn get_user_ip(&self, user_id: &str) -> Option<std::net::IpAddr> {
        let sessions = self.sessions();
        sessions.session(user_id).map(Session::ip)
    }

    /// Store a message
    pub async fn store_message(&self, message: crate::core::message::Message) -> Result<bool> {
        let store = self.sessions().get_message_store().cloned();
        if let Some(store) = store {
            crate::storage::message_store::add_message_async(&store, message).await;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Get recent messages
    pub async fn get_recent_messages(
        &self,
        limit: usize,
    ) -> Result<Vec<crate::core::message::Message>> {
        let store = self.sessions().get_message_store().cloned();
        if let Some(store) = store {
            Ok(crate::storage::message_store::recent_messages_async(&store, limit).await)
        } else {
            Ok(Vec::new())
        }
    }
}

// Shared reference to server manager
pub type SharedServerManager = Arc<ServerManager>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::MessageHandler;

    #[tokio::test]
    async fn cleanup_uses_the_last_message_and_rechecks_the_current_session() {
        let server = Arc::new(ServerManager::new());
        let id = "active-user";
        let ip = "127.0.0.1".parse().unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        server.register_anonymous_user(id.into(), tx, ip).await.unwrap();
        server.sessions_mut().get_connection_mut(id).unwrap().last_ping -= Duration::from_secs(120);

        MessageHandler::new(server.clone())
            .handle_client_message(id, r#"{"type":"list_rooms"}"#)
            .await
            .unwrap();
        drop(rx);
        server.cleanup_stale_connections(Duration::from_secs(60)).await.unwrap();
        assert_eq!(server.connection_count().await, 1);

        let (tx, _rx) = mpsc::unbounded_channel();
        server.register_anonymous_user(id.into(), tx, ip).await.unwrap();
        server.cleanup_stale_connections(Duration::ZERO).await.unwrap();
        assert_eq!(server.get_user_rooms(id).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn stalled_socket_does_not_hold_up_room_broadcasts() {
        let config = OutboundConfig {
            capacity: 2usize.try_into().unwrap(),
            ..OutboundConfig::default()
        };
        let server = ServerManager::new().with_outbound_config(config);
        let ip = "127.0.0.1".parse().unwrap();
        let slow = server.register_socket("slow".into(), None, ip).await.unwrap();
        let fast = server.register_socket("fast".into(), None, ip).await.unwrap();
        let room = server.rooms.default_room_id();

        tokio::time::timeout(Duration::from_secs(2), async {
            for n in 0..1000 {
                let text = n.to_string();
                let sent = server.broadcast_to_room(room, &text, None).await.unwrap();
                assert_eq!(sent, if n < 2 { 2 } else { 1 });
                assert_eq!(fast.recv().await.to_str().unwrap(), text);
            }
            slow.overflowed().await;
        }).await.unwrap();

        let replacement = server.register_socket("slow".into(), None, ip).await.unwrap();
        server.unregister_socket("slow", &slow).await.unwrap();
        server.cleanup_stale_connections(Duration::ZERO).await.unwrap();
        assert_eq!(server.connection_count().await, 2);
        assert!(server.send_to_user("slow", "still here").await.unwrap());
        assert_eq!(replacement.recv().await.to_str().unwrap(), "still here");
    }
}

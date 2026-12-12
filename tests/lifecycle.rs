use rusty_socks::core::{MessageHandler, ServerManager, ThreadPool};
use std::sync::Arc;
use tokio::{
    sync::mpsc,
    time::{sleep, Duration},
};

#[tokio::test]
async fn active_session_survives_cleanup() {
    let manager = Arc::new(ServerManager::new());
    let handler = MessageHandler::new(manager.clone());
    let (tx, mut rx) = mpsc::unbounded_channel();
    let id = "local-test-user";
    manager
        .register_anonymous_user(id.into(), tx, "127.0.0.1".parse().unwrap())
        .await
        .unwrap();
    manager
        .clone()
        .start_cleanup_task(Duration::from_millis(25), Duration::from_millis(300));
    for _ in 0..10 {
        sleep(Duration::from_millis(55)).await;
        assert_eq!(manager.connection_count().await, 1);
        handler
            .handle_client_message(id, r#"{"type":"list_rooms"}"#)
            .await
            .unwrap();
        assert!(rx.try_recv().unwrap().is_text());
    }
}

#[tokio::test]
async fn idle_connections_stay_registered_until_the_receiver_closes() {
    let manager = Arc::new(ServerManager::new());
    let (tx, rx) = mpsc::unbounded_channel();
    let id = "idle-user";
    manager
        .register_anonymous_user(id.into(), tx, "127.0.0.1".parse().unwrap())
        .await
        .unwrap();
    manager
        .clone()
        .start_cleanup_task(Duration::from_millis(10), Duration::ZERO);
    sleep(Duration::from_millis(50)).await;
    assert_eq!(manager.connection_count().await, 1);
    drop(rx);
    tokio::time::timeout(Duration::from_secs(2), async {
        while manager.connection_count().await != 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(manager.get_user_rooms(id).await.unwrap().is_empty());
}

#[test]
fn cancel_frees_slot() {
    const CAPACITY: usize = 8;
    let pool = ThreadPool::new(2, CAPACITY).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    for _ in 0..2 {
        let tasks: Vec<_> = (0..CAPACITY)
            .map(|_| pool.execute(std::future::pending::<()>()).unwrap())
            .collect();
        assert_eq!(pool.active_task_count().unwrap(), CAPACITY);
        assert!(pool.execute(async {}).is_none());
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            assert!(rt.block_on(task).unwrap_err().is_cancelled());
        }
        assert_eq!(pool.active_task_count().unwrap(), 0);
    }
}

#[test]
fn errors_and_panics_free_slots() {
    let pool = ThreadPool::new(2, 1).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let task = pool.execute(async { Err::<(), _>("error") }).unwrap();
    assert_eq!(rt.block_on(task).unwrap(), Err("error"));
    assert_eq!(pool.active_task_count().unwrap(), 0);

    let task = pool.execute(async { panic!("failed task") }).unwrap();
    assert!(rt.block_on(task).unwrap_err().is_panic());
    assert_eq!(pool.active_task_count().unwrap(), 0);
}

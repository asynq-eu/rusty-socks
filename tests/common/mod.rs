use futures_util::StreamExt;
use serde_json::Value;
use std::net::SocketAddr;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

pub const JWT_SECRET: &str = "ws_e2e_jwt_key_32_chars_minimum_abc123";
pub const TIMEOUT: Duration = Duration::from_secs(5);
pub type Client = WebSocketStream<MaybeTlsStream<TcpStream>>;

pub struct TestServer {
    _process: Child,
    pub addr: SocketAddr,
}

impl TestServer {
    pub async fn start() -> Self {
        let mut process = Command::new(env!("CARGO_BIN_EXE_rusty_socks"))
            .env("RUSTY_SOCKS_HOST", "127.0.0.1")
            .env("RUSTY_SOCKS_PORT", "0")
            .env("RUSTY_SOCKS_JWT_SECRET", JWT_SECRET)
            .env(
                "RUSTY_SOCKS_CSRF_SECRET",
                "ws_e2e_csrf_key_32_chars_minimum_def456",
            )
            .env("RUSTY_SOCKS_DEVELOPMENT_MODE", "true")
            .env("RUSTY_SOCKS_ALLOW_ANONYMOUS", "true")
            .env("RUSTY_SOCKS_ENABLE_TLS", "false")
            .env("RUST_LOG", "warp::server=info")
            .env("RUST_LOG_STYLE", "never")
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("start rusty_socks");

        let mut lines = BufReader::new(process.stderr.take().unwrap()).lines();
        let addr = timeout(TIMEOUT, async {
            while let Some(line) = lines.next_line().await.unwrap() {
                if let Some((_, address)) = line.split_once("listening on http://") {
                    return address.parse::<SocketAddr>().unwrap();
                }
            }
            panic!("server exited before binding");
        })
        .await
        .expect("server startup timed out");
        Self {
            _process: process,
            addr,
        }
    }

    pub async fn connect(&self, token: Option<&str>) -> Client {
        let mut request = format!("ws://{}/ws", self.addr)
            .into_client_request()
            .unwrap();
        let headers = request.headers_mut();
        headers.insert("Origin", format!("http://{}", self.addr).parse().unwrap());
        if let Some(token) = token {
            headers.insert("Authorization", format!("Bearer {token}").parse().unwrap());
        }
        let (client, _) = timeout(TIMEOUT, connect_async(request))
            .await
            .unwrap()
            .unwrap();
        client
    }
}

pub async fn receive(client: &mut Client) -> Value {
    let frame = timeout(TIMEOUT, client.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(frame.is_text());
    serde_json::from_str(frame.to_text().unwrap()).unwrap()
}

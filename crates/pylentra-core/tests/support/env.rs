//! What the session tests share: a manager with its stores, a password server, a connection.

use std::sync::Arc;
use std::time::Duration;

use pylentra_core::error::ApiError;
use pylentra_core::known_hosts::KnownHosts;
use pylentra_core::model::{AuthMethod, Connection};
use pylentra_core::secrets::{MemorySecretStore, SecretKind, SecretStore};
use pylentra_core::ssh::events::{CloseReason, SessionEvent, Stage};
use pylentra_core::ssh::{SessionManager, SessionOptions};
use tempfile::TempDir;
use uuid::Uuid;

use super::{CollectSink, TestServer, TestServerConfig};

pub const T: Duration = Duration::from_secs(5);
pub const PW: &str = "pw";

pub struct Env {
    pub dir: TempDir,
    pub known_hosts: Arc<KnownHosts>,
    pub secrets: Arc<MemorySecretStore>,
    pub mgr: SessionManager,
}

impl Env {
    pub fn new(opts: SessionOptions) -> Self {
        Self::with_store(opts, None)
    }

    /// `store` replaces the in-memory store the manager would otherwise use.
    pub fn with_store(opts: SessionOptions, store: Option<Arc<dyn SecretStore>>) -> Self {
        let dir = TempDir::new().unwrap();
        let known_hosts = Arc::new(KnownHosts::new(dir.path().join("known_hosts"), None));
        let secrets = Arc::new(MemorySecretStore::default());
        let store = store.unwrap_or_else(|| secrets.clone());
        let mgr = SessionManager::new(store, known_hosts.clone(), opts);
        Env {
            dir,
            known_hosts,
            secrets,
            mgr,
        }
    }

    pub fn trust(&self, server: &TestServer) {
        self.known_hosts
            .learn("127.0.0.1", server.addr.port(), &server.host_key)
            .unwrap();
    }
}

/// A password connection to this machine, its password not stored.
pub fn conn(port: u16) -> Connection {
    Connection {
        id: Uuid::new_v4(),
        name: "test".into(),
        group_id: None,
        host: "127.0.0.1".into(),
        port,
        username: "u".into(),
        auth: AuthMethod::Password { save: false },
        jump_via: None,
        forwards: vec![],
        color: None,
        icon: None,
        notes: None,
    }
}

/// `c`, with `password` stored for it.
pub fn with_password(secrets: &MemorySecretStore, c: Connection, password: &str) -> Connection {
    secrets
        .set(c.id, SecretKind::Password, &password.to_string().into())
        .unwrap();
    c
}

pub async fn pw_server() -> TestServer {
    TestServer::start(TestServerConfig {
        password: Some(PW.into()),
        ..Default::default()
    })
    .await
}

pub fn is_ready(e: &SessionEvent) -> bool {
    *e == SessionEvent::Status {
        stage: Stage::Ready,
    }
}

pub async fn closed(sink: &CollectSink) -> CloseReason {
    match sink
        .wait_event(|e| matches!(e, SessionEvent::Closed { .. }), T)
        .await
    {
        SessionEvent::Closed { reason } => reason,
        _ => unreachable!(),
    }
}

pub async fn closed_error(sink: &CollectSink) -> ApiError {
    match closed(sink).await {
        CloseReason::Error { error } => error,
        other => panic!("expected an error, got {other:?}"),
    }
}

/// Method names that authenticated on `server`, in order.
pub fn accepted(server: &TestServer) -> Vec<String> {
    server.accepted_auth.lock().unwrap().clone()
}

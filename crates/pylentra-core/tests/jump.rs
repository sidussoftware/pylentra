//! Jump host chains: one in-process server relays to the next through direct-tcpip.
mod support;

use std::sync::Arc;

use pylentra_core::known_hosts::KnownHosts;
use pylentra_core::model::Connection;
use pylentra_core::secrets::{MemorySecretStore, SecretKind, SecretStore};
use pylentra_core::ssh::events::{PromptAnswer, SessionEvent};
use pylentra_core::ssh::{SessionManager, SessionOptions};
use support::{
    CollectSink, Env, PW, T, TestServer, TestServerConfig, accepted, closed_error, conn, is_ready,
    pw_server, with_password,
};
use tempfile::TempDir;

fn env() -> Env {
    Env::new(SessionOptions::default())
}

/// A wrong password withdraws the method there.
async fn single_try_server() -> TestServer {
    TestServer::start(TestServerConfig {
        password: Some(PW.into()),
        single_password_try: true,
        ..Default::default()
    })
    .await
}

/// A hop whose host key is not trusted yet, with `password` stored.
fn hop(env: &Env, port: u16, password: &str) -> Connection {
    with_password(&env.secrets, conn(port), password)
}

#[tokio::test]
async fn two_hop_session_reaches_target() {
    let (env, a, b) = (env(), pw_server().await, pw_server().await);
    env.trust(&a);
    env.trust(&b);
    let chain = vec![hop(&env, a.addr.port(), PW), hop(&env, b.addr.port(), PW)];
    let sink = Arc::new(CollectSink::default());
    let id = env.mgr.open(chain, 80, 24, sink.clone());
    sink.wait_event(is_ready, T).await;

    env.mgr.write(id, b"hello".to_vec()).await.unwrap();
    sink.wait_data_len(5, T).await;
    assert_eq!(sink.data.lock().unwrap().as_slice(), b"hello");
    // Both hops authenticated, and the shell lives on the target.
    assert_eq!(accepted(&a), ["password"]);
    assert_eq!(accepted(&b), ["password"]);
    assert_eq!(b.ptys.lock().unwrap().len(), 1);
    assert!(a.ptys.lock().unwrap().is_empty());
    env.mgr.close(id).await.unwrap();
}

#[tokio::test]
async fn each_hop_host_key_is_checked() {
    let (env, a, b) = (env(), pw_server().await, pw_server().await);
    env.trust(&a);
    let chain = vec![hop(&env, a.addr.port(), PW), hop(&env, b.addr.port(), PW)];
    let sink = Arc::new(CollectSink::default());
    let id = env.mgr.open(chain, 80, 24, sink.clone());

    let prompt = sink
        .wait_event(|e| matches!(e, SessionEvent::HostKeyPrompt { .. }), T)
        .await;
    let SessionEvent::HostKeyPrompt { host, port, .. } = prompt else {
        unreachable!()
    };
    assert_eq!((host.as_str(), port), ("127.0.0.1", b.addr.port()));
    env.mgr
        .answer(id, PromptAnswer::HostKey { accept: true })
        .unwrap();
    sink.wait_event(is_ready, T).await;

    // Only the target asked, and its key is now trusted.
    let asked = |e: &SessionEvent| matches!(e, SessionEvent::HostKeyPrompt { .. });
    assert_eq!(
        sink.events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| asked(e))
            .count(),
        1
    );
    assert!(
        env.known_hosts
            .check("127.0.0.1", b.addr.port(), &b.host_key)
            .is_ok_and(|s| s == pylentra_core::known_hosts::HostKeyStatus::Known)
    );
    assert_eq!(accepted(&a), ["password"]);
    env.mgr.close(id).await.unwrap();
}

#[tokio::test]
async fn revoked_key_on_a_jump_hop_closes_without_prompt() {
    let (a, b) = (pw_server().await, pw_server().await);
    let dir = TempDir::new().unwrap();
    let ssh = dir.path().join("openssh_known_hosts");
    std::fs::write(
        &ssh,
        format!(
            "@revoked [127.0.0.1]:{} {}\n",
            b.addr.port(),
            b.host_key.to_openssh().unwrap()
        ),
    )
    .unwrap();
    let kh = Arc::new(KnownHosts::new(dir.path().join("known_hosts"), Some(ssh)));
    kh.learn("127.0.0.1", a.addr.port(), &a.host_key).unwrap();
    let secrets = Arc::new(MemorySecretStore::default());
    let mgr = SessionManager::new(secrets.clone(), kh, SessionOptions::default());
    let chain = [a.addr.port(), b.addr.port()].map(|p| {
        let c = conn(p);
        secrets
            .set(c.id, SecretKind::Password, &PW.to_string().into())
            .unwrap();
        c
    });
    let sink = Arc::new(CollectSink::default());
    mgr.open(chain.to_vec(), 80, 24, sink.clone());

    let ev = sink
        .wait_event(|e| matches!(e, SessionEvent::HostKeyRevoked { .. }), T)
        .await;
    let SessionEvent::HostKeyRevoked { port, .. } = ev else {
        unreachable!()
    };
    assert_eq!(port, b.addr.port());
    assert_eq!(closed_error(&sink).await.code, "hostkey.revoked");
    assert!(
        !sink
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, SessionEvent::HostKeyPrompt { .. }))
    );
}

/// The bastion takes one password try (`single_password_try`), so the stored wrong password
/// fails at once and the client never prompts.
#[tokio::test]
async fn bastion_auth_failure_reported() {
    let (env, a, b) = (env(), single_try_server().await, pw_server().await);
    env.trust(&a);
    env.trust(&b);
    let chain = vec![
        hop(&env, a.addr.port(), "wrong"),
        hop(&env, b.addr.port(), PW),
    ];
    let sink = Arc::new(CollectSink::default());
    env.mgr.open(chain, 80, 24, sink.clone());

    assert_eq!(closed_error(&sink).await.code, "auth.all_failed");
    assert!(accepted(&a).is_empty() && accepted(&b).is_empty());
    assert!(
        !sink
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, SessionEvent::SecretPrompt { .. }))
    );
}

#[tokio::test]
async fn unreachable_target_via_bastion() {
    let (env, a) = (env(), pw_server().await);
    env.trust(&a);
    let closed_port = {
        let l = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        l.local_addr().unwrap().port()
    };
    let chain = vec![hop(&env, a.addr.port(), PW), hop(&env, closed_port, PW)];
    let sink = Arc::new(CollectSink::default());
    env.mgr.open(chain, 80, 24, sink.clone());

    let err = closed_error(&sink).await;
    assert!(
        ["network.unreachable", "network.refused"].contains(&err.code.as_str()),
        "{err:?}"
    );
    // The error names the target, not the bastion.
    assert_eq!(err.params["port"], closed_port.to_string());
    assert_eq!(accepted(&a), ["password"]);
}

#[tokio::test]
async fn secret_prompt_names_the_current_hop() {
    let (env, a, b) = (env(), pw_server().await, pw_server().await);
    env.trust(&a);
    env.trust(&b);
    // The target has no stored password.
    let chain = vec![hop(&env, a.addr.port(), PW), conn(b.addr.port())];
    let sink = Arc::new(CollectSink::default());
    let id = env.mgr.open(chain, 80, 24, sink.clone());

    let prompt = sink
        .wait_event(|e| matches!(e, SessionEvent::SecretPrompt { .. }), T)
        .await;
    let SessionEvent::SecretPrompt { host, port, .. } = prompt else {
        unreachable!()
    };
    assert_eq!((host.as_str(), port), ("127.0.0.1", b.addr.port()));
    env.mgr
        .answer(
            id,
            PromptAnswer::Secret {
                value: PW.into(),
                save: false,
            },
        )
        .unwrap();
    sink.wait_event(is_ready, T).await;
    env.mgr.close(id).await.unwrap();
}

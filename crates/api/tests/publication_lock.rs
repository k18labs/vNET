use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header, request::Builder},
};
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use tower::ServiceExt;
use vnet_api::{ApiToken, PublicationLock, router_with_publication_lock};
use vnet_controller::Store;
use vnet_identity::IdentityStore;

const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const NETWORK: &str = r#"{"network":{"name":"blue","cidr":"10.20.0.0/16"},"subnets":[]}"#;
const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn directory(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vnet-publication-{name}-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    dir.canonicalize().unwrap()
}

fn router(store: &Store, identity: &IdentityStore, lock: PublicationLock) -> Router {
    router_with_publication_lock(
        store.clone(),
        identity.clone(),
        ApiToken::new(TOKEN).unwrap(),
        lock,
        None,
    )
}

async fn request(app: &Router, builder: Builder, body: &str) -> StatusCode {
    app.clone()
        .oneshot(
            builder
                .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_owned()))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn publication_locks_exclude_other_processes_only_for_the_same_path() {
    const CHILD_PATH: &str = "VNET_TEST_PUBLICATION_LOCK_CHILD";
    if let Some(dir) = std::env::var_os(CHILD_PATH) {
        let dir = PathBuf::from(dir);
        let store = Store::open(dir.join("controller.db")).unwrap();
        let identity = IdentityStore::open(dir.join("identity.db")).unwrap();
        let blocked = router(
            &store,
            &identity,
            PublicationLock::new(dir.join("controller.lock")),
        );
        assert_eq!(
            request(&blocked, Request::post("/v1/networks"), NETWORK).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(store.networks().unwrap().is_empty());
        let independent = router(
            &Store::in_memory().unwrap(),
            &IdentityStore::in_memory().unwrap(),
            PublicationLock::new(dir.join("other.lock")),
        );
        assert_eq!(
            request(&independent, Request::post("/v1/networks"), NETWORK).await,
            StatusCode::ACCEPTED
        );
        return;
    }
    let dir = directory("process");
    let store = Store::open(dir.join("controller.db")).unwrap();
    let identity = IdentityStore::open(dir.join("identity.db")).unwrap();
    let lock = PublicationLock::new(dir.join("controller.lock"));
    let first_router = router(&store, &identity, lock.clone());
    let held = lock.acquire().unwrap();
    let result = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "publication_locks_exclude_other_processes_only_for_the_same_path",
        ])
        .env(CHILD_PATH, &dir)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(dir.join("other.lock").is_file());
    assert!(store.networks().unwrap().is_empty());
    drop(held);
    assert_eq!(
        request(&first_router, Request::post("/v1/networks"), NETWORK).await,
        StatusCode::ACCEPTED
    );
    drop((first_router, store, identity));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn publication_lock_retry_waits_for_another_instance_to_release() {
    let dir = directory("retry");
    let path = dir.join("controller.lock");
    let holder = PublicationLock::new(path.clone());
    let contender = PublicationLock::new(path);
    let (held_tx, held_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let holder_thread = thread::spawn(move || {
        let guard = holder.acquire().unwrap();
        held_tx.send(()).unwrap();
        release_rx.recv().unwrap();
        drop(guard);
    });
    held_rx.recv().unwrap();

    let release_thread = thread::spawn(move || {
        thread::sleep(Duration::from_millis(75));
        release_tx.send(()).unwrap();
    });
    let started = Instant::now();
    let guard = contender.acquire_with_retry().unwrap();
    assert!(started.elapsed() >= Duration::from_millis(50));
    drop(guard);
    release_thread.join().unwrap();
    holder_thread.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn publication_lock_setup_failure_precedes_source_and_generation_changes() {
    let dir = directory("setup");
    let store = Store::in_memory().unwrap();
    let identity = IdentityStore::in_memory().unwrap();
    let app = router(
        &store,
        &identity,
        PublicationLock::new(dir.join("missing").join("controller.lock")),
    );
    let enrollment = identity
        .issue_enrollment(
            "blue",
            "node-a",
            &["10.20.1.0/24".parse().unwrap()],
            i64::MAX,
        )
        .unwrap();
    store.set_authority_controller("controller-a").unwrap();
    let enroll = serde_json::json!({"token":enrollment.secret, "tunnelPublicKey":KEY}).to_string();
    for (builder, body) in [
        (Request::post("/v1/networks"), NETWORK),
        (
            Request::delete("/v1/networks/blue").header(header::IF_MATCH, "1"),
            "",
        ),
        (
            Request::delete("/v1/networks/blue/endpoints/web").header(header::IF_MATCH, "1"),
            "",
        ),
        (Request::post("/v1/identity/enroll"), &enroll),
        (
            Request::put("/v1/identity/nodes/node-a/endpoint"),
            r#"{"endpoint":"192.0.2.1:51820"}"#,
        ),
        (
            Request::put("/v1/identity/nodes/node-a/key"),
            r#"{"expectedCurrentKey":"old","newKey":"new"}"#,
        ),
        (Request::delete("/v1/identity/nodes/node-a"), ""),
        (
            Request::put("/v1/identity/networks/blue/nodes/node-a/endpoints"),
            r#"{"endpointIds":[]}"#,
        ),
    ] {
        assert_eq!(
            request(&app, builder, body).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
    assert!(store.networks().unwrap().is_empty());
    assert!(store.authority_assignments(None).unwrap().is_empty());
    assert!(identity.authorized_peers("blue").unwrap().is_empty());
    assert_eq!(
        identity.enrollment_network(&enrollment.secret).unwrap(),
        "blue"
    );
    fs::remove_dir(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn publication_lock_requires_a_private_regular_file_at_a_trusted_path() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = directory("permissions");
    let path = dir.join("controller.lock");
    let lock = PublicationLock::new(path.clone());
    drop(lock.acquire().unwrap());
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    let link = dir.join("link");
    symlink(&path, &link).unwrap();
    assert!(PublicationLock::new(link).acquire().is_err());
    let alias_dir = dir.join("alias-dir");
    symlink(&dir, &alias_dir).unwrap();
    assert!(
        PublicationLock::new(alias_dir.join("controller.lock"))
            .acquire()
            .is_err()
    );
    let alias = dir.join("hardlink");
    fs::hard_link(&path, &alias).unwrap();
    assert!(lock.acquire().is_err());
    fs::remove_file(alias).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(lock.acquire().is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o770)).unwrap();
    assert!(lock.acquire().is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn group_publication_lock_is_shared_with_an_unprivileged_operator() {
    const CHILD_DATABASE: &str = "VNET_TEST_GROUP_LOCK_CHILD_DATABASE";
    const OPERATOR_UID: u32 = 65_534;
    const OPERATOR_GID: u32 = 65_534;
    if let Some(database) = std::env::var_os(CHILD_DATABASE) {
        let database = PathBuf::from(database);
        assert_eq!(unsafe { libc::setgid(OPERATOR_GID) }, 0);
        assert_eq!(unsafe { libc::setuid(OPERATOR_UID) }, 0);
        let lock = PublicationLock::for_database_in_group(&database, OPERATOR_GID).unwrap();
        let error = lock
            .acquire()
            .err()
            .expect("root-held flock must block operator");
        assert_eq!(
            error.raw_os_error(),
            Some(libc::EWOULDBLOCK),
            "expected flock contention, got {error}"
        );
        return;
    }
    if unsafe { libc::geteuid() } != 0 {
        // CI without root cannot safely provision the root-owned setgid directory fixture.
        eprintln!("skipping cross-UID publication-lock fixture: test process is not root");
        return;
    }
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = PathBuf::from("/tmp").join(format!("vnet-publication-group-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let dir_c = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::chown(dir_c.as_ptr(), 0, OPERATOR_GID) }, 0);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o2770)).unwrap();
    let database = dir.join("controller.db");
    fs::write(&database, b"").unwrap();
    let db_c = std::ffi::CString::new(database.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::chown(db_c.as_ptr(), 0, OPERATOR_GID) }, 0);
    fs::set_permissions(&database, fs::Permissions::from_mode(0o660)).unwrap();
    let lock = PublicationLock::for_database_in_group(&database, OPERATOR_GID).unwrap();
    let held = lock.acquire().unwrap();
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "group_publication_lock_is_shared_with_an_unprivileged_operator",
        ])
        .env(CHILD_DATABASE, &database)
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "{}{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    let metadata = fs::metadata(PublicationLock::database_path(&database).unwrap()).unwrap();
    assert_eq!(metadata.uid(), 0);
    assert_eq!(metadata.gid(), OPERATOR_GID);
    assert_eq!(metadata.mode() & 0o7777, 0o660);
    drop(held);
    drop(lock);
    fs::remove_dir_all(dir).unwrap();
}

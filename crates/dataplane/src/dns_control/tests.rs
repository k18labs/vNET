use super::*;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::{io::AsyncWriteExt, net::UnixStream};
use vnet_dns::{DNS_CONTROL_VERSION, DnsControlOperation};

#[test]
fn current_namespace_identity_reads_the_callers_namespace() {
    let expected = Identity::from(&std::fs::metadata("/proc/self/ns/net").unwrap());
    assert_eq!(current_namespace_identity().unwrap(), expected);
}

fn stop() -> DnsControlRequest {
    DnsControlRequest {
        version: DNS_CONTROL_VERSION,
        network: "blue".into(),
        request_id: 19,
        operation: DnsControlOperation::Stop,
    }
}

fn packet(bytes: &[u8]) -> Vec<u8> {
    let mut frame = (bytes.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(bytes);
    frame
}

#[tokio::test]
async fn reads_one_complete_bounded_frame() {
    let valid = serde_json::to_vec(&stop()).unwrap();
    for raw in [
        vec![],
        vec![0, 0, 0],
        (1_048_577_u32).to_be_bytes().to_vec(),
        packet(b"oops"),
        [packet(&valid), vec![0]].concat(),
        packet(&valid)[..valid.len()].to_vec(),
    ] {
        let (mut client, mut owner) = UnixStream::pair().unwrap();
        client.write_all(&raw).await.unwrap();
        client.shutdown().await.unwrap();
        assert!(read_frame::<DnsControlRequest>(&mut owner).await.is_err());
    }
    let (mut client, mut owner) = UnixStream::pair().unwrap();
    client.write_all(&packet(&valid)).await.unwrap();
    client.shutdown().await.unwrap();
    assert_eq!(
        read_frame::<DnsControlRequest>(&mut owner).await.unwrap(),
        stop()
    );
}

#[tokio::test]
async fn matches_acknowledgments_and_treats_rejection_as_failure() {
    for (id, result, ok) in [
        (19, DnsControlResult::Stopped, true),
        (
            19,
            DnsControlResult::Rejected {
                message: "invalid".into(),
            },
            false,
        ),
        (20, DnsControlResult::Stopped, false),
        (19, DnsControlResult::Applied, false),
    ] {
        let (client, mut owner) = UnixStream::pair().unwrap();
        let serve = async {
            assert_eq!(
                read_frame::<DnsControlRequest>(&mut owner).await.unwrap(),
                stop()
            );
            write_frame(
                &mut owner,
                &DnsControlResponse {
                    version: 1,
                    network: "blue".into(),
                    request_id: id,
                    result,
                },
            )
            .await
            .unwrap();
        };
        let request = stop();
        let (reply, ()) = tokio::join!(exchange(client, &request, Duration::from_secs(2)), serve);
        assert_eq!(reply.is_ok(), ok);
    }
}

#[tokio::test]
async fn timeout_leaves_outcome_indeterminate() {
    let (client, _silent_owner) = UnixStream::pair().unwrap();
    assert!(matches!(
        exchange(client, &stop(), Duration::from_millis(30)).await,
        Err(ControlError::Timeout)
    ));
}

#[tokio::test]
async fn validates_requests_before_returning_an_operation() {
    let (mut client, mut owner) = UnixStream::pair().unwrap();
    write_frame(&mut client, &stop()).await.unwrap();
    assert!(receive(&mut owner, "other").await.is_err());
    let rejection: DnsControlResponse = read_frame(&mut client).await.unwrap();
    assert!(matches!(
        rejection.result,
        DnsControlResult::Rejected { .. }
    ));
    let (mut client, mut owner) = UnixStream::pair().unwrap();
    write_frame(&mut client, &stop()).await.unwrap();
    let (request, op) = receive(&mut owner, "blue").await.unwrap();
    assert!(matches!(op, ValidatedDnsControlOperation::Stop));
    respond(&mut owner, &request, DnsControlResult::Stopped)
        .await
        .unwrap();
    assert_eq!(
        read_frame::<DnsControlResponse>(&mut client)
            .await
            .unwrap()
            .result,
        DnsControlResult::Stopped
    );
}

#[tokio::test]
async fn socket_directory_and_node_must_be_trusted() {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let base = std::env::temp_dir().join(format!(
        "vnet-dns-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&base)
        .unwrap();
    let path = base.join("runtime");
    let uid = base.symlink_metadata().unwrap().uid();
    symlink(&base, &path).unwrap();
    assert!(ControlEndpoint::in_directory(&path, "blue", uid).is_err());
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(ControlEndpoint::in_directory(&path, "blue", uid).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(ControlEndpoint::in_directory(&path, "blue", uid.wrapping_add(1)).is_err());
    let endpoint = ControlEndpoint::in_directory(&path, "blue", uid).unwrap();
    fs::write(&endpoint.path, b"regular file").unwrap();
    assert!(endpoint.connect().await.is_err());
    fs::remove_file(&endpoint.path).unwrap();
    symlink(&path, &endpoint.path).unwrap();
    assert!(endpoint.connect().await.is_err());
    fs::remove_file(&endpoint.path).unwrap();
    assert!(matches!(endpoint.connect().await.unwrap(), Owner::Missing));
    // Simulate interruption between bind and chmod. A live listener with an
    // unexpected mode is never an owner, but a refused socket can be retired.
    let interrupted = UnixListener::bind(&endpoint.path).unwrap();
    fs::set_permissions(&endpoint.path, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(endpoint.connect().await.is_err());
    assert!(endpoint.path.exists());
    drop(interrupted);
    let Owner::Stale(stale) = endpoint
        .connect()
        .await
        .expect("interrupted bind blocks retry")
    else {
        panic!("interrupted bind was not identified")
    };
    endpoint.unlink(stale).unwrap();
    let (listener, owned) = endpoint.bind().unwrap();
    assert_eq!(
        endpoint.path.symlink_metadata().unwrap().mode() & 0o777,
        0o600
    );
    let announce = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        endpoint.announce(&mut stream).await.unwrap();
    };
    let (connected, ()) = tokio::join!(endpoint.connect(), announce);
    assert!(matches!(connected.unwrap(), Owner::Connected(_)));
    fs::set_permissions(&endpoint.path, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(endpoint.connect().await.is_err());
    fs::set_permissions(&endpoint.path, fs::Permissions::from_mode(0o600)).unwrap();
    drop(listener);
    let Owner::Stale(stale) = endpoint.connect().await.unwrap() else {
        panic!("expected refusal")
    };
    assert_eq!(owned, stale);
    // An old refused connection must never authorize unlinking a live replacement.
    let old_path = path.join("old.sock");
    fs::rename(&endpoint.path, &old_path).unwrap();
    let (live, replacement) = endpoint.bind().unwrap();
    assert!(endpoint.unlink(stale).is_err());
    assert_eq!(
        Identity::from(&endpoint.owned_socket().unwrap()),
        replacement
    );
    drop(live);
    endpoint.unlink(replacement).unwrap();
    fs::remove_file(old_path).unwrap();
    fs::remove_dir(&path).unwrap();
    fs::remove_dir(&base).unwrap();
}

#[tokio::test]
async fn stop_discovery_requires_no_router_namespace() {
    let path = std::env::temp_dir().join(format!("vnet-dns-stop-{}", std::process::id()));
    let uid = fs::metadata("/proc/self").unwrap().uid();
    let active = ControlEndpoint::in_directory(&path, "blue", uid).unwrap();
    let (listener, id) = active.bind().unwrap();
    let teardown = ControlEndpoint::stop_in(&path, "blue", uid, active.host).unwrap();
    assert!(teardown.bind().is_err());
    let serve = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (req, op) = active.receive_request(&mut stream, "blue").await.unwrap();
        assert!(matches!(op, ValidatedDnsControlOperation::Stop));
        drop(listener);
        active.unlink(id).unwrap();
        respond(&mut stream, &req, DnsControlResult::Stopped)
            .await
            .unwrap();
    };
    let stop = async {
        let Owner::Previous(old) = teardown.connect().await.unwrap() else {
            panic!("expected stop-only connection")
        };
        old.stop("blue", 9).await.unwrap();
        assert!(matches!(teardown.connect().await.unwrap(), Owner::Missing));
    };
    tokio::join!(serve, stop);
    fs::remove_dir(path).unwrap();
}

#[tokio::test]
async fn previous_owner_receives_only_an_acknowledged_stop() {
    let (mut client, mut owner) = UnixStream::pair().unwrap();
    owner.write_u64(11).await.unwrap();
    owner.write_u64(12).await.unwrap();
    owner.write_u8(4).await.unwrap();
    let actual = read_scope(&mut client).await.unwrap();
    let Owner::Previous(previous) = classify_owner(
        client,
        Some(ListenerScope {
            namespace: Identity {
                device: 11,
                inode: 13,
            },
            family: 4,
        }),
        actual,
    ) else {
        panic!("wrong namespace was accepted")
    };
    let serve = async {
        let (request, op) = receive(&mut owner, "blue").await.unwrap();
        assert!(matches!(op, ValidatedDnsControlOperation::Stop));
        respond(&mut owner, &request, DnsControlResult::Stopped)
            .await
            .unwrap();
    };
    let (result, ()) = tokio::join!(previous.stop("blue", 19), serve);
    result.unwrap();
}

#[tokio::test]
async fn oversized_outgoing_message_never_writes_a_header() {
    let (mut client, mut owner) = UnixStream::pair().unwrap();
    assert!(
        write_frame(&mut client, &"x".repeat(MAX_FRAME))
            .await
            .is_err()
    );
    drop(client);
    assert_eq!(owner.read(&mut [0; 1]).await.unwrap(), 0);
}

#[tokio::test]
async fn peer_with_right_uid_and_wrong_management_namespace_is_denied() {
    let (client, mut owner) = UnixStream::pair().unwrap();
    let peer_uid = owner.peer_cred().unwrap().uid();
    let endpoint = ControlEndpoint {
        path: PathBuf::from("unused"),
        uid: peer_uid,
        scope: Some(ListenerScope {
            namespace: Identity {
                device: 1,
                inode: 2,
            },
            family: 4,
        }),
        host: Identity {
            device: 0,
            inode: 0,
        },
    };
    let result = endpoint.announce(&mut owner).await;
    assert!(
        matches!(result, Err(ControlError::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied)
    );
    assert_eq!(
        client.try_read(&mut [0; 1]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

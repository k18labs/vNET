use ipnet::IpNet;
use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    str::FromStr,
};
use vnet_core::{GatewaySpec, NetworkConfig, NetworkSpec, SubnetSpec};
use vnet_sdk::ApiClient;

fn config() -> NetworkConfig {
    NetworkConfig {
        network: NetworkSpec {
            name: "blue".into(),
            cidr: ipnet::IpNet::from_str("10.20.0.0/16").unwrap(),
            default_policy: "deny".into(),
            encryption: "wireguard".into(),
        },
        subnets: vec![SubnetSpec {
            name: "app".into(),
            cidr: ipnet::IpNet::from_str("10.20.1.0/24").unwrap(),
        }],
        policies: vec![],
        peering_policies: vec![],
        dns: None,
        gateway: Some(GatewaySpec {
            enabled: false,
            node_identity: None,
            nat: false,
            uplink_interface: None,
            ingress: vec![],
            egress: vec![],
        }),
    }
}

#[tokio::test]
async fn administrator_identity_routes_round_trip_through_live_router() {
    const KEY_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const KEY_B: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
    let store = vnet_controller::Store::in_memory().unwrap();
    store.apply(&config()).unwrap();
    let token = "sdk-identity-contract-token-0123456789";
    let app = vnet_api::router_with_identity(
        store,
        vnet_identity::IdentityStore::in_memory().unwrap(),
        vnet_api::ApiToken::new(token).unwrap(),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = ApiClient::new(format!("http://{address}"), token).unwrap();

    let prefix = IpNet::from_str("10.20.2.0/24").unwrap();
    let issued = client
        .issue_enrollment_idempotent("blue", "node-a", &[prefix], 300, "issue-node-a-01")
        .await
        .unwrap();
    let issued_replay = client
        .issue_enrollment_idempotent("blue", "node-a", &[prefix], 300, "issue-node-a-01")
        .await
        .unwrap();
    assert_eq!(issued.token, issued_replay.token);
    assert_eq!(issued.network, "blue");
    assert!(!issued.token.is_empty());
    let issued_debug = format!("{issued:?}");
    assert!(!issued_debug.contains(&issued.token));
    assert!(issued_debug.contains("[redacted]"));
    let enrolled = client
        .enroll_idempotent(&issued.token, KEY_A, "enroll-node-a-01")
        .await
        .unwrap();
    let enrolled_replay = client
        .enroll_idempotent(&issued.token, KEY_A, "enroll-node-a-01")
        .await
        .unwrap();
    assert_eq!(enrolled.identity, enrolled_replay.identity);
    assert_eq!(enrolled.identity, "node-a");
    assert_eq!(enrolled.network, "blue");
    assert_eq!(enrolled.authorized_prefixes, vec![prefix]);

    let peers = client.authorized_peers("blue").await.unwrap();
    assert_eq!(peers.items.len(), 1);
    assert_eq!(peers.items[0].tunnel_public_key, KEY_A);
    assert_eq!(peers.items[0].allowed_prefixes, vec![prefix]);

    let underlay: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51820));
    client
        .set_identity_endpoint_idempotent(
            "node-a",
            Some("blue"),
            underlay,
            "set-node-a-endpoint-01",
        )
        .await
        .unwrap();
    client
        .set_identity_endpoint_idempotent(
            "node-a",
            Some("blue"),
            underlay,
            "set-node-a-endpoint-01",
        )
        .await
        .unwrap();
    assert_eq!(
        client.authorized_peers("blue").await.unwrap().items[0].endpoint,
        Some(underlay)
    );
    client
        .rotate_key_idempotent("node-a", Some("blue"), KEY_A, KEY_B, "rotate-node-a-01")
        .await
        .unwrap();
    client
        .rotate_key_idempotent("node-a", Some("blue"), KEY_A, KEY_B, "rotate-node-a-01")
        .await
        .unwrap();
    assert_eq!(
        client.authorized_peers("blue").await.unwrap().items[0].tunnel_public_key,
        KEY_B
    );

    let fingerprint_a = "a".repeat(64);
    let fingerprint_b = "b".repeat(64);
    let provisioned = client
        .provision_agent_credential_idempotent(
            "blue",
            "node-a",
            &fingerprint_a,
            "provision-agent-credential-01",
        )
        .await
        .unwrap();
    let provisioned_replay = client
        .provision_agent_credential_idempotent(
            "blue",
            "node-a",
            &fingerprint_a,
            "provision-agent-credential-01",
        )
        .await
        .unwrap();
    assert_eq!(provisioned.fingerprint, fingerprint_a);
    assert_eq!(provisioned_replay.fingerprint, fingerprint_a);
    let replaced = client
        .replace_agent_credential_idempotent(
            "blue",
            "node-a",
            &fingerprint_a,
            &fingerprint_b,
            "replace-agent-credential-01",
        )
        .await
        .unwrap();
    let replaced_replay = client
        .replace_agent_credential_idempotent(
            "blue",
            "node-a",
            &fingerprint_a,
            &fingerprint_b,
            "replace-agent-credential-01",
        )
        .await
        .unwrap();
    assert_eq!(replaced.fingerprint, fingerprint_b);
    assert_eq!(replaced_replay.fingerprint, fingerprint_b);

    let endpoint = client
        .create_endpoint("blue", "app", "web", 1)
        .await
        .unwrap();
    let assignments = client.assigned_endpoints("blue", "node-a").await.unwrap();
    assert!(assignments.items.is_empty());
    let assigned = client
        .set_assigned_endpoints_idempotent(
            "blue",
            "node-a",
            std::slice::from_ref(&endpoint.value.id),
            "assign-endpoint-node-a-01",
        )
        .await
        .unwrap();
    let assigned_replay = client
        .set_assigned_endpoints_idempotent(
            "blue",
            "node-a",
            std::slice::from_ref(&endpoint.value.id),
            "assign-endpoint-node-a-01",
        )
        .await
        .unwrap();
    assert_eq!(assigned.items, vec![endpoint.value]);
    assert_eq!(assigned.items, assigned_replay.items);
    let status = client.node_status("blue", "node-a").await.unwrap();
    assert_eq!(status.identity, "node-a");
    assert_eq!(status.network, "blue");
    assert_eq!(status.freshness, "neverReported");
    assert!(status.last_report.is_none());

    client
        .revoke_agent_credential_idempotent("blue", "node-a", "revoke-agent-credential-01")
        .await
        .unwrap();
    client
        .revoke_agent_credential_idempotent("blue", "node-a", "revoke-agent-credential-01")
        .await
        .unwrap();
    client
        .revoke_identity_idempotent("node-a", "revoke-node-a-01")
        .await
        .unwrap();
    client
        .revoke_identity_idempotent("node-a", "revoke-node-a-01")
        .await
        .unwrap();
    assert!(
        client
            .authorized_peers("blue")
            .await
            .unwrap()
            .items
            .is_empty()
    );
    server.abort();
}

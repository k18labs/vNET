use std::{net::SocketAddr, str::FromStr};
use vnet_core::{NetworkConfig, NetworkSpec};
use vnet_sdk::ApiClient;

fn network(name: &str, cidr: &str) -> NetworkConfig {
    NetworkConfig {
        network: NetworkSpec {
            name: name.into(),
            cidr: ipnet::IpNet::from_str(cidr).unwrap(),
            default_policy: "deny".into(),
            encryption: "wireguard".into(),
        },
        subnets: vec![],
        policies: vec![],
        peering_policies: vec![],
        dns: None,
        gateway: None,
    }
}

#[tokio::test]
async fn client_manages_bilateral_peering_with_idempotent_writes() {
    let store = vnet_controller::Store::in_memory().unwrap();
    store.apply(&network("blue", "10.20.0.0/16")).unwrap();
    store.apply(&network("green", "10.30.0.0/16")).unwrap();
    let token = "sdk-peering-contract-token-0123456789";
    let app = vnet_api::router(store, vnet_api::ApiToken::new(token).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address: SocketAddr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = ApiClient::new(format!("http://{address}"), token).unwrap();

    let first = client
        .approve_network_peering_idempotent("blue", "green", "approve-blue-green-01")
        .await
        .unwrap();
    let first_replay = client
        .approve_network_peering_idempotent("blue", "green", "approve-blue-green-01")
        .await
        .unwrap();
    assert_eq!(first, first_replay);
    assert!(!first.active);
    assert!(first.approved_by_network);
    assert!(!first.approved_by_peer);

    let (second, metadata) = client
        .approve_network_peering_with_operation("green", "blue")
        .await
        .unwrap();
    assert!(second.active);
    assert_eq!(metadata.revision, Some(3));
    assert_eq!(metadata.peer_revision, Some(3));
    let blue = client.network_peerings("blue").await.unwrap();
    let green = client.network_peerings("green").await.unwrap();
    assert_eq!(blue.items.len(), 1);
    assert_eq!(blue.items[0].network, "blue");
    assert_eq!(blue.items[0].peer, "green");
    assert!(blue.items[0].active);
    assert_eq!(green.items.len(), 1);
    assert_eq!(green.items[0].network, "green");
    assert_eq!(green.items[0].peer, "blue");
    assert!(green.items[0].active);

    client
        .revoke_network_peering_idempotent("blue", "green", "revoke-blue-green-01")
        .await
        .unwrap();
    client
        .revoke_network_peering_idempotent("blue", "green", "revoke-blue-green-01")
        .await
        .unwrap();
    assert!(
        client
            .network_peerings("blue")
            .await
            .unwrap()
            .items
            .is_empty()
    );
    assert!(
        client
            .network_peerings("green")
            .await
            .unwrap()
            .items
            .is_empty()
    );
    server.abort();
}

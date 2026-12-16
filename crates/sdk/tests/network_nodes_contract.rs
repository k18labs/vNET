use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use vnet_sdk::ApiClient;

const TOKEN: &str = "sdk-network-nodes-contract-token-012345";
const PUBLIC_KEY: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";

#[tokio::test]
async fn client_lists_authorized_nodes_for_a_network() {
    let store = vnet_controller::Store::in_memory().unwrap();
    store
        .apply(&vnet_core::NetworkConfig {
            network: vnet_core::NetworkSpec {
                name: "blue".into(),
                cidr: "10.20.0.0/16".parse().unwrap(),
                default_policy: "deny".into(),
                encryption: "wireguard".into(),
            },
            subnets: vec![],
            policies: vec![],
            peering_policies: vec![],
            dns: None,
            gateway: None,
        })
        .unwrap();
    let identities = vnet_identity::IdentityStore::in_memory().unwrap();
    let enrollment = identities
        .issue_enrollment("blue", "node-b", &["10.20.2.0/24".parse().unwrap()], 300)
        .unwrap();
    identities
        .enroll(&enrollment.secret, PUBLIC_KEY, 100)
        .unwrap();
    let endpoint: SocketAddr =
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 2), 51820));
    identities
        .set_membership_endpoint(Some("blue"), "node-b", endpoint)
        .unwrap();

    let app =
        vnet_api::router_with_identity(store, identities, vnet_api::ApiToken::new(TOKEN).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = ApiClient::new(format!("http://{address}"), TOKEN).unwrap();

    let nodes = client.list_nodes("blue").await.unwrap();
    assert_eq!(nodes.network, "blue");
    assert_eq!(nodes.items.len(), 1);
    assert_eq!(nodes.items[0].identity, "node-b");
    assert_eq!(nodes.items[0].tunnel_public_key, PUBLIC_KEY);
    assert_eq!(nodes.items[0].endpoint, Some(endpoint));
    assert_eq!(
        nodes.items[0].allowed_prefixes,
        vec!["10.20.2.0/24".parse().unwrap()]
    );

    server.abort();
}

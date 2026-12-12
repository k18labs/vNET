use std::net::SocketAddr;
use vnet_core::{
    GatewaySpec, NetworkConfig, NetworkSpec, PolicyAction, PolicySpec, Protocol, SubnetSpec,
};
use vnet_sdk::ApiClient;

const TOKEN: &str = "sdk-route-policy-contract-token-012345";
const PUBLIC_KEY: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";

fn config() -> NetworkConfig {
    NetworkConfig {
        network: NetworkSpec {
            name: "blue".into(),
            cidr: "10.20.0.0/16".parse().unwrap(),
            default_policy: "deny".into(),
            encryption: "wireguard".into(),
        },
        subnets: vec![SubnetSpec {
            name: "app".into(),
            cidr: "10.20.1.0/24".parse().unwrap(),
        }],
        policies: vec![PolicySpec {
            name: "https".into(),
            source: "app".into(),
            destination: "app".into(),
            source_endpoint_id: None,
            destination_endpoint_id: None,
            protocol: Protocol::Tcp,
            ports: vec![443],
            action: PolicyAction::Allow,
        }],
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
async fn client_reads_revisioned_policy_and_route_intent() {
    let store = vnet_controller::Store::in_memory().unwrap();
    store.apply(&config()).unwrap();
    let identity = vnet_identity::IdentityStore::in_memory().unwrap();
    let enrollment = identity
        .issue_enrollment("blue", "node-b", &["10.20.2.0/24".parse().unwrap()], 300)
        .unwrap();
    identity
        .enroll(&enrollment.secret, PUBLIC_KEY, 100)
        .unwrap();
    identity
        .set_membership_endpoint(Some("blue"), "node-b", "192.0.2.2:51820".parse().unwrap())
        .unwrap();

    let app =
        vnet_api::router_with_identity(store, identity, vnet_api::ApiToken::new(TOKEN).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address: SocketAddr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = ApiClient::new(format!("http://{address}"), TOKEN).unwrap();

    let policies = client.network_policies("blue").await.unwrap();
    assert_eq!(policies.api_version, "v1");
    assert_eq!(policies.network, "blue");
    assert_eq!(policies.revision, 1);
    assert_eq!(policies.state, "desired");
    assert_eq!(policies.items.len(), 1);
    assert_eq!(policies.items[0].name, "https");

    let routes = client.network_routes("blue").await.unwrap();
    assert_eq!(routes.api_version, "v1");
    assert_eq!(routes.revision, 1);
    assert_eq!(routes.state, "desired");
    assert!(routes.items.iter().any(|route| {
        route.kind == "local_subnet"
            && route.destination == "10.20.1.0/24".parse().unwrap()
            && route.subnet.as_deref() == Some("app")
    }));
    assert!(routes.items.iter().any(|route| {
        route.kind == "authorized_overlay_prefix"
            && route.destination == "10.20.2.0/24".parse().unwrap()
            && route.peer.as_deref() == Some("node-b")
            && route.underlay_endpoint == Some("192.0.2.2:51820".parse().unwrap())
    }));

    let missing = client.network_routes("missing").await.unwrap_err();
    assert_eq!(missing.status().as_u16(), 404);
    server.abort();
}

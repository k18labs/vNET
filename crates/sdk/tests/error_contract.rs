use std::{net::SocketAddr, str::FromStr, time::Duration};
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

async fn start_server(limits: vnet_api::RateLimitConfig) -> (String, tokio::task::JoinHandle<()>) {
    let store = vnet_controller::Store::in_memory().unwrap();
    store.apply(&config()).unwrap();
    let token = "sdk-error-contract-token-0123456789";
    let app =
        vnet_api::router_with_rate_limits(store, vnet_api::ApiToken::new(token).unwrap(), limits);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address: SocketAddr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{address}"), server)
}

#[tokio::test]
async fn client_exposes_authentication_and_precondition_errors() {
    let limits = vnet_api::RateLimitConfig::default();
    let (base_url, server) = start_server(limits).await;

    let unauthorized = ApiClient::new(&base_url, "wrong-token-0123456789abcdef").unwrap();
    let error = unauthorized.get_network("blue").await.unwrap_err();
    assert_eq!(error.status().as_u16(), 401);
    assert!(error.request_id().is_some());

    let authorized = ApiClient::new(&base_url, "sdk-error-contract-token-0123456789").unwrap();
    let error = authorized.apply_network(&config(), None).await.unwrap_err();
    assert_eq!(error.status().as_u16(), 428);
    assert_eq!(error.code(), Some("precondition_required"));
    assert!(error.request_id().is_some());
    server.abort();
}

#[tokio::test]
async fn client_exposes_retry_after_for_rate_limited_mutations() {
    let limits = vnet_api::RateLimitConfig::new(1, 1, Duration::from_secs(60)).unwrap();
    let (base_url, server) = start_server(limits).await;
    let client = ApiClient::new(&base_url, "sdk-error-contract-token-0123456789").unwrap();

    let current = client.get_network("blue").await.unwrap();
    let first = client
        .create_endpoint("blue", "app", "web", current.revision)
        .await
        .unwrap();
    let error = client
        .create_endpoint("blue", "app", "api", first.revision)
        .await
        .unwrap_err();
    assert_eq!(error.status().as_u16(), 429);
    assert_eq!(error.code(), Some("rate_limit_exceeded"));
    assert!(error.retry_after().is_some());
    server.abort();
}

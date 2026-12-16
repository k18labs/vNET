use std::{net::SocketAddr, str::FromStr};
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
async fn client_preserves_revisions_and_decodes_stale_write_errors() {
    let store = vnet_controller::Store::in_memory().unwrap();
    store.apply(&config()).unwrap();
    let token = "sdk-contract-token-0123456789abcdef";
    let app = vnet_api::router(store, vnet_api::ApiToken::new(token).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address: SocketAddr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = ApiClient::new(format!("http://{address}"), token).unwrap();

    let current = client.get_network("blue").await.unwrap();
    assert_eq!(current.revision, 1);
    let listed = client.list_networks().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].value.network.name, "blue");
    assert_eq!(listed[0].revision, 1);
    let status = client.network_status("blue").await.unwrap();
    assert_eq!(status.desired_revision, 1);
    assert_eq!(status.observed_revision, 0);
    assert_eq!(status.status, "pending");
    let subnets = client.network_subnets("blue").await.unwrap();
    assert_eq!(subnets.revision, 1);
    assert_eq!(subnets.state, "desired");
    assert_eq!(subnets.items[0].name, "app");
    let gateway = client.network_gateway("blue").await.unwrap();
    assert_eq!(gateway.revision, 1);
    assert_eq!(gateway.state, "desired");
    assert!(gateway.gateway.is_some());
    let created = client
        .create_endpoint("blue", "app", "web", current.revision)
        .await
        .unwrap();
    assert_eq!(created.value.network, "blue");
    assert_eq!(created.revision, 2);
    let create_operation_id = created.operation_id.clone().unwrap();
    let create_operation = client.operation(&create_operation_id).await.unwrap();
    assert_eq!(create_operation.kind, "endpoint.create");
    assert_eq!(create_operation.revision, 2);
    assert_eq!(create_operation.status, "pending");
    let endpoints = client.list_endpoints("blue").await.unwrap();
    assert_eq!(endpoints.items, vec![created.value.clone()]);
    let updated = client
        .apply_network(&config(), Some(created.revision))
        .await
        .unwrap();
    assert_eq!(updated.value.network, "blue");
    assert_eq!(updated.revision, 3);
    assert!(updated.operation_id.is_some());
    let operation_page = client
        .operations(Some("blue"), None, Some(2))
        .await
        .unwrap();
    assert_eq!(operation_page.items.len(), 2);
    assert_eq!(operation_page.items[0].revision, 3);
    assert_eq!(operation_page.items[1].revision, 2);
    assert!(operation_page.next_cursor.is_some());
    let earlier_operations = client
        .operations(Some("blue"), operation_page.next_cursor, Some(2))
        .await
        .unwrap();
    assert_eq!(earlier_operations.items.len(), 1);
    assert_eq!(earlier_operations.items[0].revision, 1);
    let audit = client.audit_events(None, Some(1)).await.unwrap();
    assert_eq!(audit.items.len(), 1);
    assert_eq!(audit.items[0].method.as_deref(), Some("POST"));
    assert_eq!(audit.items[0].target, "/v1/networks");
    assert_eq!(audit.items[0].actor_fingerprint.as_ref().unwrap().len(), 64);
    assert_eq!(audit.items[0].source, vnet_sdk::AuditSource::Http);
    let cursor = audit
        .next_cursor
        .expect("an older mutation must have a cursor");
    let previous_page = client.audit_events(Some(cursor), Some(1)).await.unwrap();
    assert_eq!(previous_page.items[0].target, "/v1/networks/blue/endpoints");
    assert_eq!(previous_page.items[0].response_status, Some(201));
    assert_eq!(previous_page.next_cursor, None);

    let stale = client
        .create_endpoint("blue", "app", "database", current.revision)
        .await
        .unwrap_err();
    assert_eq!(stale.status().as_u16(), 412);
    assert_eq!(stale.code(), Some("revision_mismatch"));

    let stale_delete = client
        .delete_endpoint("blue", "web", current.revision)
        .await
        .unwrap_err();
    assert_eq!(stale_delete.status().as_u16(), 412);
    assert_eq!(stale_delete.code(), Some("revision_mismatch"));

    let removed_endpoint = client
        .delete_endpoint("blue", "web", updated.revision)
        .await
        .unwrap();
    assert_eq!(removed_endpoint.value.status, "deleting");
    assert_eq!(removed_endpoint.value.endpoint, created.value);
    assert!(removed_endpoint.operation_id.is_some());
    assert!(
        client
            .list_endpoints("blue")
            .await
            .unwrap()
            .items
            .is_empty()
    );

    let stale_network_delete = client
        .delete_network("blue", updated.revision)
        .await
        .unwrap_err();
    assert_eq!(stale_network_delete.status().as_u16(), 412);
    assert_eq!(stale_network_delete.code(), Some("revision_mismatch"));

    let deleted_network = client
        .delete_network("blue", removed_endpoint.revision)
        .await
        .unwrap();
    assert_eq!(deleted_network.network, "blue");
    assert_eq!(deleted_network.status, "deleting");
    let delete_operation = client
        .operation(deleted_network.operation_id.as_deref().unwrap())
        .await
        .unwrap();
    assert_eq!(delete_operation.kind, "network.delete");
    server.abort();
}

#[tokio::test]
async fn client_decodes_an_unconfigured_gateway_explicitly() {
    let store = vnet_controller::Store::in_memory().unwrap();
    let mut config = config();
    config.gateway = None;
    store.apply(&config).unwrap();
    let token = "sdk-gateway-contract-token-0123456789";
    let app = vnet_api::router(store, vnet_api::ApiToken::new(token).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = ApiClient::new(format!("http://{address}"), token).unwrap();
    let gateway = client.network_gateway("blue").await.unwrap();
    assert_eq!(gateway.state, "absent");
    assert!(gateway.gateway.is_none());
    server.abort();
}

#[tokio::test]
async fn client_replays_an_idempotent_network_write() {
    let store = vnet_controller::Store::in_memory().unwrap();
    let token = "sdk-idempotency-token-0123456789abcdef";
    let app = vnet_api::router(store.clone(), vnet_api::ApiToken::new(token).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address: SocketAddr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = ApiClient::new(format!("http://{address}"), token).unwrap();

    let created = client
        .apply_network_idempotent(&config(), None, "sdk-create-blue-01")
        .await
        .unwrap();
    let replay = client
        .apply_network_idempotent(&config(), None, "sdk-create-blue-01")
        .await
        .unwrap();

    assert_eq!(created.revision, replay.revision);
    assert_eq!(created.value.network, replay.value.network);
    assert_eq!(created.value.status, replay.value.status);
    assert_eq!(
        store.networks().unwrap()[0].1,
        created.revision,
        "the replay must not create a second desired-state revision"
    );
    server.abort();
}

#[tokio::test]
async fn client_replays_an_idempotent_endpoint_allocation() {
    let store = vnet_controller::Store::in_memory().unwrap();
    store.apply(&config()).unwrap();
    let token = "sdk-endpoint-idempotency-token-0123456789";
    let app = vnet_api::router(store.clone(), vnet_api::ApiToken::new(token).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address: SocketAddr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = ApiClient::new(format!("http://{address}"), token).unwrap();

    let created = client
        .create_endpoint_idempotent("blue", "app", "web", 1, "sdk-endpoint-web-01")
        .await
        .unwrap();
    let replay = client
        .create_endpoint_idempotent("blue", "app", "web", 1, "sdk-endpoint-web-01")
        .await
        .unwrap();

    assert_eq!(created.revision, replay.revision);
    assert_eq!(created.value, replay.value);
    assert_eq!(store.endpoints(Some("blue")).unwrap().len(), 1);
    assert_eq!(store.networks().unwrap()[0].1, created.revision);
    server.abort();
}

#[tokio::test]
async fn client_replays_idempotent_endpoint_and_network_deletions() {
    let store = vnet_controller::Store::in_memory().unwrap();
    store.apply(&config()).unwrap();
    let token = "sdk-delete-idempotency-token-0123456789";
    let app = vnet_api::router(store.clone(), vnet_api::ApiToken::new(token).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address: SocketAddr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = ApiClient::new(format!("http://{address}"), token).unwrap();
    let endpoint = client
        .create_endpoint_idempotent("blue", "app", "web", 1, "create-web-for-delete")
        .await
        .unwrap();

    let removed = client
        .delete_endpoint_idempotent("blue", "web", endpoint.revision, "delete-web-01")
        .await
        .unwrap();
    let endpoint_replay = client
        .delete_endpoint_idempotent("blue", "web", endpoint.revision, "delete-web-01")
        .await
        .unwrap();
    assert_eq!(removed, endpoint_replay);
    assert_eq!(store.networks().unwrap()[0].1, removed.revision);

    let deleted = client
        .delete_network_idempotent("blue", removed.revision, "delete-blue-01")
        .await
        .unwrap();
    let network_replay = client
        .delete_network_idempotent("blue", removed.revision, "delete-blue-01")
        .await
        .unwrap();
    assert_eq!(deleted, network_replay);
    assert_eq!(deleted.status, "deleting");
    assert!(matches!(
        store.desired_state("blue").unwrap(),
        Some(vnet_controller::DesiredState::Removed(_))
    ));
    server.abort();
}

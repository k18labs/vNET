use vnet_sdk::ApiClient;

#[tokio::test]
async fn client_decodes_the_public_health_response() {
    let store = vnet_controller::Store::in_memory().unwrap();
    let app = vnet_api::router(
        store,
        vnet_api::ApiToken::new("sdk-health-contract-token-0123456789").unwrap(),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = ApiClient::new(
        format!("http://{address}"),
        "sdk-health-contract-token-0123456789",
    )
    .unwrap();

    let health = client.health().await.unwrap();
    assert_eq!(health.status, "ok");
    assert_eq!(health.api, "v1");

    let metrics = client.metrics().await.unwrap();
    assert!(metrics.contains("vnet_networks 0\n"));
    assert!(metrics.contains("vnet_endpoints 0\n"));

    server.abort();
}

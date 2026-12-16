use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderValue, Request, StatusCode, header::CONTENT_TYPE},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
};
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs, io,
    net::IpAddr,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener as StdUnixListener, UnixStream},
    },
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{net::UnixListener, sync::Semaphore, time::timeout};

use super::Service;

const MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_IN_FLIGHT: usize = 32;
const REQUEST_DEADLINE: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct ApiState {
    // The same trusted store and dataplane service used by the framed helper.
    service: Arc<Service>,
    permits: Arc<Semaphore>,
}

pub(super) fn prepare_docker_socket(path: &Path) -> io::Result<StdUnixListener> {
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Docker socket path must be absolute",
        ));
    }
    let parent = path.parent().unwrap().canonicalize()?;
    let parent_meta = fs::symlink_metadata(&parent)?;
    if !parent_meta.is_dir() || parent_meta.uid() != 0 || parent_meta.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Docker plugin socket directory must be root-owned and not group/world writable",
        ));
    }
    let socket_path = parent.join(path.file_name().unwrap());
    match fs::symlink_metadata(&socket_path) {
        Ok(existing) if existing.file_type().is_socket() && existing.uid() == 0 => {
            match UnixStream::connect(&socket_path) {
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "another Docker plugin listener already owns this socket",
                    ));
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) =>
                {
                    let current = fs::symlink_metadata(&socket_path)?;
                    if !current.file_type().is_socket()
                        || current.uid() != 0
                        || current.dev() != existing.dev()
                        || current.ino() != existing.ino()
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            "Docker socket path changed during stale-socket check",
                        ));
                    }
                    fs::remove_file(&socket_path)?;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "refusing to replace a non-root Docker plugin socket path",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = StdUnixListener::bind(&socket_path)?;
    let bytes = std::ffi::CString::new(socket_path.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid Docker socket path"))?;
    if unsafe { libc::chown(bytes.as_ptr(), 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

pub(super) async fn serve(listener: StdUnixListener, service: Arc<Service>) -> io::Result<()> {
    let listener = UnixListener::from_std(listener).map_err(io::Error::other)?;
    axum::serve(listener, router(service))
        .await
        .map_err(io::Error::other)
}

fn router(service: Arc<Service>) -> Router {
    let state = ApiState {
        service,
        permits: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
    };
    Router::new()
        .route("/Plugin.Activate", post(activate))
        .route("/NetworkDriver.GetCapabilities", post(network_capabilities))
        .route(
            "/NetworkDriver.GwAllocCheck",
            post(gateway_allocation_check),
        )
        .route("/NetworkDriver.CreateNetwork", post(create_network))
        .route("/NetworkDriver.DeleteNetwork", post(delete_network))
        .route("/NetworkDriver.CreateEndpoint", post(create_endpoint))
        .route("/NetworkDriver.EndpointOperInfo", post(endpoint_oper_info))
        .route("/NetworkDriver.DeleteEndpoint", post(delete_endpoint))
        .route("/NetworkDriver.Join", post(join_endpoint))
        .route("/NetworkDriver.Leave", post(leave_endpoint))
        .route("/NetworkDriver.DiscoverNew", post(discover))
        .route("/NetworkDriver.DiscoverDelete", post(discover))
        .route(
            "/NetworkDriver.ProgramExternalConnectivity",
            post(program_external_connectivity),
        )
        .route(
            "/NetworkDriver.RevokeExternalConnectivity",
            post(revoke_external_connectivity),
        )
        .route("/IpamDriver.GetCapabilities", post(ipam_capabilities))
        .route(
            "/IpamDriver.GetDefaultAddressSpaces",
            post(default_address_spaces),
        )
        .route("/IpamDriver.RequestPool", post(request_pool))
        .route("/IpamDriver.ReleasePool", post(release_pool))
        .route("/IpamDriver.RequestAddress", post(request_address))
        .route("/IpamDriver.ReleaseAddress", post(release_address))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_limits,
        ))
        .with_state(state)
}

async fn enforce_limits(
    State(state): State<ApiState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let permit = match timeout(REQUEST_DEADLINE, state.permits.acquire()).await {
        Ok(Ok(permit)) => permit,
        _ => return (StatusCode::SERVICE_UNAVAILABLE, "plugin is busy").into_response(),
    };
    let (mut parts, body) = request.into_parts();
    let bytes = match timeout(REQUEST_DEADLINE, to_bytes(body, MAX_BODY_BYTES)).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => {
            drop(permit);
            return (StatusCode::PAYLOAD_TOO_LARGE, "request body exceeds 1 MiB").into_response();
        }
        Err(_) => {
            drop(permit);
            return (StatusCode::REQUEST_TIMEOUT, "request body timed out").into_response();
        }
    };
    // Docker Engine sends the vendor JSON type on most callbacks, but some
    // libnetwork callbacks arrive without Content-Type. The route contract
    // already requires JSON, so let serde validate the bounded body in that
    // case instead of rejecting it at the HTTP extractor boundary.
    if !parts.headers.contains_key(CONTENT_TYPE) {
        parts
            .headers
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    }
    let request = Request::from_parts(parts, Body::from(bytes));
    let response = match timeout(REQUEST_DEADLINE, next.run(request)).await {
        Ok(response) => response,
        Err(_) => (StatusCode::GATEWAY_TIMEOUT, "plugin request timed out").into_response(),
    };
    drop(permit);
    response
}

async fn activate() -> Json<Value> {
    Json(json!({"Implements": ["NetworkDriver", "IpamDriver"]}))
}

async fn program_external_connectivity(Json(request): Json<Value>) -> Json<Value> {
    if let Some(options) = request.get("Options").and_then(Value::as_object) {
        for (key, value) in options {
            let empty_port_list = matches!(
                key.as_str(),
                "com.docker.network.endpoint.exposedports" | "com.docker.network.portmap"
            ) && value.as_array().is_some_and(Vec::is_empty);
            let disabled_6to4_proxy = key == "com.docker.network.driver.private.no_proxy_6to4"
                && value.as_bool() == Some(false);
            if !empty_port_list && !disabled_6to4_proxy {
                return docker_error("Docker external port publishing is not supported");
            }
        }
    }
    Json(json!({}))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct PoolRequest {
    #[serde(rename = "AddressSpace", default)]
    _address_space: String,
    #[serde(default)]
    pool: String,
    #[serde(default)]
    sub_pool: String,
    #[serde(default)]
    options: std::collections::HashMap<String, String>,
    #[serde(default)]
    v6: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct PoolReleaseRequest {
    #[serde(rename = "PoolID")]
    pool_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct AddressRequest {
    #[serde(rename = "PoolID")]
    pool_id: String,
    #[serde(default)]
    address: String,
    #[serde(default)]
    options: std::collections::HashMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct AddressReleaseRequest {
    #[serde(rename = "PoolID")]
    pool_id: String,
    address: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct DockerOptionsRequest {
    #[serde(rename = "NetworkID", default)]
    _network_id: String,
    #[serde(default)]
    _host: std::collections::HashMap<String, String>,
    #[serde(default)]
    options: std::collections::HashMap<String, Value>,
}

async fn network_capabilities() -> Json<Value> {
    Json(json!({"Scope": "local", "ConnectivityScope": "local", "GwAllocChecker": true}))
}

async fn gateway_allocation_check(
    State(state): State<ApiState>,
    Json(request): Json<DockerOptionsRequest>,
) -> Json<Value> {
    let service = Arc::clone(&state.service);
    match run_blocking(move || {
        let options = driver_options(request.options)?;
        let (network, subnet_name) = ipam_network_options(&options)?;
        let (_, config) = service
            .store
            .get_network(&network)
            .map_err(|error| error.to_string())?;
        let subnet = config
            .subnets
            .iter()
            .find(|subnet| subnet.name == subnet_name)
            .ok_or_else(|| "configured vNET subnet does not exist".to_owned())?;
        let ipv6 = subnet.cidr.addr().is_ipv6();
        Ok(json!({"SkipIPv4": !ipv6, "SkipIPv6": ipv6}))
    })
    .await
    {
        Ok(body) => Json(body),
        Err(error) => docker_error(error),
    }
}

async fn ipam_capabilities() -> Json<Value> {
    Json(json!({"RequiresMACAddress": true, "RequiresRequestReplay": false}))
}

async fn default_address_spaces() -> Json<Value> {
    Json(json!({"LocalDefaultAddressSpace": "local", "GlobalDefaultAddressSpace": "global"}))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct PoolData {
    #[serde(default)]
    pool: String,
    #[serde(rename = "PoolID", default)]
    _pool_id: String,
    #[serde(rename = "AddressSpace", default)]
    _address_space: String,
    #[serde(default)]
    gateway: String,
    #[serde(default)]
    aux_addresses: std::collections::HashMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct CreateNetworkRequest {
    #[serde(rename = "NetworkID")]
    network_id: String,
    #[serde(default)]
    options: std::collections::HashMap<String, Value>,
    #[serde(rename = "IPv4Data", default)]
    ipv4_data: Vec<PoolData>,
    #[serde(rename = "IPv6Data", default)]
    ipv6_data: Vec<PoolData>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct DeleteNetworkRequest {
    #[serde(rename = "NetworkID")]
    network_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct EndpointInterface {
    #[serde(default)]
    address: String,
    #[serde(rename = "AddressIPv6", default)]
    address_ipv6: String,
    #[serde(rename = "MacAddress", default)]
    mac_address: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct CreateEndpointRequest {
    #[serde(rename = "NetworkID")]
    network_id: String,
    #[serde(rename = "EndpointID")]
    endpoint_id: String,
    interface: Option<EndpointInterface>,
    #[serde(rename = "Options", default)]
    _options: std::collections::HashMap<String, Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct EndpointRequest {
    #[serde(rename = "NetworkID")]
    network_id: String,
    #[serde(rename = "EndpointID")]
    endpoint_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct JoinRequest {
    #[serde(rename = "NetworkID")]
    network_id: String,
    #[serde(rename = "EndpointID")]
    endpoint_id: String,
    #[serde(default)]
    _sandbox_key: String,
    #[serde(rename = "Options", default)]
    _options: std::collections::HashMap<String, Value>,
}

async fn discover(Json(_request): Json<Value>) -> Json<Value> {
    Json(json!({}))
}

async fn revoke_external_connectivity(Json(_request): Json<Value>) -> Json<Value> {
    Json(json!({}))
}

async fn create_network(
    State(state): State<ApiState>,
    Json(request): Json<CreateNetworkRequest>,
) -> Json<Value> {
    let options = match driver_options(request.options) {
        Ok(options) => options,
        Err(error) => return docker_error(error),
    };
    let (network, subnet) = match ipam_network_options(&options) {
        Ok(options) => options,
        Err(error) => return docker_error(error),
    };
    let use_ipv6 = request.ipv4_data.is_empty() && !request.ipv6_data.is_empty();
    let mut pools = request.ipv4_data;
    if !request.ipv6_data.is_empty() {
        if !pools.is_empty() {
            return docker_error("Docker networks with both address families are not supported");
        }
        pools = request.ipv6_data;
    }
    if pools.len() != 1 {
        return docker_error("exactly one Docker IPAM pool is required");
    }
    let pool = pools.remove(0);
    if !pool.gateway.is_empty() || !pool.aux_addresses.is_empty() {
        return docker_error("Docker gateway and auxiliary reservations are not supported");
    }
    let service = Arc::clone(&state.service);
    match run_blocking(move || {
        let (_, config) = service
            .store
            .get_network(&network)
            .map_err(|error| error.to_string())?;
        let configured = config
            .subnets
            .iter()
            .find(|candidate| candidate.name == subnet)
            .ok_or_else(|| "configured vNET subnet does not exist".to_owned())?;
        if !pool.pool.is_empty() && pool.pool.parse::<IpNet>().ok() != Some(configured.cidr) {
            return Err("Docker IPAM pool differs from configured vNET subnet".into());
        }
        if configured.cidr.addr().is_ipv6() != use_ipv6 {
            return Err(
                "Docker IPAM pool family does not match the selected address family".into(),
            );
        }
        service
            .store
            .bind_docker_network_mapping(&request.network_id, &network, &subnet)
            .map_err(|error| error.to_string())?;
        Ok(json!({}))
    })
    .await
    {
        Ok(body) => Json(body),
        Err(error) => docker_error(error),
    }
}

async fn delete_network(
    State(state): State<ApiState>,
    Json(request): Json<DeleteNetworkRequest>,
) -> Json<Value> {
    let service = Arc::clone(&state.service);
    match run_blocking(move || {
        service
            .store
            .delete_docker_network_mapping(&request.network_id)
            .map_err(|error| error.to_string())?;
        Ok(json!({}))
    })
    .await
    {
        Ok(body) => Json(body),
        Err(error) => docker_error(error),
    }
}

async fn create_endpoint(
    State(state): State<ApiState>,
    Json(request): Json<CreateEndpointRequest>,
) -> Json<Value> {
    let Some(interface) = request.interface else {
        return docker_error("Docker endpoint must include its IPAM interface");
    };
    if !interface.address_ipv6.is_empty() && !interface.address.is_empty() {
        return docker_error("dual-stack Docker endpoints are not supported");
    }
    if interface.mac_address.is_empty() {
        return docker_error("Docker endpoint MAC address is required");
    }
    let raw_address = if interface.address.is_empty() {
        &interface.address_ipv6
    } else {
        &interface.address
    };
    let address = match parse_address(raw_address) {
        Ok(address) => address,
        Err(error) => return docker_error(error),
    };
    if raw_address.contains('/') {
        let Ok(host) = raw_address.parse::<IpNet>() else {
            return docker_error("invalid Docker endpoint address");
        };
        if host.prefix_len() != if address.is_ipv4() { 32 } else { 128 } {
            return docker_error("Docker endpoint address must use a host prefix");
        }
    }
    let service = Arc::clone(&state.service);
    match run_blocking(move || {
        let endpoint = service
            .store
            .create_docker_endpoint(
                &request.network_id,
                &request.endpoint_id,
                &interface.mac_address,
                address,
            )
            .map_err(|error| error.to_string())?;
        service
            .reconcile(&endpoint.network)
            .map_err(|error| format!("Docker endpoint reconcile failed: {error:?}"))?;
        Ok(json!({}))
    })
    .await
    {
        Ok(body) => Json(body),
        Err(error) => docker_error(error),
    }
}

async fn endpoint_oper_info(
    State(state): State<ApiState>,
    Json(request): Json<EndpointRequest>,
) -> Json<Value> {
    let service = Arc::clone(&state.service);
    match run_blocking(move || {
        let endpoint = service
            .store
            .docker_endpoint(&request.network_id, &request.endpoint_id)
            .map_err(|error| error.to_string())?;
        let desired = service
            .store
            .desired_state(&endpoint.network)
            .map_err(|error| error.to_string())?;
        let mut value = serde_json::Map::new();
        if let Some(vnet_controller::DesiredState::Present(state)) = desired
            && state.config.dns.as_ref().is_some_and(|dns| dns.enabled)
        {
            let dns_spec = state.config.dns.as_ref().expect("enabled DNS is present");
            let dns = if endpoint.address.is_ipv4() {
                vnet_core::DOCKER_DNS_IPV4.to_string()
            } else {
                vnet_core::DOCKER_DNS_IPV6.to_string()
            };
            value.insert("DNS".into(), Value::String(dns));
            value.insert(
                "DNSName".into(),
                Value::String(format!(
                    "{}.{}.",
                    endpoint.name,
                    dns_spec.domain.trim_end_matches('.')
                )),
            );
        }
        Ok(json!({"Value": value}))
    })
    .await
    {
        Ok(body) => Json(body),
        Err(error) => docker_error(error),
    }
}

async fn delete_endpoint(
    State(state): State<ApiState>,
    Json(request): Json<EndpointRequest>,
) -> Json<Value> {
    let service = Arc::clone(&state.service);
    match run_blocking(move || {
        let endpoint = match service
            .store
            .docker_endpoint(&request.network_id, &request.endpoint_id)
        {
            Ok(endpoint) => endpoint,
            Err(vnet_controller::StoreError::DockerEndpointNotFound { .. }) => {
                return Ok(json!({}));
            }
            Err(error) => return Err(error.to_string()),
        };
        if service
            .store
            .request_removal_if_incarnation(&endpoint)
            .map_err(|error| error.to_string())?
        {
            service
                .reconcile(&endpoint.network)
                .map_err(|error| format!("Docker endpoint cleanup failed: {error:?}"))?;
        }
        service
            .store
            .acknowledge_docker_endpoint_cleanup(
                &request.network_id,
                &request.endpoint_id,
                &endpoint.id,
            )
            .map_err(|error| error.to_string())?;
        Ok(json!({}))
    })
    .await
    {
        Ok(body) => Json(body),
        Err(error) => docker_error(error),
    }
}

async fn join_endpoint(
    State(state): State<ApiState>,
    Json(request): Json<JoinRequest>,
) -> Json<Value> {
    let service = Arc::clone(&state.service);
    match run_blocking(move || {
        let endpoint = service
            .store
            .docker_endpoint(&request.network_id, &request.endpoint_id)
            .map_err(|error| error.to_string())?;
        service
            .reconcile(&endpoint.network)
            .map_err(|error| format!("Docker endpoint reconcile failed: {error:?}"))?;
        let writer = vnet_dataplane::NetworkWriter::acquire(&endpoint.network)
            .map_err(|error| error.to_string())?;
        let _publication = service
            .publication
            .acquire()
            .map_err(|_| "network publication is locked".to_owned())?;
        let state = service
            .store
            .desired_state(&endpoint.network)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "Docker network desired state is missing".to_owned())?;
        let vnet_controller::DesiredState::Present(present) = state else {
            return Err("Docker network is pending removal".into());
        };
        let join = writer
            .attach_docker_endpoint(&present.config, &present.endpoints, &endpoint)
            .map_err(|error| error.to_string())?;
        let gateway = match join.gateway {
            IpAddr::V4(address) => json!({"Gateway": address}),
            IpAddr::V6(address) => json!({"GatewayIPv6": address}),
        };
        let gateway_prefix = if join.gateway.is_ipv4() { 32 } else { 128 };
        let mut response = json!({
            "InterfaceName": {"SrcName": join.source_interface, "DstPrefix": "eth"},
            "StaticRoutes": [{
                "Destination": format!("{}/{}", join.gateway, gateway_prefix),
                "RouteType": 1
            }]
        });
        if let Some(map) = response.as_object_mut() {
            map.extend(gateway.as_object().unwrap().clone());
        }
        Ok(response)
    })
    .await
    {
        Ok(body) => Json(body),
        Err(error) => docker_error(error),
    }
}

async fn leave_endpoint(Json(_request): Json<JoinRequest>) -> Json<Value> {
    // Docker owns the sandbox-side interface and removes it with the sandbox.
    // The durable endpoint and address remain until DeleteEndpoint.
    Json(json!({}))
}

fn driver_options(
    options: std::collections::HashMap<String, Value>,
) -> Result<std::collections::HashMap<String, String>, String> {
    let mut parsed = std::collections::HashMap::new();
    for (key, value) in options {
        if key == "com.docker.network.generic" {
            if value.is_null() {
                continue;
            }
            let Some(generic) = value.as_object() else {
                return Err("Docker generic network options must be an object".into());
            };
            for (key, value) in generic {
                insert_driver_option(&mut parsed, key.clone(), value.clone())?;
            }
        } else {
            insert_driver_option(&mut parsed, key, value)?;
        }
    }
    Ok(parsed)
}

fn insert_driver_option(
    options: &mut std::collections::HashMap<String, String>,
    key: String,
    value: Value,
) -> Result<(), String> {
    match key.as_str() {
        "vnet.network" | "vnet.subnet" => {
            let value = value
                .as_str()
                .ok_or_else(|| format!("Docker option {key} must be a string"))?
                .to_owned();
            if options.get(&key).is_some_and(|existing| existing != &value) {
                return Err(format!("Docker option {key} has conflicting values"));
            }
            options.insert(key, value);
        }
        "com.docker.network.enable_ipv4" | "com.docker.network.enable_ipv6"
            if value.as_bool().is_some()
                || value
                    .as_str()
                    .is_some_and(|flag| flag == "true" || flag == "false") => {}
        _ => return Err(format!("unsupported Docker option {key}")),
    }
    Ok(())
}

fn ipam_network_options(
    options: &std::collections::HashMap<String, String>,
) -> Result<(String, String), String> {
    validate_option_keys(options.keys())?;
    let network = options
        .get("vnet.network")
        .filter(|value| !value.is_empty())
        .cloned()
        .ok_or_else(|| "missing IPAM option vnet.network".to_owned())?;
    let subnet = options
        .get("vnet.subnet")
        .filter(|value| !value.is_empty())
        .cloned()
        .ok_or_else(|| "missing IPAM option vnet.subnet".to_owned())?;
    Ok((network, subnet))
}

fn validate_option_keys<'a>(keys: impl Iterator<Item = &'a String>) -> Result<(), String> {
    for key in keys {
        if key != "vnet.network" && key != "vnet.subnet" {
            return Err(format!("unsupported Docker option {key}"));
        }
    }
    Ok(())
}

async fn request_pool(
    State(state): State<ApiState>,
    Json(request): Json<PoolRequest>,
) -> Json<Value> {
    if !request.sub_pool.is_empty() {
        return docker_error("IPAM sub-pools are not supported");
    }
    let (network, subnet) = match ipam_network_options(&request.options) {
        Ok(options) => options,
        Err(error) => return docker_error(error),
    };
    let service = Arc::clone(&state.service);
    match run_blocking(move || {
        let (_, config) = service
            .store
            .get_network(&network)
            .map_err(|error| error.to_string())?;
        let cidr = config
            .subnets
            .iter()
            .find(|configured| configured.name == subnet)
            .map(|configured| configured.cidr)
            .ok_or_else(|| "configured vNET subnet does not exist".to_owned())?;
        if request.v6 != cidr.addr().is_ipv6() {
            return Err("requested address family does not match vNET subnet".into());
        }
        if !request.pool.is_empty() && request.pool.parse::<IpNet>().ok() != Some(cidr) {
            return Err("Docker pool differs from configured vNET subnet".into());
        }
        let pool = service
            .store
            .request_docker_pool(&network, &subnet, if request.v6 { 6 } else { 4 })
            .map_err(|error| error.to_string())?;
        Ok(json!({"Pool": cidr.to_string(), "PoolID": pool.pool_id, "Data": {}}))
    })
    .await
    {
        Ok(body) => Json(body),
        Err(error) => docker_error(error),
    }
}

async fn release_pool(
    State(state): State<ApiState>,
    Json(request): Json<PoolReleaseRequest>,
) -> Json<Value> {
    let service = Arc::clone(&state.service);
    match run_blocking(move || {
        service
            .store
            .release_docker_pool(&request.pool_id)
            .map_err(|error| error.to_string())?;
        Ok(json!({}))
    })
    .await
    {
        Ok(body) => Json(body),
        Err(error) => docker_error(error),
    }
}

async fn request_address(
    State(state): State<ApiState>,
    Json(request): Json<AddressRequest>,
) -> Json<Value> {
    let Some(mac) = request
        .options
        .get("com.docker.network.endpoint.mac")
        .or_else(|| {
            request
                .options
                .get("com.docker.network.endpoint.macaddress")
        })
        .cloned()
    else {
        return docker_error("Docker endpoint MAC is required for durable address allocation");
    };
    let requested = if request.address.is_empty() {
        None
    } else {
        match request.address.parse::<IpNet>() {
            Ok(value) => {
                if value.prefix_len() != if value.addr().is_ipv4() { 32 } else { 128 } {
                    return docker_error("requested Docker address must use a host prefix");
                }
                Some(value.addr())
            }
            Err(_) => match request.address.parse::<IpAddr>() {
                Ok(value) => Some(value),
                Err(error) => return docker_error(error.to_string()),
            },
        }
    };
    let service = Arc::clone(&state.service);
    match run_blocking(move || {
        let lease = service
            .store
            .request_docker_address(&request.pool_id, requested, &mac)
            .map_err(|error| error.to_string())?;
        let prefix = if lease.address.is_ipv4() { 32 } else { 128 };
        Ok(json!({"Address": format!("{}/{}", lease.address, prefix), "Data": {}}))
    })
    .await
    {
        Ok(body) => Json(body),
        Err(error) => docker_error(error),
    }
}

async fn release_address(
    State(state): State<ApiState>,
    Json(request): Json<AddressReleaseRequest>,
) -> Json<Value> {
    let address = match parse_address(&request.address) {
        Ok(address) => address,
        Err(error) => return docker_error(error),
    };
    let service = Arc::clone(&state.service);
    match run_blocking(move || {
        service
            .store
            .release_docker_address(&request.pool_id, address)
            .map_err(|error| error.to_string())?;
        Ok(json!({}))
    })
    .await
    {
        Ok(body) => Json(body),
        Err(error) => docker_error(error),
    }
}

fn parse_address(value: &str) -> Result<IpAddr, String> {
    if let Ok(address) = value.parse::<IpNet>() {
        Ok(address.addr())
    } else {
        value.parse::<IpAddr>().map_err(|error| error.to_string())
    }
}

async fn run_blocking<T: Send + 'static>(
    operation: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(operation)
        .await
        .map_err(|error| format!("blocking helper task failed: {error}"))?
}

fn docker_error(error: impl ToString) -> Json<Value> {
    Json(json!({"Err": error.to_string()}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::to_bytes,
        http::{Method, Request},
    };
    use std::os::unix::fs::PermissionsExt;
    use tower::ServiceExt;

    fn test_service() -> Arc<Service> {
        Arc::new(Service {
            store: vnet_controller::Store::in_memory().unwrap(),
            publication: vnet_api::PublicationLock::default(),
            identity_store: None,
            overlays: Vec::new(),
            decision_audit: None,
            decision_collectors: Default::default(),
            decision_audit_shutting_down: std::sync::atomic::AtomicBool::new(false),
            retired_overlay_memberships: Default::default(),
            workload_slots: Default::default(),
            skip_dataplane_reconcile: true,
        })
    }

    fn test_network() -> vnet_core::NetworkConfig {
        vnet_core::NetworkConfig {
            network: vnet_core::NetworkSpec {
                name: "blue".into(),
                cidr: "10.100.0.0/16".parse().unwrap(),
                default_policy: "deny".into(),
                encryption: "wireguard".into(),
            },
            subnets: vec![vnet_core::SubnetSpec {
                name: "apps".into(),
                cidr: "10.100.1.0/24".parse().unwrap(),
            }],
            policies: vec![],
            peering_policies: vec![],
            dns: None,
            gateway: None,
        }
    }

    async fn post_json(app: &Router, path: &str, body: Value) -> (StatusCode, Value) {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(path)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), MAX_BODY_BYTES)
            .await
            .unwrap();
        let parsed = serde_json::from_slice(&bytes).unwrap_or_else(|error| {
            panic!(
                "Docker route {path} returned non-JSON status {status}: {}; {error}",
                String::from_utf8_lossy(&bytes)
            )
        });
        (status, parsed)
    }

    #[tokio::test]
    async fn activation_advertises_both_driver_apis() {
        let response = router(test_service())
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/Plugin.Activate")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), MAX_BODY_BYTES)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"Implements": ["NetworkDriver", "IpamDriver"]})
        );
    }

    #[tokio::test]
    async fn external_connectivity_without_port_mappings_is_a_noop() {
        let app = router(test_service());
        let (status, response) = post_json(
            &app,
            "/NetworkDriver.ProgramExternalConnectivity",
            json!({"NetworkID": "docker-network", "EndpointID": "docker-endpoint", "Options": {
                "com.docker.network.driver.private.no_proxy_6to4": false,
                "com.docker.network.endpoint.exposedports": [],
                "com.docker.network.portmap": []
            }}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(response, json!({}));
        let (status, response) = post_json(
            &app,
            "/NetworkDriver.ProgramExternalConnectivity",
            json!({"Options": {"PortBindings": "requested"}}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!response["Err"].as_str().unwrap_or_default().is_empty());
    }

    #[tokio::test]
    async fn protocol_capabilities_and_docker_id_field_names_match_remote_api() {
        let service = test_service();
        service.store.apply(&test_network()).unwrap();
        let app = router(service);
        for (path, expected) in [
            (
                "/NetworkDriver.GetCapabilities",
                json!({"Scope": "local", "ConnectivityScope": "local", "GwAllocChecker": true}),
            ),
            (
                "/IpamDriver.GetCapabilities",
                json!({"RequiresMACAddress": true, "RequiresRequestReplay": false}),
            ),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(path)
                        .header("content-type", "application/json")
                        .body(Body::from("{}"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = to_bytes(response.into_body(), MAX_BODY_BYTES)
                .await
                .unwrap();
            assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), expected);
        }
        let endpoint: EndpointRequest = serde_json::from_value(json!({
            "NetworkID": "docker-network",
            "EndpointID": "docker-endpoint"
        }))
        .unwrap();
        assert_eq!(endpoint.network_id, "docker-network");
        assert_eq!(endpoint.endpoint_id, "docker-endpoint");

        let (status, gateway_check) = post_json(
            &app,
            "/NetworkDriver.GwAllocCheck",
            json!({
                "Options": {
                    "vnet.network": "blue",
                    "vnet.subnet": "apps",
                    "com.docker.network.generic": {
                        "vnet.network": "blue",
                        "vnet.subnet": "apps"
                    },
                    "com.docker.network.enable_ipv4": true,
                    "com.docker.network.enable_ipv6": false
                }
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(gateway_check, json!({"SkipIPv4": true, "SkipIPv6": false}));
    }

    #[tokio::test]
    async fn endpoint_oper_info_publishes_the_stable_private_dns_target() {
        let service = test_service();
        let mut config = test_network();
        config.dns = Some(vnet_core::DnsSpec {
            enabled: true,
            domain: "test.vnet.internal".into(),
            forwarding: Vec::new(),
        });
        service.store.apply(&config).unwrap();
        let pool = service
            .store
            .request_docker_pool("blue", "apps", 4)
            .unwrap();
        service
            .store
            .bind_docker_network_mapping("docker-net", "blue", "apps")
            .unwrap();
        let lease = service
            .store
            .request_docker_address(&pool.pool_id, None, "02:00:00:00:00:03")
            .unwrap();
        let endpoint = service
            .store
            .create_docker_endpoint(
                "docker-net",
                "docker-endpoint",
                "02:00:00:00:00:03",
                lease.address,
            )
            .unwrap();

        let (status, response) = post_json(
            &router(service),
            "/NetworkDriver.EndpointOperInfo",
            json!({"NetworkID": "docker-net", "EndpointID": "docker-endpoint"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            response["Value"]["DNS"],
            vnet_core::DOCKER_DNS_IPV4.to_string()
        );
        assert_eq!(
            response["Value"]["DNSName"],
            format!("{}.test.vnet.internal.", endpoint.name)
        );
    }

    #[tokio::test]
    async fn docker_ipam_and_network_pool_lifecycle_round_trips() {
        let service = test_service();
        service.store.apply(&test_network()).unwrap();
        let app = router(Arc::clone(&service));
        let (status, pool) = post_json(
            &app,
            "/IpamDriver.RequestPool",
            json!({
                "AddressSpace": "local",
                "Pool": "10.100.1.0/24",
                "SubPool": "",
                "Options": {"vnet.network": "blue", "vnet.subnet": "apps"},
                "V6": false
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(pool["Pool"], "10.100.1.0/24");
        let pool_id = pool["PoolID"].as_str().unwrap();

        let (status, created) = post_json(
            &app,
            "/NetworkDriver.CreateNetwork",
            json!({
                "NetworkID": "docker-network",
                "Options": {"vnet.network": "blue", "vnet.subnet": "apps"},
                "IPv4Data": [{
                    "AddressSpace": "local",
                    "Pool": "10.100.1.0/24",
                    "Gateway": "",
                    "AuxAddresses": {}
                }],
                "IPv6Data": []
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(created, json!({}));
        assert!(service.store.docker_network_pool("docker-network").is_err());

        let (status, lease) = post_json(
            &app,
            "/IpamDriver.RequestAddress",
            json!({
                "PoolID": pool_id,
                "Address": "",
                "Options": {"com.docker.network.endpoint.mac": "02:00:00:00:00:01"}
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(lease["Address"], "10.100.1.2/32");

        let (status, address_with_engine_mac_key) = post_json(
            &app,
            "/IpamDriver.RequestAddress",
            json!({
                "PoolID": pool_id,
                "Address": "",
                "Options": {"com.docker.network.endpoint.macaddress": "02:00:00:00:00:09"}
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(address_with_engine_mac_key["Address"], "10.100.1.3/32");

        let (status, mismatch) = post_json(
            &app,
            "/NetworkDriver.CreateEndpoint",
            json!({
                "NetworkID": "docker-network",
                "EndpointID": "docker-endpoint",
                "Interface": {
                    "Address": "10.100.1.2/32",
                    "AddressIPv6": "",
                    "MacAddress": "02:00:00:00:00:02"
                },
                "Options": {}
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!mismatch["Err"].as_str().unwrap_or_default().is_empty());

        let (status, endpoint) = post_json(
            &app,
            "/NetworkDriver.CreateEndpoint",
            json!({
                "NetworkID": "docker-network",
                "EndpointID": "docker-endpoint",
                "Interface": {
                    "Address": "10.100.1.2/32",
                    "AddressIPv6": "",
                    "MacAddress": "02:00:00:00:00:01"
                },
                "Options": {}
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(endpoint["Err"].as_str().is_none());

        let (status, deleted_endpoint) = post_json(
            &app,
            "/NetworkDriver.DeleteEndpoint",
            json!({"NetworkID": "docker-network", "EndpointID": "docker-endpoint"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(deleted_endpoint["Err"].as_str().is_none());

        let (status, release_address) = post_json(
            &app,
            "/IpamDriver.ReleaseAddress",
            json!({"PoolID": pool_id, "Address": "10.100.1.2/32"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(release_address, json!({}));
        let (status, release_second_address) = post_json(
            &app,
            "/IpamDriver.ReleaseAddress",
            json!({"PoolID": pool_id, "Address": "10.100.1.3/32"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(release_second_address, json!({}));
        let (status, release_pool) =
            post_json(&app, "/IpamDriver.ReleasePool", json!({"PoolID": pool_id})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(release_pool, json!({}));
        let (status, deleted) = post_json(
            &app,
            "/NetworkDriver.DeleteNetwork",
            json!({"NetworkID": "docker-network"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(deleted, json!({}));
    }

    #[tokio::test]
    async fn docker_api_rejects_unknown_malformed_and_oversized_requests() {
        let app = router(test_service());
        let unknown = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/Not.A.Driver.Method")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

        let no_content_type = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/NetworkDriver.GwAllocCheck")
                    .body(Body::from(r#"{"Options":{}}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_content_type.status(), StatusCode::OK);

        let malformed = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/IpamDriver.RequestPool")
                    .header("content-type", "application/json")
                    .body(Body::from("{"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);

        let oversized = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/Plugin.Activate")
                    .body(Body::from(vec![b'x'; MAX_BODY_BYTES + 1]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn docker_plugin_socket_is_root_only_and_stale_socket_is_replaced() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let directory = std::path::PathBuf::from(format!("/tmp/vdp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("vnet.sock");

        let first = prepare_docker_socket(&path).unwrap();
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(metadata.file_type().is_socket());
        assert_eq!(metadata.uid(), 0);
        assert_eq!(metadata.mode() & 0o7777, 0o600);
        drop(first);

        let second = prepare_docker_socket(&path).unwrap();
        drop(second);
        let _ = fs::remove_file(&path);
        fs::remove_dir(&directory).unwrap();
    }
}

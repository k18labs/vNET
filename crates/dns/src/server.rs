//! UDP and TCP authoritative DNS adapter backed by a single network scope.

use crate::{DnsError, Fqdn, Registry};
use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode, ResponseCode},
    rr::{
        RData, Record, RecordType,
        rdata::{A, AAAA},
    },
};
use std::{
    io,
    net::SocketAddr,
    sync::{Arc, RwLock},
    time::Duration,
};
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::{JoinHandle, JoinSet},
    time::timeout,
};

const MAX_DATAGRAM: usize = 4096;
// Keep IPv6 UDP DNS replies below the common 1280-byte minimum MTU after IP/UDP headers.
const MAX_UDP_RESPONSE: usize = 1232;
const MAX_TCP_MESSAGE: usize = 4096;
const MAX_TCP_CONNECTIONS: usize = 64;
const MAX_TCP_QUERIES_PER_CONNECTION: usize = 100;
const TCP_IO_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_TTL: u32 = 30;

#[derive(Debug, Error)]
pub enum ServerError {
    #[error("failed to bind DNS socket: {0}")]
    Bind(#[source] io::Error),
    #[error("failed to bind DNS TCP socket: {0}")]
    TcpBind(#[source] io::Error),
    #[error("DNS registry lock was poisoned")]
    RegistryPoisoned,
    #[error(transparent)]
    Registry(#[from] DnsError),
}

/// A running UDP and TCP server. Dropping it stops the background task.
#[derive(Debug)]
pub struct AuthoritativeServer {
    local_addr: SocketAddr,
    task: Option<JoinHandle<()>>,
}

impl AuthoritativeServer {
    /// Binds and starts a server whose authority is permanently scoped to one network.
    pub async fn bind(
        address: SocketAddr,
        registry: Arc<RwLock<Registry>>,
        network: impl Into<String>,
    ) -> Result<Self, ServerError> {
        let network = network.into();
        {
            let guard = registry.read().map_err(|_| ServerError::RegistryPoisoned)?;
            // Fail at startup rather than silently serving an unknown scope.
            guard.is_authoritative(
                &network,
                &Fqdn::parse("scope-check.invalid.").expect("static name"),
            )?;
        }
        let socket = UdpSocket::bind(address).await.map_err(ServerError::Bind)?;
        let local_addr = socket.local_addr().map_err(ServerError::Bind)?;
        // TCP and UDP use separate sockets but share the same port, as required by DNS.
        // Bind TCP to the actual UDP address so port zero works consistently.
        let tcp = TcpListener::bind(local_addr)
            .await
            .map_err(ServerError::TcpBind)?;
        let task = tokio::spawn(run(socket, tcp, registry, network));
        Ok(Self {
            local_addr,
            task: Some(task),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// True while the serving task owns the UDP/TCP listeners.
    pub fn is_running(&self) -> bool {
        self.task.as_ref().is_some_and(|task| !task.is_finished())
    }

    /// Wait for listener termination. Cancel-safe in a supervisor select.
    pub async fn wait_for_exit(&mut self) {
        if let Some(task) = &mut self.task {
            let _ = task.await;
            self.task = None;
        }
    }

    pub fn request_shutdown(&self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }

    pub async fn shutdown(mut self) {
        self.request_shutdown();
        self.wait_for_exit().await;
    }
}

impl Drop for AuthoritativeServer {
    fn drop(&mut self) {
        self.request_shutdown();
    }
}

async fn run(
    socket: UdpSocket,
    tcp: TcpListener,
    registry: Arc<RwLock<Registry>>,
    network: String,
) {
    let mut buffer = [0_u8; MAX_DATAGRAM];
    let mut tcp_connections = JoinSet::new();
    loop {
        tokio::select! {
            received = socket.recv_from(&mut buffer) => {
                let Ok((length, peer)) = received else { break };
                // Hickory owns packet decoding. Invalid input is ignored and cannot unwind the task.
                let Ok(request) = Message::from_vec(&buffer[..length]) else { continue };
                let response = build_response(&request, &registry, &network);
                let Some(bytes) = encode_udp_response(response, udp_response_limit(&request)) else {
                    continue;
                };
                let _ = socket.send_to(&bytes, peer).await;
            }
            accepted = tcp.accept(), if tcp_connections.len() < MAX_TCP_CONNECTIONS => {
                let Ok((stream, _peer)) = accepted else { break };
                let registry = Arc::clone(&registry);
                let network = network.clone();
                tcp_connections.spawn(async move {
                    serve_tcp_connection(stream, registry, network).await;
                });
            }
            _ = tcp_connections.join_next(), if !tcp_connections.is_empty() => {}
        }
    }
}

async fn serve_tcp_connection(
    mut stream: TcpStream,
    registry: Arc<RwLock<Registry>>,
    network: String,
) {
    for _ in 0..MAX_TCP_QUERIES_PER_CONNECTION {
        let mut length = [0_u8; 2];
        // A timeout and bounded connection count prevent slow clients from holding resources.
        if timeout(TCP_IO_TIMEOUT, stream.read_exact(&mut length))
            .await
            .is_err()
        {
            return;
        }
        let length = usize::from(u16::from_be_bytes(length));
        if !(12..=MAX_TCP_MESSAGE).contains(&length) {
            return;
        }
        let mut buffer = vec![0_u8; length];
        if timeout(TCP_IO_TIMEOUT, stream.read_exact(&mut buffer))
            .await
            .is_err()
        {
            return;
        }
        let Ok(request) = Message::from_vec(&buffer) else {
            return;
        };
        let response = build_response(&request, &registry, &network);
        let Some(bytes) = encode_bounded_response(response) else {
            return;
        };
        let Ok(length) = u16::try_from(bytes.len()) else {
            return;
        };
        if timeout(TCP_IO_TIMEOUT, async {
            stream.write_all(&length.to_be_bytes()).await?;
            stream.write_all(&bytes).await
        })
        .await
        .is_err()
        {
            return;
        }
    }
}

fn encode_bounded_response(response: Message) -> Option<Vec<u8>> {
    let bytes = response.to_vec().ok()?;
    if bytes.len() <= MAX_TCP_MESSAGE {
        return Some(bytes);
    }
    // Preserve the question and OPT record, drop response records, and set TC.
    let truncated = response.truncate();
    let bytes = truncated.to_vec().ok()?;
    (bytes.len() <= MAX_TCP_MESSAGE).then_some(bytes)
}

fn udp_response_limit(request: &Message) -> usize {
    request
        .edns
        .as_ref()
        .map(|edns| usize::from(edns.max_payload()).clamp(512, MAX_UDP_RESPONSE))
        .unwrap_or(512)
}

fn encode_udp_response(mut response: Message, limit: usize) -> Option<Vec<u8>> {
    let limit = limit.clamp(512, MAX_UDP_RESPONSE);
    let mut bytes = response.to_vec().ok()?;
    if bytes.len() <= limit {
        return Some(bytes);
    }

    // Remove trailing answers until the complete DNS message, including OPT, fits.
    // Keep the question and response OPT so clients can retry over TCP when TC is set.
    while !response.answers.is_empty() {
        response.answers.pop();
        response.metadata.truncation = true;
        bytes = response.to_vec().ok()?;
        if bytes.len() <= limit {
            return Some(bytes);
        }
    }

    response.metadata.truncation = true;
    bytes = response.to_vec().ok()?;
    (bytes.len() <= limit).then_some(bytes)
}

fn build_response(request: &Message, registry: &RwLock<Registry>, network: &str) -> Message {
    let mut response = Message::response(request.metadata.id, request.metadata.op_code);
    response.metadata.authoritative = true;
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.recursion_available = false;
    if request.edns.is_some() {
        // Echo EDNS support, but advertise only the payload size this server will send.
        let mut edns = Edns::new();
        edns.set_max_payload(MAX_UDP_RESPONSE as u16);
        response.set_edns(edns);
    }

    if request.metadata.message_type != MessageType::Query
        || request.metadata.op_code != OpCode::Query
        || request.queries.len() != 1
    {
        response.metadata.response_code = ResponseCode::FormErr;
        return response;
    }

    let query = request.queries[0].clone();
    response.add_query(query.clone());
    let Ok(name) = Fqdn::parse(query.name().to_ascii()) else {
        response.metadata.response_code = ResponseCode::FormErr;
        return response;
    };
    let Ok(guard) = registry.read() else {
        response.metadata.response_code = ResponseCode::ServFail;
        return response;
    };
    let Ok(authoritative) = guard.is_authoritative(network, &name) else {
        response.metadata.response_code = ResponseCode::ServFail;
        return response;
    };
    if !authoritative {
        // The adapter never forwards and does not claim authority outside its private zone.
        response.metadata.authoritative = false;
        response.metadata.response_code = ResponseCode::Refused;
        return response;
    }
    let Ok(answers) = guard.resolve(network, &name) else {
        response.metadata.response_code = ResponseCode::ServFail;
        return response;
    };
    if answers.is_empty() {
        response.metadata.response_code = ResponseCode::NXDomain;
        return response;
    }

    match query.query_type() {
        RecordType::A => {
            for address in answers.a {
                response.add_answer(Record::from_rdata(
                    query.name().clone(),
                    DEFAULT_TTL,
                    RData::A(A(address)),
                ));
            }
        }
        RecordType::AAAA => {
            for address in answers.aaaa {
                response.add_answer(Record::from_rdata(
                    query.name().clone(),
                    DEFAULT_TTL,
                    RData::AAAA(AAAA(address)),
                ));
            }
        }
        _ => {}
    }
    // An existing name with no records of the requested type is authoritative NODATA.
    response.metadata.response_code = ResponseCode::NoError;
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EndpointRecord, ForwardingPolicy};
    use hickory_proto::op::Query;
    use hickory_proto::rr::Name;
    use std::{net::IpAddr, str::FromStr};
    use tokio::time::{Duration, timeout};

    fn registry() -> Arc<RwLock<Registry>> {
        let mut registry = Registry::new();
        let zone = Fqdn::parse("svc.internal.").unwrap();
        for network in ["red", "blue"] {
            registry
                .add_network(network, zone.clone(), ForwardingPolicy::Disabled)
                .unwrap();
        }
        registry
            .add_endpoint(
                "red",
                EndpointRecord::new(
                    "api-red",
                    Fqdn::parse("api.svc.internal.").unwrap(),
                    [IpAddr::from_str("10.0.0.7").unwrap()],
                )
                .unwrap(),
            )
            .unwrap();
        registry
            .add_endpoint(
                "blue",
                EndpointRecord::new(
                    "api-blue",
                    Fqdn::parse("api.svc.internal.").unwrap(),
                    [IpAddr::from_str("fd00::7").unwrap()],
                )
                .unwrap(),
            )
            .unwrap();
        Arc::new(RwLock::new(registry))
    }

    fn query(name: &str, kind: RecordType) -> Vec<u8> {
        let mut message = Message::new(42, MessageType::Query, OpCode::Query);
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
        message.to_vec().unwrap()
    }

    fn edns_query(name: &str, kind: RecordType, max_payload: u16) -> Vec<u8> {
        let mut message = Message::new(42, MessageType::Query, OpCode::Query);
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
        let mut edns = Edns::new();
        edns.set_max_payload(max_payload);
        message.set_edns(edns);
        message.to_vec().unwrap()
    }

    async fn exchange(server: &AuthoritativeServer, bytes: &[u8]) -> Message {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.send_to(bytes, server.local_addr()).await.unwrap();
        let mut response = [0_u8; MAX_DATAGRAM];
        let (length, _) = timeout(Duration::from_secs(1), socket.recv_from(&mut response))
            .await
            .unwrap()
            .unwrap();
        Message::from_vec(&response[..length]).unwrap()
    }

    async fn exchange_tcp(server: &AuthoritativeServer, bytes: &[u8]) -> Message {
        let mut stream = TcpStream::connect(server.local_addr()).await.unwrap();
        let length = u16::try_from(bytes.len()).unwrap();
        stream.write_all(&length.to_be_bytes()).await.unwrap();
        stream.write_all(bytes).await.unwrap();
        let mut response_length = [0_u8; 2];
        timeout(
            Duration::from_secs(1),
            stream.read_exact(&mut response_length),
        )
        .await
        .unwrap()
        .unwrap();
        let mut response = vec![0; usize::from(u16::from_be_bytes(response_length))];
        timeout(Duration::from_secs(1), stream.read_exact(&mut response))
            .await
            .unwrap()
            .unwrap();
        Message::from_vec(&response).unwrap()
    }

    #[tokio::test]
    async fn startup_query_scope_nxdomain_nodata_and_shutdown() {
        let server = AuthoritativeServer::bind("127.0.0.1:0".parse().unwrap(), registry(), "red")
            .await
            .unwrap();
        let a = exchange(&server, &query("api.svc.internal.", RecordType::A)).await;
        assert!(a.metadata.authoritative);
        assert_eq!(a.metadata.response_code, ResponseCode::NoError);
        assert_eq!(a.answers.len(), 1);
        let aaaa = exchange(&server, &query("api.svc.internal.", RecordType::AAAA)).await;
        assert_eq!(aaaa.metadata.response_code, ResponseCode::NoError);
        assert!(aaaa.answers.is_empty());
        let missing = exchange(&server, &query("missing.svc.internal.", RecordType::A)).await;
        assert_eq!(missing.metadata.response_code, ResponseCode::NXDomain);
        let outside = exchange(&server, &query("example.com.", RecordType::A)).await;
        assert_eq!(outside.metadata.response_code, ResponseCode::Refused);
        assert!(!outside.metadata.authoritative);
        server.shutdown().await;
    }

    #[tokio::test]
    async fn edns_query_receives_opt_and_server_payload_limit() {
        let server = AuthoritativeServer::bind("127.0.0.1:0".parse().unwrap(), registry(), "red")
            .await
            .unwrap();
        let response = exchange(
            &server,
            &edns_query("api.svc.internal.", RecordType::A, 4096),
        )
        .await;
        let edns = response.edns.expect("EDNS query gets an OPT response");
        assert_eq!(edns.max_payload(), MAX_UDP_RESPONSE as u16);
        assert_eq!(response.answers.len(), 1);
        server.shutdown().await;
    }

    #[test]
    fn udp_limit_uses_edns_advertisement_and_safe_server_cap() {
        let standard = Message::from_vec(&query("api.svc.internal.", RecordType::A)).unwrap();
        let small =
            Message::from_vec(&edns_query("api.svc.internal.", RecordType::A, 600)).unwrap();
        let oversized =
            Message::from_vec(&edns_query("api.svc.internal.", RecordType::A, u16::MAX)).unwrap();

        assert_eq!(udp_response_limit(&standard), 512);
        assert_eq!(udp_response_limit(&small), 600);
        assert_eq!(udp_response_limit(&oversized), MAX_UDP_RESPONSE);
    }

    #[test]
    fn udp_response_truncates_to_client_limit_and_keeps_question_and_opt() {
        let name = Name::from_ascii("large.svc.internal.").unwrap();
        let mut response = Message::response(7, OpCode::Query);
        response.metadata.authoritative = true;
        response.add_query(Query::query(name.clone(), RecordType::A));
        let mut edns = Edns::new();
        edns.set_max_payload(MAX_UDP_RESPONSE as u16);
        response.set_edns(edns);
        for index in 0..80 {
            response.add_answer(Record::from_rdata(
                name.clone(),
                DEFAULT_TTL,
                RData::A(A(std::net::Ipv4Addr::new(
                    10,
                    ((index >> 16) & 0xff) as u8,
                    ((index >> 8) & 0xff) as u8,
                    (index & 0xff) as u8,
                ))),
            ));
        }

        let bytes = encode_udp_response(response, 512).unwrap();
        let bounded = Message::from_vec(&bytes).unwrap();
        assert!(bytes.len() <= 512);
        assert!(bounded.metadata.truncation);
        assert_eq!(bounded.queries.len(), 1);
        assert!(bounded.edns.is_some());
    }

    #[tokio::test]
    async fn malformed_datagrams_do_not_stop_the_server() {
        let server = AuthoritativeServer::bind("127.0.0.1:0".parse().unwrap(), registry(), "blue")
            .await
            .unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket
            .send_to(&[0xff, 0x00, 0x01], server.local_addr())
            .await
            .unwrap();
        let answer = exchange(&server, &query("api.svc.internal.", RecordType::AAAA)).await;
        assert_eq!(answer.metadata.response_code, ResponseCode::NoError);
        assert_eq!(answer.answers.len(), 1);
    }

    #[tokio::test]
    async fn tcp_queries_are_network_scoped_and_match_udp_answers() {
        let server = AuthoritativeServer::bind("127.0.0.1:0".parse().unwrap(), registry(), "blue")
            .await
            .unwrap();
        let request = query("api.svc.internal.", RecordType::AAAA);
        let udp = exchange(&server, &request).await;
        let tcp = exchange_tcp(&server, &request).await;
        assert_eq!(tcp.metadata.id, udp.metadata.id);
        assert_eq!(tcp.metadata.response_code, udp.metadata.response_code);
        assert_eq!(tcp.answers, udp.answers);
        assert_eq!(tcp.answers.len(), 1);

        let outside = exchange_tcp(&server, &query("example.com.", RecordType::A)).await;
        assert_eq!(outside.metadata.response_code, ResponseCode::Refused);
        assert!(!outside.metadata.authoritative);
        server.shutdown().await;
    }

    #[tokio::test]
    async fn tcp_rejects_frames_above_the_message_limit() {
        let server = AuthoritativeServer::bind("127.0.0.1:0".parse().unwrap(), registry(), "red")
            .await
            .unwrap();
        let mut stream = TcpStream::connect(server.local_addr()).await.unwrap();
        let oversized = (MAX_TCP_MESSAGE as u16 + 1).to_be_bytes();
        stream.write_all(&oversized).await.unwrap();
        let mut byte = [0_u8; 1];
        let result = timeout(Duration::from_secs(1), stream.read(&mut byte))
            .await
            .unwrap();
        assert_eq!(
            result.unwrap(),
            0,
            "oversized frame connection should close"
        );
        server.shutdown().await;
    }

    #[tokio::test]
    async fn tcp_closes_connections_after_the_query_limit() {
        let server = AuthoritativeServer::bind("127.0.0.1:0".parse().unwrap(), registry(), "red")
            .await
            .unwrap();
        let request = query("api.svc.internal.", RecordType::A);
        let framed_request = [
            u16::try_from(request.len())
                .unwrap()
                .to_be_bytes()
                .as_slice(),
            request.as_slice(),
        ]
        .concat();
        let mut stream = TcpStream::connect(server.local_addr()).await.unwrap();

        for _ in 0..MAX_TCP_QUERIES_PER_CONNECTION {
            stream.write_all(&framed_request).await.unwrap();
            let mut length = [0_u8; 2];
            timeout(Duration::from_secs(1), stream.read_exact(&mut length))
                .await
                .unwrap()
                .unwrap();
            let mut response = vec![0; usize::from(u16::from_be_bytes(length))];
            timeout(Duration::from_secs(1), stream.read_exact(&mut response))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(Message::from_vec(&response).unwrap().answers.len(), 1);
        }

        let mut byte = [0_u8; 1];
        let result = timeout(Duration::from_secs(1), stream.read(&mut byte))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result, 0, "connection should close at the query limit");
        server.shutdown().await;
    }

    #[tokio::test]
    async fn tcp_rejects_incomplete_and_invalid_frames_without_stopping_udp() {
        let server = AuthoritativeServer::bind("127.0.0.1:0".parse().unwrap(), registry(), "red")
            .await
            .unwrap();
        let mut stream = TcpStream::connect(server.local_addr()).await.unwrap();
        stream.write_all(&[0, 11]).await.unwrap();
        let mut byte = [0_u8; 1];
        let result = timeout(Duration::from_secs(1), stream.read(&mut byte))
            .await
            .unwrap();
        assert_eq!(result.unwrap(), 0, "invalid frame connection should close");

        let answer = exchange(&server, &query("api.svc.internal.", RecordType::A)).await;
        assert_eq!(answer.answers.len(), 1);
        server.shutdown().await;
    }

    #[test]
    fn oversized_answer_is_truncated_and_keeps_the_original_question() {
        let name = Name::from_ascii("large.svc.internal.").unwrap();
        let mut response = Message::response(7, OpCode::Query);
        response.metadata.authoritative = true;
        response.add_query(Query::query(name.clone(), RecordType::A));
        for index in 0..400 {
            response.add_answer(Record::from_rdata(
                name.clone(),
                DEFAULT_TTL,
                RData::A(A(std::net::Ipv4Addr::new(
                    10,
                    ((index >> 16) & 0xff) as u8,
                    ((index >> 8) & 0xff) as u8,
                    (index & 0xff) as u8,
                ))),
            ));
        }

        let bytes = encode_bounded_response(response).unwrap();
        let bounded = Message::from_vec(&bytes).unwrap();
        assert!(bytes.len() <= MAX_TCP_MESSAGE);
        assert!(bounded.metadata.truncation);
        assert_eq!(bounded.queries.len(), 1);
        assert!(bounded.answers.is_empty());
    }
}

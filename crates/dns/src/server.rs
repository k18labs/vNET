//! UDP and TCP authoritative DNS adapter backed by a single network scope.

use crate::{DnsError, Fqdn, Registry};
use futures_util::{Stream, StreamExt, stream};
use hickory_net::{
    DnsError as HickoryDnsError, NetError, dnssec::DnssecDnsHandle, runtime::TokioRuntimeProvider,
    xfer::DnsHandle,
};
use hickory_proto::{
    dnssec::Proof,
    op::{
        DnsRequest, DnsRequestOptions, DnsResponse, Edns, Message, MessageType, OpCode,
        ResponseCode,
    },
    rr::{
        RData, Record, RecordType,
        rdata::{A, AAAA},
    },
};
use std::future::Future;
use std::pin::Pin;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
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
const MAX_UDP_IN_FLIGHT: usize = 64;
const MAX_TCP_MESSAGE: usize = 4096;
const MAX_TCP_CONNECTIONS: usize = 64;
const MAX_TCP_QUERIES_PER_CONNECTION: usize = 100;
const TCP_IO_TIMEOUT: Duration = Duration::from_secs(5);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(1);
const VALIDATION_TIMEOUT: Duration = Duration::from_secs(5);
const VALIDATION_CACHE_SIZE: usize = 256;
const VALIDATION_NSEC3_SOFT_LIMIT: u16 = 50;
const VALIDATION_NSEC3_HARD_LIMIT: u16 = 100;
const DEFAULT_TTL: u32 = 30;
const MAX_CACHE_ENTRIES: usize = 1_024;
const MAX_CACHE_BYTES: usize = 2 * 1024 * 1024;
const MAX_CACHE_ENTRY_BYTES: usize = MAX_TCP_MESSAGE;
const MAX_POSITIVE_TTL: u32 = 60 * 60;
const MAX_NEGATIVE_TTL: u32 = 5 * 60;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    generation: u64,
    name: String,
    query_type: String,
    query_class: String,
    recursion_desired: bool,
    validate_dnssec: bool,
}

#[derive(Debug)]
struct CacheEntry {
    response: Message,
    stored_at: Instant,
    expires_at: Instant,
    bytes: usize,
    last_used: u64,
}

#[derive(Debug, Default)]
struct ResponseCache {
    entries: HashMap<CacheKey, CacheEntry>,
    bytes: usize,
    clock: u64,
}

impl ResponseCache {
    fn get(&mut self, key: &CacheKey, request: &Message, now: Instant) -> Option<Message> {
        self.remove_expired(now);
        self.clock = self.clock.wrapping_add(1);
        let entry = self.entries.get_mut(key)?;
        entry.last_used = self.clock;
        let elapsed_duration = now.saturating_duration_since(entry.stored_at);
        let elapsed = elapsed_duration
            .as_secs()
            .saturating_add(u64::from(elapsed_duration.subsec_nanos() != 0));
        let elapsed = u32::try_from(elapsed).unwrap_or(u32::MAX);
        let mut response = entry.response.clone();
        age_records(&mut response, elapsed);
        response.metadata.id = request.metadata.id;
        response.metadata.recursion_desired = request.metadata.recursion_desired;
        response.metadata.authentic_data = entry.response.metadata.authentic_data;
        response.metadata.checking_disabled = false;
        response.queries.clone_from(&request.queries);
        response.edns = request.edns.as_ref().map(|_| {
            let mut edns = Edns::new();
            edns.set_max_payload(MAX_UDP_RESPONSE as u16);
            edns
        });
        Some(response)
    }

    fn insert(&mut self, key: CacheKey, request: &Message, response: &Message, now: Instant) {
        let Some(ttl) = cache_ttl(request, response) else {
            return;
        };
        let mut response = response.clone();
        if response.metadata.response_code == ResponseCode::NXDomain || response.answers.is_empty()
        {
            for record in &mut response.authorities {
                if matches!(record.data, RData::SOA(_)) {
                    record.ttl = record.ttl.min(ttl);
                }
            }
        }
        // AD is retained only for entries that entered through successful local validation.
        response.metadata.authentic_data = key.validate_dnssec && response.metadata.authentic_data;
        response.metadata.checking_disabled = false;
        response.edns = None;
        let Ok(bytes) = response.to_vec() else {
            return;
        };
        if bytes.is_empty() || bytes.len() > MAX_CACHE_ENTRY_BYTES {
            return;
        }
        self.remove_expired(now);
        if let Some(previous) = self.entries.remove(&key) {
            self.bytes = self.bytes.saturating_sub(previous.bytes);
        }
        while self.entries.len() >= MAX_CACHE_ENTRIES
            || self.bytes.saturating_add(bytes.len()) > MAX_CACHE_BYTES
        {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(key, _)| key.clone())
            else {
                return;
            };
            if let Some(removed) = self.entries.remove(&oldest) {
                self.bytes = self.bytes.saturating_sub(removed.bytes);
            }
        }
        self.clock = self.clock.wrapping_add(1);
        self.bytes += bytes.len();
        self.entries.insert(
            key,
            CacheEntry {
                response,
                stored_at: now,
                expires_at: now + Duration::from_secs(u64::from(ttl)),
                bytes: bytes.len(),
                last_used: self.clock,
            },
        );
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.bytes = 0;
    }

    fn remove_expired(&mut self, now: Instant) {
        self.entries.retain(|_, entry| {
            if entry.expires_at > now {
                true
            } else {
                self.bytes = self.bytes.saturating_sub(entry.bytes);
                false
            }
        });
    }
}

fn age_records(message: &mut Message, elapsed: u32) {
    for record in message
        .answers
        .iter_mut()
        .chain(message.authorities.iter_mut())
        .chain(message.additionals.iter_mut())
    {
        record.ttl = record.ttl.saturating_sub(elapsed);
    }
}

fn cache_key_for_mode(
    request: &Message,
    generation: u64,
    validate_dnssec: bool,
) -> Option<CacheKey> {
    let query = request.queries.first()?;
    Some(CacheKey {
        generation,
        name: query.name().to_ascii().to_ascii_lowercase(),
        query_type: format!("{:?}", query.query_type()),
        query_class: format!("{:?}", query.query_class()),
        recursion_desired: request.metadata.recursion_desired,
        validate_dnssec,
    })
}

fn cache_ttl(request: &Message, response: &Message) -> Option<u32> {
    if request.queries.len() != 1
        || request.queries[0].query_class() != hickory_proto::rr::DNSClass::IN
        || request.metadata.checking_disabled
        || request.edns.as_ref().is_some_and(|edns| {
            edns.version() != 0 || edns.flags().dnssec_ok || !edns.options().as_ref().is_empty()
        })
        || response.metadata.truncation
        || response.metadata.response_code == ResponseCode::ServFail
        || response.metadata.response_code == ResponseCode::Refused
    {
        return None;
    }
    let ttl = if response.metadata.response_code == ResponseCode::NoError
        && !response.answers.is_empty()
    {
        response
            .answers
            .iter()
            .map(|record| record.ttl)
            .min()?
            .min(MAX_POSITIVE_TTL)
    } else if response.metadata.response_code == ResponseCode::NXDomain
        || (response.metadata.response_code == ResponseCode::NoError && response.answers.is_empty())
    {
        let negative_ttl = response
            .authorities
            .iter()
            .filter_map(|record| match &record.data {
                RData::SOA(soa) => Some(record.ttl.min(soa.minimum)),
                _ => None,
            })
            .min()?
            .min(MAX_NEGATIVE_TTL);
        if response.answers.is_empty() {
            negative_ttl
        } else {
            negative_ttl.min(response.answers.iter().map(|record| record.ttl).min()?)
        }
    } else {
        return None;
    };
    (ttl > 0).then_some(ttl)
}

#[derive(Clone, Copy)]
enum UpstreamTransport {
    Udp,
    Tcp,
}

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
    cache: Arc<Mutex<ResponseCache>>,
    cache_generation: Arc<AtomicU64>,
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
        let cache = Arc::new(Mutex::new(ResponseCache::default()));
        let cache_generation = Arc::new(AtomicU64::new(0));
        let task = tokio::spawn(run(
            socket,
            tcp,
            registry,
            network,
            Arc::clone(&cache),
            Arc::clone(&cache_generation),
        ));
        Ok(Self {
            local_addr,
            task: Some(task),
            cache,
            cache_generation,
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

    /// Invalidate forwarded answers after a validated registry replacement.
    pub fn invalidate_cache(&self) {
        self.cache_generation.fetch_add(1, Ordering::AcqRel);
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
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
    cache: Arc<Mutex<ResponseCache>>,
    cache_generation: Arc<AtomicU64>,
) {
    let socket = Arc::new(socket);
    let mut buffer = [0_u8; MAX_DATAGRAM];
    let mut udp_queries = JoinSet::new();
    let mut tcp_connections = JoinSet::new();
    loop {
        tokio::select! {
            received = socket.recv_from(&mut buffer), if udp_queries.len() < MAX_UDP_IN_FLIGHT => {
                let Ok((length, peer)) = received else { break };
                // Hickory owns packet decoding. Invalid input is ignored and cannot unwind the task.
                let packet = buffer[..length].to_vec();
                let socket = Arc::clone(&socket);
                let registry = Arc::clone(&registry);
                let network = network.clone();
                let cache = Arc::clone(&cache);
                let cache_generation = Arc::clone(&cache_generation);
                udp_queries.spawn(async move {
                    serve_udp_query(socket, packet, peer, registry, network, cache, cache_generation).await;
                });
            }
            accepted = tcp.accept(), if tcp_connections.len() < MAX_TCP_CONNECTIONS => {
                let Ok((stream, _peer)) = accepted else { break };
                let registry = Arc::clone(&registry);
                let network = network.clone();
                let cache = Arc::clone(&cache);
                let cache_generation = Arc::clone(&cache_generation);
                tcp_connections.spawn(async move {
                    serve_tcp_connection(stream, registry, network, cache, cache_generation).await;
                });
            }
            _ = udp_queries.join_next(), if !udp_queries.is_empty() => {}
            _ = tcp_connections.join_next(), if !tcp_connections.is_empty() => {}
        }
    }
}

async fn serve_udp_query(
    socket: Arc<UdpSocket>,
    packet: Vec<u8>,
    peer: SocketAddr,
    registry: Arc<RwLock<Registry>>,
    network: String,
    cache: Arc<Mutex<ResponseCache>>,
    cache_generation: Arc<AtomicU64>,
) {
    let Ok(request) = Message::from_vec(&packet) else {
        return;
    };
    let limit = udp_response_limit(&request);
    let response = build_response(
        &request,
        &registry,
        &network,
        UpstreamTransport::Udp,
        &cache,
        &cache_generation,
    )
    .await;
    let Some(bytes) = encode_udp_response(response, limit) else {
        return;
    };
    let _ = socket.send_to(&bytes, peer).await;
}

async fn serve_tcp_connection(
    mut stream: TcpStream,
    registry: Arc<RwLock<Registry>>,
    network: String,
    cache: Arc<Mutex<ResponseCache>>,
    cache_generation: Arc<AtomicU64>,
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
        let response = build_response(
            &request,
            &registry,
            &network,
            UpstreamTransport::Tcp,
            &cache,
            &cache_generation,
        )
        .await;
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

    // Remove trailing resource records from optional sections first, then answers.
    // Keep the question and response OPT so clients can retry over TCP when TC is set.
    while !response.additionals.is_empty()
        || !response.authorities.is_empty()
        || !response.answers.is_empty()
    {
        if response.additionals.pop().is_none() && response.authorities.pop().is_none() {
            response.answers.pop();
        }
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

fn response_shell(request: &Message) -> Message {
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
    response
}

async fn build_response(
    request: &Message,
    registry: &RwLock<Registry>,
    network: &str,
    transport: UpstreamTransport,
    cache: &Mutex<ResponseCache>,
    cache_generation: &AtomicU64,
) -> Message {
    let mut response = response_shell(request);

    if request.metadata.message_type != MessageType::Query
        || request.metadata.op_code != OpCode::Query
        || request.queries.len() != 1
    {
        response.metadata.response_code = ResponseCode::FormErr;
        return response;
    }

    let query = request.queries[0].clone();
    response.add_query(query.clone());
    // DNS labels are case-insensitive on the wire; registry names are normalized lowercase.
    let Ok(name) = Fqdn::parse(query.name().to_ascii().to_ascii_lowercase()) else {
        response.metadata.response_code = ResponseCode::FormErr;
        return response;
    };
    let (authoritative, answers, forwarding, generation) = {
        let Ok(guard) = registry.read() else {
            response.metadata.response_code = ResponseCode::ServFail;
            return response;
        };
        let Ok(authoritative) = guard.is_authoritative(network, &name) else {
            response.metadata.response_code = ResponseCode::ServFail;
            return response;
        };
        if authoritative {
            if !matches!(
                query.query_class(),
                hickory_proto::rr::DNSClass::IN | hickory_proto::rr::DNSClass::ANY
            ) {
                response.metadata.authoritative = false;
                response.metadata.response_code = ResponseCode::Refused;
                return response;
            }
            let Ok(answers) = guard.resolve(network, &name) else {
                response.metadata.response_code = ResponseCode::ServFail;
                return response;
            };
            (
                true,
                Some(answers),
                None,
                cache_generation.load(Ordering::Acquire),
            )
        } else {
            let forwarding = match guard.forwarding_settings(network, &name) {
                Ok(settings) => settings,
                Err(_) => {
                    response.metadata.response_code = ResponseCode::ServFail;
                    return response;
                }
            };
            (
                false,
                None,
                forwarding,
                cache_generation.load(Ordering::Acquire),
            )
        }
    };
    if !authoritative {
        if let Some(settings) = forwarding {
            let validate = settings.validate_dnssec && !request.metadata.checking_disabled;
            let key = cache_key_for_mode(request, generation, settings.validate_dnssec);
            let bypass_cache = request.metadata.checking_disabled
                || request.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
            if let Some(hit) = key
                .as_ref()
                .filter(|_| !bypass_cache)
                .and_then(|key| cache.lock().ok()?.get(key, request, Instant::now()))
            {
                return hit;
            }
            let mut forwarded = if validate {
                validate_with_deadline(
                    VALIDATION_TIMEOUT,
                    validate_forwarded(request, &settings.upstreams, transport),
                )
                .await
            } else {
                forward_to_upstreams(request, &settings.upstreams, transport).await
            }
            .unwrap_or_else(|| {
                let mut failed = response_shell(request);
                if let Some(query) = request.queries.first() {
                    failed.add_query(query.clone());
                }
                failed.metadata.authoritative = false;
                failed.metadata.response_code = ResponseCode::ServFail;
                failed
            });
            // Upstream data is not DNSSEC validated here; never relay an AD claim.
            if !validate {
                forwarded.metadata.authentic_data = false;
            }
            forwarded.metadata.checking_disabled = request.metadata.checking_disabled;
            if let (Some(key), Ok(mut cache)) = (key.filter(|_| !bypass_cache), cache.lock())
                && key.generation == cache_generation.load(Ordering::Acquire)
            {
                cache.insert(key, request, &forwarded, Instant::now());
            }
            return forwarded;
        }
        response.metadata.authoritative = false;
        response.metadata.response_code = ResponseCode::Refused;
        return response;
    }
    let answers = answers.expect("authoritative lookup returns answers");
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

async fn validate_with_deadline<F>(deadline: Duration, validation: F) -> Option<Message>
where
    F: Future<Output = Option<Message>>,
{
    timeout(deadline, validation).await.ok().flatten()
}

async fn forward_to_upstreams(
    request: &Message,
    upstreams: &[SocketAddr],
    transport: UpstreamTransport,
) -> Option<Message> {
    let request_bytes = request.to_vec().ok()?;
    if request_bytes.len() > MAX_TCP_MESSAGE || upstreams.len() > crate::MAX_FORWARDING_UPSTREAMS {
        return None;
    }
    for upstream in upstreams {
        let result = timeout(UPSTREAM_TIMEOUT, async {
            match transport {
                UpstreamTransport::Udp => forward_udp(&request_bytes, *upstream).await,
                UpstreamTransport::Tcp => forward_tcp(&request_bytes, *upstream).await,
            }
        })
        .await;
        let Ok(Ok(response)) = result else {
            continue;
        };
        if response_matches(request, &response) {
            if matches!(transport, UpstreamTransport::Udp) && response.metadata.truncation {
                let tcp = timeout(UPSTREAM_TIMEOUT, forward_tcp(&request_bytes, *upstream)).await;
                if let Ok(Ok(response)) = tcp
                    && response_matches(request, &response)
                {
                    return Some(response);
                }
                continue;
            }
            return Some(response);
        }
    }
    None
}

#[derive(Clone)]
struct ForwardingHandle {
    upstreams: Arc<Vec<SocketAddr>>,
    transport: UpstreamTransport,
}

impl DnsHandle for ForwardingHandle {
    type Response = Pin<Box<dyn Stream<Item = Result<DnsResponse, NetError>> + Send>>;
    type Runtime = TokioRuntimeProvider;

    fn send(&self, request: DnsRequest) -> Self::Response {
        let message = (*request).clone();
        let upstreams = Arc::clone(&self.upstreams);
        let transport = self.transport;
        Box::pin(stream::once(async move {
            forward_to_upstreams(&message, &upstreams, transport)
                .await
                .ok_or_else(|| NetError::from("all configured DNS upstreams failed"))
                .and_then(|message| DnsResponse::from_message(message).map_err(NetError::from))
        }))
    }
}

async fn validate_forwarded(
    request: &Message,
    upstreams: &[SocketAddr],
    transport: UpstreamTransport,
) -> Option<Message> {
    // Hickory sets DO and fetches chain records through this same upstream adapter.
    let validator = DnssecDnsHandle::new(ForwardingHandle {
        upstreams: Arc::new(upstreams.to_vec()),
        transport,
    })
    .nsec3_iteration_limits(
        Some(VALIDATION_NSEC3_SOFT_LIMIT),
        Some(VALIDATION_NSEC3_HARD_LIMIT),
    )
    .validation_cache_size(VALIDATION_CACHE_SIZE);
    validate_with_handle(request, validator).await
}

async fn validate_with_handle<H>(
    request: &Message,
    validator: DnssecDnsHandle<H>,
) -> Option<Message>
where
    H: DnsHandle,
{
    let mut query = request.clone();
    query.metadata.authentic_data = false;
    query.metadata.checking_disabled = false;
    let mut options = DnsRequestOptions::default();
    options.max_request_depth = 8;
    options.edns_set_dnssec_ok = true;
    options.edns_payload_len = MAX_UDP_RESPONSE as u16;
    let response = validator.send(DnsRequest::new(query, options));
    futures_util::pin_mut!(response);
    let result = response.next().await?;
    let mut denial_proof = None;
    let mut message = match result {
        Ok(response) => response.into_message(),
        Err(NetError::Dns(HickoryDnsError::Nsec {
            response, proof, ..
        })) => match proof {
            Proof::Secure | Proof::Insecure => {
                denial_proof = Some(proof);
                (*response).into_message()
            }
            Proof::Bogus | Proof::Indeterminate => {
                let mut failed = response_shell(request);
                failed.metadata.authoritative = false;
                failed.metadata.response_code = ResponseCode::ServFail;
                return Some(failed);
            }
        },
        Err(_) => return None,
    };
    let requested_type = request.queries.first().map(|query| query.query_type());
    let proof_status = match denial_proof {
        Some(Proof::Secure) => ValidationProofStatus::Secure,
        Some(Proof::Insecure) => ValidationProofStatus::Insecure,
        Some(Proof::Bogus | Proof::Indeterminate) | None => {
            validation_proof_status(&message, requested_type)
        }
    };
    match proof_status {
        ValidationProofStatus::Secure => {
            message.metadata.authentic_data = true;
        }
        ValidationProofStatus::Insecure => {
            message.metadata.authentic_data = false;
        }
        ValidationProofStatus::BogusOrIndeterminate => {
            message = response_shell(request);
            message.metadata.authoritative = false;
            message.metadata.response_code = ResponseCode::ServFail;
        }
    }
    message.metadata.checking_disabled = false;
    let requested_type = request.queries.first().map(|query| query.query_type());
    if request
        .edns
        .as_ref()
        .is_none_or(|edns| !edns.flags().dnssec_ok)
    {
        message
            .answers
            .retain(|record| !is_dnssec_only(record.record_type(), requested_type));
        message
            .authorities
            .retain(|record| !is_dnssec_only(record.record_type(), requested_type));
        message
            .additionals
            .retain(|record| !is_dnssec_only(record.record_type(), requested_type));
    }
    Some(message)
}

fn is_dnssec_only(record_type: RecordType, requested_type: Option<RecordType>) -> bool {
    matches!(
        record_type,
        RecordType::RRSIG
            | RecordType::NSEC
            | RecordType::NSEC3
            | RecordType::DNSKEY
            | RecordType::DS
    ) && requested_type != Some(record_type)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValidationProofStatus {
    Secure,
    Insecure,
    BogusOrIndeterminate,
}

fn validation_proof_status(
    message: &Message,
    requested_type: Option<RecordType>,
) -> ValidationProofStatus {
    let answers = message
        .answers
        .iter()
        .filter(|record| {
            record.record_type() != RecordType::OPT
                && (!matches!(
                    record.record_type(),
                    RecordType::RRSIG
                        | RecordType::DNSKEY
                        | RecordType::DS
                        | RecordType::NSEC
                        | RecordType::NSEC3
                ) || requested_type == Some(record.record_type()))
        })
        .collect::<Vec<_>>();
    let denial = message
        .authorities
        .iter()
        .filter(|record| {
            matches!(
                record.record_type(),
                RecordType::SOA | RecordType::NSEC | RecordType::NSEC3
            )
        })
        .collect::<Vec<_>>();
    let has_denial = message.metadata.response_code == ResponseCode::NXDomain
        || (message.metadata.response_code == ResponseCode::NoError
            && answers.is_empty()
            && !matches!(
                requested_type,
                Some(
                    RecordType::RRSIG
                        | RecordType::DNSKEY
                        | RecordType::DS
                        | RecordType::NSEC
                        | RecordType::NSEC3
                )
            ));
    let relevant: Vec<_> = if has_denial {
        answers
            .iter()
            .copied()
            .chain(denial.iter().copied())
            .collect()
    } else {
        answers.clone()
    };
    let secure = if has_denial {
        !denial.is_empty()
            && denial.iter().all(|record| record.proof == Proof::Secure)
            && answers.iter().all(|record| record.proof == Proof::Secure)
    } else {
        !answers.is_empty() && answers.iter().all(|record| record.proof == Proof::Secure)
    };
    if secure {
        return ValidationProofStatus::Secure;
    }
    if !relevant.is_empty()
        && relevant
            .iter()
            .any(|record| record.proof == Proof::Insecure)
        && relevant
            .iter()
            .all(|record| matches!(record.proof, Proof::Secure | Proof::Insecure))
    {
        return ValidationProofStatus::Insecure;
    }
    ValidationProofStatus::BogusOrIndeterminate
}

async fn forward_udp(request: &[u8], upstream: SocketAddr) -> io::Result<Message> {
    let bind = match upstream.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(upstream).await?;
    socket.send(request).await?;
    let mut response = [0_u8; MAX_DATAGRAM];
    let length = socket.recv(&mut response).await?;
    Message::from_vec(&response[..length])
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

async fn forward_tcp(request: &[u8], upstream: SocketAddr) -> io::Result<Message> {
    let mut stream = TcpStream::connect(upstream).await?;
    let length = u16::try_from(request.len())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    stream.write_all(&length.to_be_bytes()).await?;
    stream.write_all(request).await?;
    let mut response_length = [0_u8; 2];
    stream.read_exact(&mut response_length).await?;
    let length = usize::from(u16::from_be_bytes(response_length));
    if !(12..=MAX_TCP_MESSAGE).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "upstream DNS TCP frame length is outside limits",
        ));
    }
    let mut response = vec![0_u8; length];
    stream.read_exact(&mut response).await?;
    Message::from_vec(&response).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn response_matches(request: &Message, response: &Message) -> bool {
    if response.metadata.message_type != MessageType::Response
        || response.metadata.id != request.metadata.id
        || response.metadata.op_code != request.metadata.op_code
        || request.queries.len() != 1
        || response.queries.len() != 1
    {
        return false;
    }
    let expected = &request.queries[0];
    let actual = &response.queries[0];
    expected.name() == actual.name()
        && expected.query_type() == actual.query_type()
        && expected.query_class() == actual.query_class()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EndpointRecord, ForwardingPolicy};
    use hickory_proto::dnssec::rdata::{DNSSECRData, NSEC};
    use hickory_proto::op::Query;
    use hickory_proto::rr::{
        Name,
        rdata::{A, SOA},
    };
    use std::{net::IpAddr, str::FromStr};
    use tokio::time::{Duration, timeout};

    #[tokio::test]
    async fn validation_deadline_stops_a_stalled_chain_lookup() {
        let started = Instant::now();
        let result =
            validate_with_deadline(Duration::from_millis(10), std::future::pending()).await;
        assert!(result.is_none());
        assert!(started.elapsed() < Duration::from_secs(1));
    }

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

    fn cache_request(name: &str, kind: RecordType, id: u16) -> Message {
        let mut message = Message::new(id, MessageType::Query, OpCode::Query);
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
        message
    }

    fn cache_positive(request: &Message, ttl: u32) -> Message {
        let mut response = Message::response(request.metadata.id, request.metadata.op_code);
        response.add_query(request.queries[0].clone());
        response.add_answer(Record::from_rdata(
            request.queries[0].name().clone(),
            ttl,
            RData::A(A::new(192, 0, 2, 10)),
        ));
        response
    }

    fn cache_key_for(request: &Message, generation: u64) -> CacheKey {
        cache_key_for_mode(request, generation, false).unwrap()
    }

    #[test]
    fn response_cache_ages_ttl_expires_and_keeps_generation_isolated() {
        let now = Instant::now();
        let request = cache_request("www.example.net.", RecordType::A, 17);
        let response = cache_positive(&request, 10);
        let key = cache_key_for(&request, 4);
        let mut cache = ResponseCache::default();
        cache.insert(key.clone(), &request, &response, now);

        let later_request = cache_request("www.example.net.", RecordType::A, 99);
        let hit = cache
            .get(&key, &later_request, now + Duration::from_secs(3))
            .unwrap();
        assert_eq!(hit.metadata.id, 99);
        assert_eq!(hit.queries, later_request.queries);
        assert_eq!(hit.answers[0].ttl, 7);
        assert!(
            cache
                .get(&key, &later_request, now + Duration::from_secs(10))
                .is_none()
        );
        assert!(
            cache
                .get(&cache_key_for(&request, 5), &later_request, now)
                .is_none()
        );
        assert!(
            ResponseCache::default()
                .get(&key, &later_request, now)
                .is_none()
        );
    }

    #[test]
    fn cached_answers_still_obey_udp_edns_limits_and_tcp_frame_bounds() {
        let now = Instant::now();
        let request = cache_request("www.example.net.", RecordType::A, 11);
        let key = cache_key_for(&request, 0);
        let mut response = cache_positive(&request, 60);
        for index in 0..50 {
            response.add_answer(Record::from_rdata(
                Name::from_ascii(format!("answer-{index}.example.net.")).unwrap(),
                60,
                RData::A(A::new(192, 0, 2, index as u8)),
            ));
        }
        let mut cache = ResponseCache::default();
        cache.insert(key.clone(), &request, &response, now);

        let mut edns_request = cache_request("www.example.net.", RecordType::A, 12);
        let mut edns = Edns::new();
        edns.set_max_payload(512);
        edns_request.set_edns(edns);
        let cached = cache.get(&key, &edns_request, now).unwrap();
        let udp = encode_udp_response(cached.clone(), udp_response_limit(&edns_request)).unwrap();
        assert!(udp.len() <= 512);
        assert!(Message::from_vec(&udp).unwrap().metadata.truncation);
        assert!(encode_bounded_response(cached).unwrap().len() <= MAX_TCP_MESSAGE);
    }

    #[test]
    fn response_cache_uses_rfc_negative_ttl_and_rejects_zero_or_dnssec_ttl() {
        let request = cache_request("missing.example.net.", RecordType::AAAA, 8);
        let mut negative = Message::response(8, OpCode::Query);
        negative.metadata.response_code = ResponseCode::NXDomain;
        negative.add_query(request.queries[0].clone());
        negative.add_authority(Record::from_rdata(
            Name::from_ascii("example.net.").unwrap(),
            90,
            RData::SOA(SOA::new(
                Name::from_ascii("ns.example.net.").unwrap(),
                Name::from_ascii("hostmaster.example.net.").unwrap(),
                1,
                60,
                60,
                600,
                30,
            )),
        ));
        assert_eq!(cache_ttl(&request, &negative), Some(30));

        let mut zero = cache_positive(&request, 0);
        assert_eq!(cache_ttl(&request, &zero), None);
        zero = cache_positive(&request, 10);
        let mut dnssec = request.clone();
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        dnssec.set_edns(edns);
        assert_eq!(cache_ttl(&dnssec, &zero), None);

        let mut no_soa = Message::response(8, OpCode::Query);
        no_soa.metadata.response_code = ResponseCode::NXDomain;
        no_soa.add_query(request.queries[0].clone());
        assert_eq!(cache_ttl(&request, &no_soa), None);
    }

    #[test]
    fn response_cache_evicts_lru_at_entry_limit_and_invalidation_clears() {
        let now = Instant::now();
        let mut cache = ResponseCache::default();
        let first = cache_request("0.example.net.", RecordType::A, 1);
        let first_key = cache_key_for(&first, 0);
        cache.insert(first_key.clone(), &first, &cache_positive(&first, 60), now);
        for index in 1..=MAX_CACHE_ENTRIES {
            let request = cache_request(&format!("{index}.example.net."), RecordType::A, 1);
            cache.insert(
                cache_key_for(&request, 0),
                &request,
                &cache_positive(&request, 60),
                now,
            );
        }
        assert_eq!(cache.entries.len(), MAX_CACHE_ENTRIES);
        assert!(!cache.entries.contains_key(&first_key));
        assert!(cache.bytes <= MAX_CACHE_BYTES);

        let server_cache = Arc::new(Mutex::new(cache));
        let server = AuthoritativeServer {
            local_addr: "127.0.0.1:53".parse().unwrap(),
            task: None,
            cache: Arc::clone(&server_cache),
            cache_generation: Arc::new(AtomicU64::new(0)),
        };
        server.invalidate_cache();
        assert!(server_cache.lock().unwrap().entries.is_empty());
        assert_eq!(server.cache_generation.load(Ordering::Acquire), 1);
    }

    #[test]
    fn response_cache_enforces_serialized_byte_limit() {
        let now = Instant::now();
        let mut cache = ResponseCache::default();
        let mut first_key = None;
        for index in 0..1_020 {
            let request = cache_request(&format!("large-{index}.example.net."), RecordType::A, 1);
            let mut response = cache_positive(&request, 60);
            for octet in 0..90_u16 {
                response.add_answer(Record::from_rdata(
                    Name::from_ascii(format!("answer-{index}-{octet}.example.net.")).unwrap(),
                    60,
                    RData::A(A::new(192, 0, (octet / 250) as u8, (octet % 250) as u8)),
                ));
            }
            assert!(response.to_vec().unwrap().len() <= MAX_CACHE_ENTRY_BYTES);
            let key = cache_key_for(&request, 0);
            if index == 0 {
                first_key = Some(key.clone());
            }
            cache.insert(key, &request, &response, now);
        }
        assert!(cache.bytes <= MAX_CACHE_BYTES);
        assert!(cache.entries.len() < MAX_CACHE_ENTRIES);
        assert!(!cache.entries.contains_key(&first_key.unwrap()));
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
        let mixed_case = exchange(&server, &query("API.SVC.INTERNAL.", RecordType::A)).await;
        assert!(mixed_case.metadata.authoritative);
        assert_eq!(mixed_case.metadata.response_code, ResponseCode::NoError);
        assert_eq!(mixed_case.answers.len(), 1);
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
    async fn private_authority_refuses_non_internet_dns_classes() {
        let server = AuthoritativeServer::bind("127.0.0.1:0".parse().unwrap(), registry(), "blue")
            .await
            .unwrap();
        let query = Query::query(
            Name::from_ascii("api.svc.internal.").unwrap(),
            RecordType::A,
        );
        for (id, class) in [
            (42, hickory_proto::rr::DNSClass::CH),
            (43, hickory_proto::rr::DNSClass::Unknown(65000)),
        ] {
            let mut query = query.clone();
            query.set_query_class(class);
            let mut request = Message::new(id, MessageType::Query, OpCode::Query);
            request.add_query(query);

            let response = exchange(&server, &request.to_vec().unwrap()).await;
            assert_eq!(response.metadata.response_code, ResponseCode::Refused);
            assert!(response.answers.is_empty());
        }
        server.shutdown().await;
    }

    #[tokio::test]
    async fn private_authority_answers_any_class_queries_with_in_records() {
        let server = AuthoritativeServer::bind("127.0.0.1:0".parse().unwrap(), registry(), "red")
            .await
            .unwrap();
        let mut query = Query::query(
            Name::from_ascii("api.svc.internal.").unwrap(),
            RecordType::A,
        );
        query.set_query_class(hickory_proto::rr::DNSClass::ANY);
        let mut request = Message::new(44, MessageType::Query, OpCode::Query);
        request.add_query(query);

        let response = exchange(&server, &request.to_vec().unwrap()).await;
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(!response.answers.is_empty());
        assert!(
            response
                .answers
                .iter()
                .all(|record| record.dns_class == hickory_proto::rr::DNSClass::IN)
        );
        server.shutdown().await;
    }

    #[tokio::test]
    async fn forwards_other_record_types_over_udp_and_matches_the_question() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut packet = [0_u8; MAX_DATAGRAM];
            let (length, client) = upstream.recv_from(&mut packet).await.unwrap();
            let query = Message::from_vec(&packet[..length]).unwrap();
            assert_eq!(query.queries[0].query_type(), RecordType::MX);
            let mut response = Message::response(query.metadata.id, query.metadata.op_code);
            response.add_query(query.queries[0].clone());
            upstream
                .send_to(&response.to_vec().unwrap(), client)
                .await
                .unwrap();
        });

        let request = Message::from_vec(&query("example.net.", RecordType::MX)).unwrap();
        let response = forward_to_upstreams(&request, &[upstream_addr], UpstreamTransport::Udp)
            .await
            .unwrap();
        assert_eq!(response.queries[0].query_type(), RecordType::MX);
        assert_eq!(response.metadata.id, request.metadata.id);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn mismatched_udp_response_uses_the_next_configured_upstream() {
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first_addr = first.local_addr().unwrap();
        let second_addr = second.local_addr().unwrap();
        let first_task = tokio::spawn(async move {
            let mut packet = [0_u8; MAX_DATAGRAM];
            let (length, client) = first.recv_from(&mut packet).await.unwrap();
            let query = Message::from_vec(&packet[..length]).unwrap();
            let mut response =
                Message::response(query.metadata.id.wrapping_add(1), query.metadata.op_code);
            response.add_query(query.queries[0].clone());
            first
                .send_to(&response.to_vec().unwrap(), client)
                .await
                .unwrap();
        });
        let second_task = tokio::spawn(async move {
            let mut packet = [0_u8; MAX_DATAGRAM];
            let (length, client) = second.recv_from(&mut packet).await.unwrap();
            let query = Message::from_vec(&packet[..length]).unwrap();
            let mut response = Message::response(query.metadata.id, query.metadata.op_code);
            response.add_query(query.queries[0].clone());
            second
                .send_to(&response.to_vec().unwrap(), client)
                .await
                .unwrap();
        });

        let request = Message::from_vec(&query("example.net.", RecordType::A)).unwrap();
        let response =
            forward_to_upstreams(&request, &[first_addr, second_addr], UpstreamTransport::Udp)
                .await
                .unwrap();
        assert_eq!(response.metadata.id, request.metadata.id);
        first_task.await.unwrap();
        second_task.await.unwrap();
    }

    #[tokio::test]
    async fn forwards_tcp_queries_over_tcp() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = upstream.accept().await.unwrap();
            let mut length = [0_u8; 2];
            stream.read_exact(&mut length).await.unwrap();
            let mut packet = vec![0_u8; usize::from(u16::from_be_bytes(length))];
            stream.read_exact(&mut packet).await.unwrap();
            let query = Message::from_vec(&packet).unwrap();
            assert_eq!(query.queries[0].query_type(), RecordType::TXT);
            let mut response = Message::response(query.metadata.id, query.metadata.op_code);
            response.add_query(query.queries[0].clone());
            let bytes = response.to_vec().unwrap();
            stream
                .write_all(&(bytes.len() as u16).to_be_bytes())
                .await
                .unwrap();
            stream.write_all(&bytes).await.unwrap();
        });

        let request = Message::from_vec(&query("example.net.", RecordType::TXT)).unwrap();
        let response = forward_to_upstreams(&request, &[upstream_addr], UpstreamTransport::Tcp)
            .await
            .unwrap();
        assert_eq!(response.queries[0].query_type(), RecordType::TXT);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn udp_truncated_upstream_response_retries_same_server_over_tcp() {
        let upstream_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = upstream_udp.local_addr().unwrap();
        let upstream_tcp = TcpListener::bind(address).await.unwrap();
        let task = tokio::spawn(async move {
            let mut packet = [0_u8; MAX_DATAGRAM];
            let (length, peer) = upstream_udp.recv_from(&mut packet).await.unwrap();
            let query = Message::from_vec(&packet[..length]).unwrap();
            let mut truncated = Message::response(query.metadata.id, query.metadata.op_code);
            truncated.metadata.truncation = true;
            truncated.add_query(query.queries[0].clone());
            upstream_udp
                .send_to(&truncated.to_vec().unwrap(), peer)
                .await
                .unwrap();

            let (mut stream, _) = upstream_tcp.accept().await.unwrap();
            let mut frame = [0; 2];
            stream.read_exact(&mut frame).await.unwrap();
            let mut bytes = vec![0; usize::from(u16::from_be_bytes(frame))];
            stream.read_exact(&mut bytes).await.unwrap();
            let query = Message::from_vec(&bytes).unwrap();
            let mut answer = Message::response(query.metadata.id, query.metadata.op_code);
            answer.add_query(query.queries[0].clone());
            answer.add_answer(Record::from_rdata(
                query.queries[0].name().clone(),
                30,
                RData::A(A::new(192, 0, 2, 4)),
            ));
            let bytes = answer.to_vec().unwrap();
            stream
                .write_all(&(bytes.len() as u16).to_be_bytes())
                .await
                .unwrap();
            stream.write_all(&bytes).await.unwrap();
        });
        let request = Message::from_vec(&query("fallback.example.net.", RecordType::A)).unwrap();
        let response = forward_to_upstreams(&request, &[address], UpstreamTransport::Udp)
            .await
            .unwrap();
        assert_eq!(response.answers.len(), 1);
        task.await.unwrap();
    }

    #[test]
    fn cache_keys_separate_validation_and_cd_bypasses_cache_ttl() {
        let request = cache_request("secure.example.net.", RecordType::A, 2);
        assert_ne!(
            cache_key_for_mode(&request, 4, false),
            cache_key_for_mode(&request, 4, true)
        );
        let mut cd = request.clone();
        cd.metadata.checking_disabled = true;
        assert_eq!(cache_ttl(&cd, &cache_positive(&request, 30)), None);
        let mut do_request = request.clone();
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        do_request.set_edns(edns);
        assert_eq!(cache_ttl(&do_request, &cache_positive(&request, 30)), None);
    }

    #[test]
    fn validated_cache_hit_preserves_ad() {
        let now = Instant::now();
        let request = cache_request("secure.example.net.", RecordType::A, 2);
        let mut response = cache_positive(&request, 30);
        response.metadata.authentic_data = true;
        let key = cache_key_for_mode(&request, 0, true).unwrap();
        let mut cache = ResponseCache::default();
        cache.insert(key.clone(), &request, &response, now);
        assert!(
            cache
                .get(&key, &request, now)
                .unwrap()
                .metadata
                .authentic_data
        );
    }

    #[test]
    fn dnssec_record_stripping_keeps_explicitly_queried_type() {
        for queried in [
            RecordType::RRSIG,
            RecordType::NSEC,
            RecordType::NSEC3,
            RecordType::DNSKEY,
            RecordType::DS,
        ] {
            assert!(!is_dnssec_only(queried, Some(queried)));
            assert!(is_dnssec_only(queried, Some(RecordType::A)));
        }
    }

    #[test]
    fn cd_is_echoed_and_validation_mode_cache_is_allowed_without_do_cd() {
        let now = Instant::now();
        let request = cache_request("secure.example.net.", RecordType::A, 7);
        let response = cache_positive(&request, 30);
        let key = cache_key_for_mode(&request, 0, true).unwrap();
        let mut cache = ResponseCache::default();
        cache.insert(key.clone(), &request, &response, now);
        assert!(cache.get(&key, &request, now).is_some());

        let mut cd = request.clone();
        cd.metadata.checking_disabled = true;
        let mut echoed = cache_positive(&cd, 30);
        echoed.metadata.checking_disabled = cd.metadata.checking_disabled;
        assert!(echoed.metadata.checking_disabled);
        assert!(
            cd.metadata.checking_disabled,
            "CD remains set on the client request"
        );
    }

    #[test]
    fn secure_negative_proofs_and_insecure_delegations_map_correctly() {
        let absent = Name::from_ascii("absent.example.net.").unwrap();
        let mut nx = Message::response(1, OpCode::Query);
        nx.metadata.response_code = ResponseCode::NXDomain;
        nx.add_query(Query::query(absent.clone(), RecordType::A));
        let mut soa = Record::from_rdata(
            Name::from_ascii("example.net.").unwrap(),
            60,
            RData::SOA(SOA::new(
                Name::from_ascii("ns.example.net.").unwrap(),
                Name::from_ascii("hostmaster.example.net.").unwrap(),
                1,
                60,
                60,
                600,
                30,
            )),
        );
        soa.proof = Proof::Secure;
        nx.add_authority(soa);
        let mut nsec = Record::from_rdata(
            Name::from_ascii("example.net.").unwrap(),
            60,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                Name::from_ascii("z.example.net.").unwrap(),
                [RecordType::SOA, RecordType::NS],
            ))),
        );
        nsec.proof = Proof::Secure;
        nx.add_authority(nsec);
        assert_eq!(
            validation_proof_status(&nx, Some(RecordType::A)),
            ValidationProofStatus::Secure
        );

        let mut nodata = Message::response(2, OpCode::Query);
        nodata.add_query(Query::query(absent, RecordType::AAAA));
        let mut nodata_soa = nx.authorities[0].clone();
        nodata_soa.proof = Proof::Secure;
        nodata.add_authority(nodata_soa);
        let mut nodata_nsec = nx.authorities[1].clone();
        nodata_nsec.proof = Proof::Secure;
        nodata.add_authority(nodata_nsec);
        assert_eq!(
            validation_proof_status(&nodata, Some(RecordType::AAAA)),
            ValidationProofStatus::Secure
        );

        let mut insecure = Message::response(3, OpCode::Query);
        insecure.metadata.response_code = ResponseCode::NXDomain;
        insecure.add_query(Query::query(
            Name::from_ascii("absent.unsigned.example.net.").unwrap(),
            RecordType::A,
        ));
        let mut unsigned_soa = nx.authorities[0].clone();
        unsigned_soa.proof = Proof::Insecure;
        insecure.add_authority(unsigned_soa);
        assert_eq!(
            validation_proof_status(&insecure, Some(RecordType::A)),
            ValidationProofStatus::Insecure
        );
    }

    #[test]
    fn explicit_dnssec_rr_queries_use_the_answer_rrset_proof() {
        for record_type in [
            RecordType::DNSKEY,
            RecordType::DS,
            RecordType::NSEC,
            RecordType::NSEC3,
        ] {
            let mut answer = Message::response(9, OpCode::Query);
            answer.add_query(Query::query(
                Name::from_ascii("example.net.").unwrap(),
                record_type,
            ));
            let data = match record_type {
                RecordType::DNSKEY => RData::DNSSEC(DNSSECRData::DNSKEY(
                    hickory_proto::dnssec::rdata::DNSKEY::new(
                        false,
                        false,
                        false,
                        hickory_proto::dnssec::PublicKeyBuf::new(
                            vec![],
                            hickory_proto::dnssec::Algorithm::RSASHA256,
                        ),
                    ),
                )),
                RecordType::DS => {
                    RData::DNSSEC(DNSSECRData::DS(hickory_proto::dnssec::rdata::DS::new(
                        0,
                        hickory_proto::dnssec::Algorithm::RSASHA256,
                        hickory_proto::dnssec::DigestType::SHA256,
                        vec![],
                    )))
                }
                RecordType::NSEC => RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                    Name::from_ascii("z.example.net.").unwrap(),
                    [RecordType::SOA],
                ))),
                RecordType::NSEC3 => RData::DNSSEC(DNSSECRData::NSEC3(
                    hickory_proto::dnssec::rdata::NSEC3::try_new(
                        hickory_proto::dnssec::Nsec3HashAlgorithm::SHA1,
                        false,
                        0,
                        vec![],
                        vec![],
                        [RecordType::SOA],
                    )
                    .unwrap(),
                )),
                _ => unreachable!(),
            };
            let mut record =
                Record::from_rdata(Name::from_ascii("example.net.").unwrap(), 30, data);
            record.proof = Proof::Secure;
            answer.add_answer(record);
            assert_eq!(
                validation_proof_status(&answer, Some(record_type)),
                ValidationProofStatus::Secure,
                "{record_type:?}"
            );
        }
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

    mod dnssec_chain_tests {
        use super::*;
        use crate::ForwardingRule;
        use futures_util::{Stream, future, stream};
        use hickory_net::{
            NetError,
            dnssec::DnssecDnsHandle,
            runtime::TokioRuntimeProvider,
            xfer::{DnsHandle, FirstAnswer},
        };
        use hickory_proto::{
            dnssec::{
                DnssecSigner, SigningKey, TrustAnchors,
                crypto::Ed25519SigningKey,
                rdata::{DNSKEY, DNSSECRData, NSEC3, RRSIG},
            },
            op::{DnsRequest, DnsRequestOptions, DnsResponse, Message, Query},
            rr::{
                DNSClass, LowerName, Name, RData, Record, RecordSet, RecordType,
                rdata::{A, NS},
            },
        };
        use rustls_pki_types::PrivatePkcs8KeyDer;
        use std::{collections::HashMap, pin::Pin, sync::Arc, time::Duration};
        use time::OffsetDateTime;

        const TTL: u32 = 3600;

        #[derive(Clone)]
        struct MockHandle {
            responses: Arc<HashMap<(LowerName, RecordType), Message>>,
        }

        impl DnsHandle for MockHandle {
            type Response = Pin<Box<dyn Stream<Item = Result<DnsResponse, NetError>> + Send>>;
            type Runtime = TokioRuntimeProvider;

            fn send(&self, request: DnsRequest) -> Self::Response {
                let query = request.queries[0].clone();
                let key = (LowerName::from(&query.name), query.query_type);
                let Some(response) = self.responses.get(&key) else {
                    return Box::pin(stream::once(future::err(NetError::from(format!(
                        "no deterministic DNSSEC fixture for {query}"
                    )))));
                };
                let mut response = response.clone();
                response.metadata.id = request.metadata.id;
                response.add_query(query);
                Box::pin(stream::once(future::ok(
                    DnsResponse::from_message(response.into_response()).unwrap(),
                )))
            }
        }

        #[derive(Clone)]
        struct DelayedMockHandle {
            responses: Arc<HashMap<(LowerName, RecordType), Message>>,
            observed: Arc<Mutex<Vec<RecordType>>>,
            delay: Duration,
        }

        impl DnsHandle for DelayedMockHandle {
            type Response = Pin<Box<dyn Stream<Item = Result<DnsResponse, NetError>> + Send>>;
            type Runtime = TokioRuntimeProvider;

            fn send(&self, request: DnsRequest) -> Self::Response {
                let responses = Arc::clone(&self.responses);
                let observed = Arc::clone(&self.observed);
                let delay = self.delay;
                Box::pin(stream::once(async move {
                    let query = request.queries[0].clone();
                    observed.lock().unwrap().push(query.query_type);
                    if query.query_type == RecordType::DNSKEY {
                        tokio::time::sleep(delay).await;
                    }
                    let key = (LowerName::from(&query.name), query.query_type);
                    let Some(response) = responses.get(&key) else {
                        return Err(NetError::from(format!(
                            "no deterministic DNSSEC fixture for {query}"
                        )));
                    };
                    let mut response = response.clone();
                    response.metadata.id = request.metadata.id;
                    response.add_query(query);
                    DnsResponse::from_message(response.into_response()).map_err(NetError::from)
                }))
            }
        }

        struct Fixture {
            signer: DnssecSigner,
            responses: HashMap<(LowerName, RecordType), Message>,
        }

        struct MockUpstream {
            address: SocketAddr,
            observed: Arc<Mutex<Vec<(RecordType, bool)>>>,
            tasks: Vec<tokio::task::JoinHandle<()>>,
        }

        struct BlackholeUpstream {
            address: SocketAddr,
            observed: Arc<Mutex<Vec<RecordType>>>,
            task: tokio::task::JoinHandle<()>,
        }

        impl BlackholeUpstream {
            async fn bind() -> Self {
                let socket = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                    .await
                    .unwrap();
                let address = socket.local_addr().unwrap();
                let observed = Arc::new(Mutex::new(Vec::new()));
                let task_observed = Arc::clone(&observed);
                let task = tokio::spawn(async move {
                    let mut buffer = [0_u8; MAX_DATAGRAM];
                    loop {
                        let Ok((length, _)) = socket.recv_from(&mut buffer).await else {
                            return;
                        };
                        if let Ok(request) = Message::from_vec(&buffer[..length])
                            && let Some(query) = request.queries.first()
                            && let Ok(mut observed) = task_observed.lock()
                        {
                            observed.push(query.query_type());
                        }
                    }
                });
                Self {
                    address,
                    observed,
                    task,
                }
            }
        }

        impl Drop for BlackholeUpstream {
            fn drop(&mut self) {
                self.task.abort();
            }
        }

        impl MockUpstream {
            async fn bind(
                ip: IpAddr,
                responses: Arc<HashMap<(LowerName, RecordType), Message>>,
                spoof_ad: bool,
            ) -> Self {
                let tcp = TcpListener::bind(SocketAddr::new(ip, 0)).await.unwrap();
                let address = tcp.local_addr().unwrap();
                let udp = UdpSocket::bind(address).await.unwrap();
                let observed = Arc::new(Mutex::new(Vec::new()));

                let udp_responses = Arc::clone(&responses);
                let udp_observed = Arc::clone(&observed);
                let udp_task = tokio::spawn(async move {
                    let mut buffer = [0_u8; MAX_DATAGRAM];
                    loop {
                        let Ok((length, peer)) = udp.recv_from(&mut buffer).await else {
                            return;
                        };
                        if let Some(answer) = fixture_reply(
                            &buffer[..length],
                            &udp_responses,
                            &udp_observed,
                            spoof_ad,
                        ) {
                            let _ = udp.send_to(&answer, peer).await;
                        }
                    }
                });

                let tcp_responses = Arc::clone(&responses);
                let tcp_observed = Arc::clone(&observed);
                let tcp_task = tokio::spawn(async move {
                    loop {
                        let Ok((mut stream, _)) = tcp.accept().await else {
                            return;
                        };
                        let mut length = [0_u8; 2];
                        if stream.read_exact(&mut length).await.is_err() {
                            continue;
                        }
                        let length = usize::from(u16::from_be_bytes(length));
                        if !(12..=MAX_TCP_MESSAGE).contains(&length) {
                            continue;
                        }
                        let mut request = vec![0_u8; length];
                        if stream.read_exact(&mut request).await.is_err() {
                            continue;
                        }
                        let Some(answer) =
                            fixture_reply(&request, &tcp_responses, &tcp_observed, spoof_ad)
                        else {
                            continue;
                        };
                        let Ok(length) = u16::try_from(answer.len()) else {
                            continue;
                        };
                        if stream.write_all(&length.to_be_bytes()).await.is_err()
                            || stream.write_all(&answer).await.is_err()
                        {
                            continue;
                        }
                    }
                });

                Self {
                    address,
                    observed,
                    tasks: vec![udp_task, tcp_task],
                }
            }
        }

        async fn local_routed_ipv4() -> IpAddr {
            let probe = UdpSocket::bind("0.0.0.0:0").await.unwrap();
            probe
                .connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 53))
                .await
                .unwrap();
            probe.local_addr().unwrap().ip()
        }

        impl Drop for MockUpstream {
            fn drop(&mut self) {
                for task in &self.tasks {
                    task.abort();
                }
            }
        }

        fn fixture_reply(
            bytes: &[u8],
            responses: &HashMap<(LowerName, RecordType), Message>,
            observed: &Mutex<Vec<(RecordType, bool)>>,
            spoof_ad: bool,
        ) -> Option<Vec<u8>> {
            let request = Message::from_vec(bytes).ok()?;
            let query = request.queries.first()?.clone();
            observed.lock().ok()?.push((
                query.query_type(),
                request
                    .edns
                    .as_ref()
                    .is_some_and(|edns| edns.flags().dnssec_ok),
            ));
            let key = (LowerName::from(&query.name), query.query_type());
            let mut response = responses.get(&key)?.clone();
            response.metadata.id = request.metadata.id;
            response.metadata.authentic_data = spoof_ad;
            response.add_query(query);
            response.to_vec().ok()
        }

        impl Fixture {
            fn new() -> Self {
                Self::with_answer_inception(OffsetDateTime::now_utc() - Duration::from_secs(3600))
            }

            fn nsec3_stress_zone(zone: Name) -> Self {
                let signer = signer_for_zone(zone.clone());
                let key_response = response(
                    &zone,
                    RecordType::DNSKEY,
                    sign_at(
                        [Record::from_rdata(
                            zone.clone(),
                            TTL,
                            RData::DNSSEC(DNSSECRData::DNSKEY(signer.to_dnskey())),
                        )],
                        &signer,
                        OffsetDateTime::now_utc() - Duration::from_secs(3600),
                    ),
                );
                Self {
                    signer,
                    responses: HashMap::from([(
                        (LowerName::from(zone), RecordType::DNSKEY),
                        key_response,
                    )]),
                }
            }

            fn expired() -> Self {
                Self::with_answer_inception(
                    OffsetDateTime::from_unix_timestamp(1_600_000_000).unwrap(),
                )
            }

            fn with_answer_inception(answer_inception: OffsetDateTime) -> Self {
                let signer = signer_for_zone(Name::root());
                let key_response = response(
                    &Name::root(),
                    RecordType::DNSKEY,
                    sign_at(
                        [Record::from_rdata(
                            Name::root(),
                            TTL,
                            RData::DNSSEC(DNSSECRData::DNSKEY(signer.to_dnskey())),
                        )],
                        &signer,
                        OffsetDateTime::now_utc() - Duration::from_secs(3600),
                    ),
                );
                let answer_name = Name::from_ascii("www.example.net.").unwrap();
                let answer = response(
                    &answer_name,
                    RecordType::A,
                    sign_at(
                        [Record::from_rdata(
                            answer_name.clone(),
                            TTL,
                            RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 41))),
                        )],
                        &signer,
                        answer_inception,
                    ),
                );
                let absent_name = Name::from_ascii("absent.").unwrap();
                let mut nxdomain = Message::response(0, OpCode::Query);
                nxdomain.metadata.response_code = ResponseCode::NXDomain;
                nxdomain.add_authorities(sign([soa_record()], &signer));
                nxdomain.add_authorities(sign(
                    [nsec_record(
                        Name::root(),
                        Name::from_ascii("a.").unwrap(),
                        [RecordType::SOA, RecordType::NS, RecordType::NSEC],
                    )],
                    &signer,
                ));
                nxdomain.add_authorities(sign(
                    [nsec_record(
                        Name::from_ascii("a.").unwrap(),
                        Name::from_ascii("z.").unwrap(),
                        [RecordType::NS, RecordType::NSEC],
                    )],
                    &signer,
                ));
                let mut nodata = Message::response(0, OpCode::Query);
                nodata.metadata.response_code = ResponseCode::NoError;
                nodata.add_authorities(sign([soa_record()], &signer));
                nodata.add_authorities(sign(
                    [nsec_record(
                        answer_name.clone(),
                        Name::from_ascii("z.").unwrap(),
                        [RecordType::A, RecordType::NSEC],
                    )],
                    &signer,
                ));
                Self {
                    signer,
                    responses: HashMap::from([
                        (
                            (LowerName::from(Name::root()), RecordType::DNSKEY),
                            key_response,
                        ),
                        (
                            (LowerName::from(answer_name.clone()), RecordType::A),
                            answer,
                        ),
                        ((LowerName::from(absent_name), RecordType::A), nxdomain),
                        ((LowerName::from(answer_name), RecordType::AAAA), nodata),
                    ]),
                }
            }

            fn handle(&self) -> DnssecDnsHandle<MockHandle> {
                let trust_anchor = self.trust_anchor();
                DnssecDnsHandle::with_trust_anchor(
                    MockHandle {
                        responses: Arc::new(self.responses.clone()),
                    },
                    trust_anchor,
                )
            }

            fn trust_anchor(&self) -> Arc<TrustAnchors> {
                let mut anchors = TrustAnchors::empty();
                anchors.insert(&self.signer.key().to_public_key().unwrap());
                Arc::new(anchors)
            }

            fn corrupt_answer(&mut self) {
                let key = (
                    LowerName::from(Name::from_ascii("www.example.net.").unwrap()),
                    RecordType::A,
                );
                let answer = self.responses.get_mut(&key).unwrap();
                answer.answers[0] = Record::from_rdata(
                    Name::from_ascii("www.example.net.").unwrap(),
                    TTL,
                    RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 99))),
                );
            }

            fn remove_root_dnskey(&mut self) {
                self.responses
                    .remove(&(LowerName::from(Name::root()), RecordType::DNSKEY));
            }

            fn add_nxdomain_with_nsec3_iterations(&mut self, iterations: u16) {
                self.add_nxdomain_with_nsec3_iterations_in_zone(iterations, Name::root());
            }

            fn add_nxdomain_with_nsec3_iterations_in_zone(&mut self, iterations: u16, zone: Name) {
                let queried = if zone == Name::root() {
                    Name::from_ascii("missing.example.net.").unwrap()
                } else {
                    Name::from_ascii("missing.")
                        .unwrap()
                        .append_name(&zone)
                        .unwrap()
                };
                let owner = Name::from_ascii("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.")
                    .unwrap()
                    .append_name(&zone)
                    .unwrap();
                let proof = Record::from_rdata(
                    owner,
                    TTL,
                    RData::DNSSEC(DNSSECRData::NSEC3(
                        NSEC3::try_new(
                            hickory_proto::dnssec::Nsec3HashAlgorithm::SHA1,
                            false,
                            iterations,
                            vec![],
                            vec![0; 20],
                            [RecordType::NSEC3],
                        )
                        .unwrap(),
                    )),
                );
                let mut negative = Message::response(0, OpCode::Query);
                negative.metadata.response_code = ResponseCode::NXDomain;
                negative.add_authorities(sign([soa_record_at(zone)], &self.signer));
                negative.add_authorities(sign([proof], &self.signer));
                self.responses
                    .insert((LowerName::from(queried), RecordType::A), negative);
            }

            fn add_insecure_child(&mut self) {
                let child = Name::from_ascii("child.").unwrap();
                let host = Name::from_ascii("www.child.").unwrap();
                let ns_response = response(
                    &child,
                    RecordType::NS,
                    [Record::from_rdata(
                        child.clone(),
                        TTL,
                        RData::NS(NS(Name::from_ascii("ns.").unwrap())),
                    )],
                );
                let host_ns = response(&host, RecordType::NS, []);
                let unsigned_answer = response(
                    &host,
                    RecordType::A,
                    [Record::from_rdata(
                        host.clone(),
                        TTL,
                        RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 81))),
                    )],
                );
                let mut ds_absence = Message::response(0, OpCode::Query);
                ds_absence.metadata.response_code = ResponseCode::NoError;
                ds_absence.add_authorities(sign([soa_record()], &self.signer));
                ds_absence.add_authorities(sign(
                    [nsec_record(
                        child.clone(),
                        Name::from_ascii("z.").unwrap(),
                        [RecordType::NS, RecordType::NSEC],
                    )],
                    &self.signer,
                ));
                self.responses.insert(
                    (LowerName::from(child.clone()), RecordType::NS),
                    ns_response,
                );
                self.responses
                    .insert((LowerName::from(host.clone()), RecordType::NS), host_ns);
                self.responses.insert(
                    (LowerName::from(host.clone()), RecordType::A),
                    unsigned_answer,
                );
                self.responses
                    .insert((LowerName::from(child), RecordType::DS), ds_absence);
            }
        }

        fn signer_for_zone(zone: Name) -> DnssecSigner {
            // RFC 8410 PKCS#8 test key for a fixed Ed25519 seed.
            let pkcs8 = [
                0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
                0x04, 0x20, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
                0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
                0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x81, 0x21, 0x00, 0x21, 0x52, 0xf8, 0xd1, 0x9b,
                0x79, 0x1d, 0x24, 0x45, 0x32, 0x42, 0xe1, 0x5f, 0x2e, 0xab, 0x6c, 0xb7, 0xcf, 0xfa,
                0x7b, 0x6a, 0x5e, 0xd3, 0x00, 0x97, 0x96, 0x0e, 0x06, 0x98, 0x81, 0xdb, 0x12,
            ];
            let pkcs8 = PrivatePkcs8KeyDer::from(pkcs8.to_vec());
            let private = Ed25519SigningKey::from_pkcs8(&pkcs8).unwrap();
            let public = private.to_public_key().unwrap();
            DnssecSigner::new(
                DNSKEY::from_key(&public),
                Box::new(private),
                zone,
                Duration::from_secs(86_400),
            )
        }

        fn response(
            _name: &Name,
            _kind: RecordType,
            records: impl IntoIterator<Item = Record>,
        ) -> Message {
            let mut message = Message::response(0, OpCode::Query);
            message.add_answers(records);
            message
        }

        fn forwarding_registry(upstream: SocketAddr) -> RwLock<Registry> {
            let mut registry = Registry::new();
            registry
                .add_network(
                    "red",
                    Fqdn::parse("svc.internal.").unwrap(),
                    ForwardingPolicy::Rules(vec![ForwardingRule {
                        zone: Fqdn::parse("example.net.").unwrap(),
                        upstreams: vec![upstream],
                        validate_dnssec: true,
                    }]),
                )
                .unwrap();
            RwLock::new(registry)
        }

        fn soa_record() -> Record {
            soa_record_at(Name::root())
        }

        fn soa_record_at(owner: Name) -> Record {
            Record::from_rdata(
                owner,
                TTL,
                RData::SOA(SOA::new(
                    Name::from_ascii("ns.").unwrap(),
                    Name::from_ascii("hostmaster.").unwrap(),
                    1,
                    3600,
                    3600,
                    3600,
                    TTL,
                )),
            )
        }

        fn nsec_record(
            owner: Name,
            next: Name,
            types: impl IntoIterator<Item = RecordType>,
        ) -> Record {
            Record::from_rdata(
                owner,
                TTL,
                RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(next, types))),
            )
        }

        fn sign_at(
            records: impl IntoIterator<Item = Record>,
            signer: &DnssecSigner,
            inception: OffsetDateTime,
        ) -> Vec<Record> {
            let mut records = records.into_iter().collect::<Vec<_>>();
            let first = records.first().expect("fixture RRset has a record");
            let mut rrset = RecordSet::with_ttl(first.name.clone(), first.record_type(), TTL);
            for record in &records {
                rrset.insert(record.clone(), 0);
            }
            let rrsig = RRSIG::from_rrset(&rrset, DNSClass::IN, inception, signer).unwrap();
            records.push(Record::from_rdata(
                first.name.clone(),
                TTL,
                RData::DNSSEC(DNSSECRData::RRSIG(rrsig)),
            ));
            records
        }

        fn sign(records: impl IntoIterator<Item = Record>, signer: &DnssecSigner) -> Vec<Record> {
            sign_at(
                records,
                signer,
                OffsetDateTime::now_utc() - Duration::from_secs(3600),
            )
        }

        #[tokio::test]
        async fn validates_signed_positive_response_against_test_anchor() {
            let handle = Fixture::new().handle();
            let response = handle
                .lookup(
                    Query::query(Name::from_ascii("www.example.net.").unwrap(), RecordType::A),
                    DnsRequestOptions::default(),
                )
                .first_answer()
                .await
                .unwrap();
            assert_eq!(response.answers.len(), 2);
            assert_eq!(
                response
                    .answers
                    .iter()
                    .filter(|record| record.record_type() == RecordType::A)
                    .count(),
                1
            );
            assert!(
                response
                    .answers
                    .iter()
                    .filter(|record| record.record_type() == RecordType::A)
                    .all(|record| record.proof == Proof::Secure),
                "A RRset must be locally proven secure: {:?}",
                response.answers
            );
        }

        #[tokio::test]
        async fn rejects_a_signed_rrset_mutated_after_signing() {
            let mut fixture = Fixture::new();
            let key = (
                LowerName::from(Name::from_ascii("www.example.net.").unwrap()),
                RecordType::A,
            );
            let answer = fixture.responses.get_mut(&key).unwrap();
            answer.answers[0] = Record::from_rdata(
                Name::from_ascii("www.example.net.").unwrap(),
                TTL,
                RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 99))),
            );
            let handle = fixture.handle();
            let result = handle
                .lookup(
                    Query::query(Name::from_ascii("www.example.net.").unwrap(), RecordType::A),
                    DnsRequestOptions::default(),
                )
                .first_answer()
                .await;
            let response = result.expect("validator returns proof status for a bogus RRset");
            let message = response.into_message();
            assert!(message.answers.iter().any(|record| {
                record.record_type() == RecordType::A && record.proof == Proof::Bogus
            }));
            assert_eq!(
                validation_proof_status(&message, Some(RecordType::A)),
                ValidationProofStatus::BogusOrIndeterminate
            );
        }

        #[tokio::test]
        async fn rejects_an_expired_rrsig() {
            let handle = Fixture::expired().handle();
            let response = handle
                .lookup(
                    Query::query(Name::from_ascii("www.example.net.").unwrap(), RecordType::A),
                    DnsRequestOptions::default(),
                )
                .first_answer()
                .await
                .unwrap();
            let message = response.into_message();
            assert!(message.answers.iter().any(|record| {
                record.record_type() == RecordType::A && record.proof == Proof::Bogus
            }));
            assert_eq!(
                validation_proof_status(&message, Some(RecordType::A)),
                ValidationProofStatus::BogusOrIndeterminate
            );
        }

        #[tokio::test]
        async fn validates_signed_nxdomain_and_nodata_proofs() {
            let fixture = Fixture::new();
            let handle = fixture.handle();
            for (name, kind, expected_code) in [
                ("absent.", RecordType::A, ResponseCode::NXDomain),
                ("www.example.net.", RecordType::AAAA, ResponseCode::NoError),
            ] {
                let response = handle
                    .lookup(
                        Query::query(Name::from_ascii(name).unwrap(), kind),
                        DnsRequestOptions::default(),
                    )
                    .first_answer()
                    .await
                    .unwrap();
                assert_eq!(response.response_code, expected_code);
                assert!(
                    response
                        .authorities
                        .iter()
                        .any(|record| record.record_type() == RecordType::NSEC
                            && record.proof == Proof::Secure)
                );
                assert_eq!(
                    validation_proof_status(&response.clone().into_message(), Some(kind)),
                    ValidationProofStatus::Secure
                );
            }

            for (name, kind, expected_code) in [
                ("absent.", RecordType::A, ResponseCode::NXDomain),
                ("www.example.net.", RecordType::AAAA, ResponseCode::NoError),
            ] {
                let request = Message::from_vec(&query(name, kind)).unwrap();
                let response = validate_with_handle(&request, fixture.handle())
                    .await
                    .expect("secure denial proof remains available to the adapter");
                assert_eq!(response.metadata.response_code, expected_code);
                assert!(response.metadata.authentic_data);
            }
        }

        #[tokio::test]
        async fn accepts_a_proven_insecure_delegation_without_ad() {
            let mut fixture = Fixture::new();
            fixture.add_insecure_child();
            let response = fixture
                .handle()
                .lookup(
                    Query::query(Name::from_ascii("www.child.").unwrap(), RecordType::A),
                    DnsRequestOptions::default(),
                )
                .first_answer()
                .await
                .unwrap();
            let insecure_answer = response
                .answers
                .iter()
                .find(|record| record.record_type() == RecordType::A)
                .expect("insecure A answer is present");
            assert_eq!(insecure_answer.proof, Proof::Insecure);
            assert_eq!(
                validation_proof_status(&response.clone().into_message(), Some(RecordType::A)),
                ValidationProofStatus::Insecure
            );
        }

        #[tokio::test]
        async fn nsec3_iteration_limits_fail_closed_above_hard_bound() {
            for (iterations, expected_code) in [
                (VALIDATION_NSEC3_SOFT_LIMIT + 1, ResponseCode::NXDomain),
                (VALIDATION_NSEC3_HARD_LIMIT + 1, ResponseCode::ServFail),
            ] {
                let mut fixture = Fixture::new();
                fixture.add_nxdomain_with_nsec3_iterations(iterations);
                let validator = DnssecDnsHandle::with_trust_anchor(
                    MockHandle {
                        responses: Arc::new(fixture.responses.clone()),
                    },
                    fixture.trust_anchor(),
                )
                .nsec3_iteration_limits(
                    Some(VALIDATION_NSEC3_SOFT_LIMIT),
                    Some(VALIDATION_NSEC3_HARD_LIMIT),
                );
                let request =
                    Message::from_vec(&query("missing.example.net.", RecordType::A)).unwrap();
                let response = validate_with_handle(&request, validator)
                    .await
                    .expect("fixture returns a DNS response");
                assert_eq!(response.metadata.response_code, expected_code);
                assert!(!response.metadata.authentic_data);
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn nsec3_near_limit_validation_remains_bounded_under_sustained_load() {
            const WORKERS: usize = 8;
            const QUERIES_PER_WORKER: usize = 32;

            let zone = Name::from_ascii("example.net.").unwrap();
            let mut fixture = Fixture::nsec3_stress_zone(zone.clone());
            fixture.add_nxdomain_with_nsec3_iterations_in_zone(VALIDATION_NSEC3_SOFT_LIMIT, zone);
            let responses = Arc::new(fixture.responses.clone());
            let trust_anchor = fixture.trust_anchor();
            let request =
                Arc::new(Message::from_vec(&query("missing.example.net.", RecordType::A)).unwrap());
            let started = Instant::now();
            let tasks = (0..WORKERS).map(|_| {
                let responses = Arc::clone(&responses);
                let trust_anchor = Arc::clone(&trust_anchor);
                let request = Arc::clone(&request);
                tokio::spawn(async move {
                    for _ in 0..QUERIES_PER_WORKER {
                        let validator = DnssecDnsHandle::with_trust_anchor(
                            MockHandle {
                                responses: Arc::clone(&responses),
                            },
                            Arc::clone(&trust_anchor),
                        )
                        .nsec3_iteration_limits(
                            Some(VALIDATION_NSEC3_SOFT_LIMIT),
                            Some(VALIDATION_NSEC3_HARD_LIMIT),
                        )
                        .validation_cache_size(0);
                        let response = validate_with_handle(&request, validator)
                            .await
                            .expect("signed NSEC3 fixture responds");
                        assert!(matches!(
                            response.metadata.response_code,
                            ResponseCode::NXDomain | ResponseCode::ServFail
                        ));
                        assert!(!response.metadata.authentic_data);
                    }
                })
            });
            timeout(
                Duration::from_secs(10),
                futures_util::future::join_all(tasks),
            )
            .await
            .expect("near-limit DNSSEC work remains within the stress-test budget")
            .into_iter()
            .for_each(|task| task.expect("stress worker completes"));

            assert_eq!(WORKERS * QUERIES_PER_WORKER, 256);
            assert!(started.elapsed() < Duration::from_secs(10));
        }

        #[tokio::test]
        async fn validation_deadline_cancels_a_slow_dnssec_chain_request() {
            let fixture = Fixture::new();
            let observed = Arc::new(Mutex::new(Vec::new()));
            let validator = DnssecDnsHandle::with_trust_anchor(
                DelayedMockHandle {
                    responses: Arc::new(fixture.responses.clone()),
                    observed: Arc::clone(&observed),
                    delay: Duration::from_secs(1),
                },
                fixture.trust_anchor(),
            )
            .nsec3_iteration_limits(
                Some(VALIDATION_NSEC3_SOFT_LIMIT),
                Some(VALIDATION_NSEC3_HARD_LIMIT),
            );
            let request = Message::from_vec(&query("www.example.net.", RecordType::A)).unwrap();
            let started = Instant::now();
            let response = validate_with_deadline(
                Duration::from_millis(10),
                validate_with_handle(&request, validator),
            )
            .await;

            assert!(response.is_none());
            assert!(started.elapsed() < Duration::from_millis(250));
            assert!(observed.lock().unwrap().contains(&RecordType::DNSKEY));
        }

        #[tokio::test]
        async fn configured_forwarding_adapter_validates_chain_over_v4_v6_udp_and_tcp() {
            for (ip, transport) in [
                (IpAddr::V4(Ipv4Addr::LOCALHOST), UpstreamTransport::Udp),
                (IpAddr::V6(Ipv6Addr::LOCALHOST), UpstreamTransport::Udp),
                (IpAddr::V4(Ipv4Addr::LOCALHOST), UpstreamTransport::Tcp),
                (IpAddr::V6(Ipv6Addr::LOCALHOST), UpstreamTransport::Tcp),
            ] {
                let fixture = Fixture::new();
                let responses = Arc::new(fixture.responses.clone());
                let anchor = fixture.trust_anchor();
                let upstream = MockUpstream::bind(ip, responses, true).await;
                let handle = ForwardingHandle {
                    upstreams: Arc::new(vec![upstream.address]),
                    transport,
                };
                let validator = DnssecDnsHandle::with_trust_anchor(handle, anchor)
                    .nsec3_iteration_limits(
                        Some(VALIDATION_NSEC3_SOFT_LIMIT),
                        Some(VALIDATION_NSEC3_HARD_LIMIT),
                    )
                    .validation_cache_size(VALIDATION_CACHE_SIZE);

                for client_do in [false, true] {
                    let mut request =
                        Message::from_vec(&query("www.example.net.", RecordType::A)).unwrap();
                    if client_do {
                        let mut edns = Edns::new();
                        edns.set_dnssec_ok(true);
                        request.set_edns(edns);
                    }
                    let response = validate_with_handle(&request, validator.clone())
                        .await
                        .expect("local upstream answers the signed query and chain fetch");
                    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
                    assert!(response.metadata.authentic_data);
                    assert!(response.answers.iter().any(|record| {
                        record.record_type() == RecordType::A && record.proof == Proof::Secure
                    }));
                    assert_eq!(
                        response
                            .answers
                            .iter()
                            .any(|record| record.record_type() == RecordType::RRSIG),
                        client_do
                    );
                }

                let queries = upstream.observed.lock().unwrap();
                assert!(
                    queries
                        .iter()
                        .any(|(kind, do_set)| { *kind == RecordType::DNSKEY && *do_set }),
                    "DNSKEY chain lookups must request DNSSEC records upstream"
                );
                assert!(queries.iter().all(|(_, do_set)| *do_set));
            }
        }

        #[tokio::test]
        async fn production_deadline_bounds_signed_chain_across_stalled_upstreams() {
            let fixture = Fixture::new();
            let blackholes = [
                BlackholeUpstream::bind().await,
                BlackholeUpstream::bind().await,
                BlackholeUpstream::bind().await,
            ];
            let answering = MockUpstream::bind(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Arc::new(fixture.responses.clone()),
                true,
            )
            .await;
            let upstreams = blackholes
                .iter()
                .map(|upstream| upstream.address)
                .chain(std::iter::once(answering.address))
                .collect();
            let validator = DnssecDnsHandle::with_trust_anchor(
                ForwardingHandle {
                    upstreams: Arc::new(upstreams),
                    transport: UpstreamTransport::Udp,
                },
                fixture.trust_anchor(),
            )
            .nsec3_iteration_limits(
                Some(VALIDATION_NSEC3_SOFT_LIMIT),
                Some(VALIDATION_NSEC3_HARD_LIMIT),
            );
            let request = Message::from_vec(&query("www.example.net.", RecordType::A)).unwrap();
            let started = Instant::now();
            let response = validate_with_deadline(
                VALIDATION_TIMEOUT,
                validate_with_handle(&request, validator),
            )
            .await;

            assert!(response.is_none(), "the stalled chain must fail closed");
            assert!(started.elapsed() >= Duration::from_secs(4));
            assert!(started.elapsed() < Duration::from_millis(5_500));
            assert!(
                answering
                    .observed
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|(kind, _)| *kind == RecordType::A),
                "the signed answer should arrive through the fourth upstream"
            );
            assert!(blackholes.iter().take(2).all(|upstream| {
                upstream
                    .observed
                    .lock()
                    .unwrap()
                    .contains(&RecordType::DNSKEY)
            }));
        }

        #[tokio::test]
        #[ignore = "requires outbound DNS access to 1.1.1.1:53"]
        async fn bundled_root_anchor_validates_example_com_through_production_adapter() {
            let request = Message::from_vec(&query("example.com.", RecordType::A)).unwrap();
            let response = validate_with_deadline(
                VALIDATION_TIMEOUT,
                validate_forwarded(
                    &request,
                    &["1.1.1.1:53".parse().unwrap()],
                    UpstreamTransport::Udp,
                ),
            )
            .await
            .expect("production adapter validates using the bundled root trust anchor");

            assert_eq!(response.metadata.response_code, ResponseCode::NoError);
            assert!(response.metadata.authentic_data);
            assert!(response.answers.iter().any(|record| {
                record.record_type() == RecordType::A && record.proof == Proof::Secure
            }));
        }

        #[tokio::test]
        async fn validated_mock_traffic_caches_secure_answers_per_registry_generation() {
            let fixture = Fixture::new();
            let upstream = MockUpstream::bind(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Arc::new(fixture.responses.clone()),
                true,
            )
            .await;
            let validator = DnssecDnsHandle::with_trust_anchor(
                ForwardingHandle {
                    upstreams: Arc::new(vec![upstream.address]),
                    transport: UpstreamTransport::Udp,
                },
                fixture.trust_anchor(),
            );
            let request = Message::from_vec(&query("www.example.net.", RecordType::A)).unwrap();
            let validated = validate_with_handle(&request, validator)
                .await
                .expect("mock upstream supplies the signed RRset and trust chain");
            assert!(validated.metadata.authentic_data);

            let now = Instant::now();
            let generation = 7;
            let key = cache_key_for_mode(&request, generation, true).unwrap();
            let mut cache = ResponseCache::default();
            cache.insert(key.clone(), &request, &validated, now);

            let mut repeated = request.clone();
            repeated.metadata.id = request.metadata.id.wrapping_add(1);
            let cached = cache
                .get(&key, &repeated, now)
                .expect("validated response is reusable for identical query and generation");
            assert_eq!(cached.metadata.id, repeated.metadata.id);
            assert!(cached.metadata.authentic_data);
            assert!(cached.answers.iter().any(|record| {
                record.record_type() == RecordType::A && record.proof == Proof::Secure
            }));

            let replacement_key = cache_key_for_mode(&repeated, generation + 1, true).unwrap();
            assert!(cache.get(&replacement_key, &repeated, now).is_none());
        }

        #[tokio::test]
        async fn configured_upstream_ad_spoof_does_not_hide_a_forged_signature() {
            let mut fixture = Fixture::new();
            fixture.corrupt_answer();
            let responses = Arc::new(fixture.responses.clone());
            let upstream =
                MockUpstream::bind(IpAddr::V4(Ipv4Addr::LOCALHOST), responses, true).await;
            let validator = DnssecDnsHandle::with_trust_anchor(
                ForwardingHandle {
                    upstreams: Arc::new(vec![upstream.address]),
                    transport: UpstreamTransport::Udp,
                },
                fixture.trust_anchor(),
            );
            let request = Message::from_vec(&query("www.example.net.", RecordType::A)).unwrap();
            let response = validate_with_handle(&request, validator)
                .await
                .expect("the validator returns a failure response for forged data");
            assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
            assert!(!response.metadata.authentic_data);
        }

        #[tokio::test]
        async fn cd_request_uses_raw_forwarder_and_echoes_cd_without_ad() {
            let fixture = Fixture::new();
            let upstream = MockUpstream::bind(
                local_routed_ipv4().await,
                Arc::new(fixture.responses.clone()),
                true,
            )
            .await;
            let registry = forwarding_registry(upstream.address);
            let cache = Mutex::new(ResponseCache::default());
            let generation = AtomicU64::new(0);
            let mut request = Message::from_vec(&query("www.example.net.", RecordType::A)).unwrap();
            request.metadata.checking_disabled = true;
            let response = build_response(
                &request,
                &registry,
                "red",
                UpstreamTransport::Udp,
                &cache,
                &generation,
            )
            .await;
            assert_eq!(response.metadata.response_code, ResponseCode::NoError);
            assert!(response.metadata.checking_disabled);
            assert!(!response.metadata.authentic_data);
            assert!(
                response
                    .answers
                    .iter()
                    .any(|record| record.record_type() == RecordType::A)
            );
            assert!(cache.lock().unwrap().entries.is_empty());
        }

        #[tokio::test]
        async fn missing_chain_data_fails_closed_and_is_not_cached() {
            let mut fixture = Fixture::new();
            fixture.remove_root_dnskey();
            let upstream = MockUpstream::bind(
                local_routed_ipv4().await,
                Arc::new(fixture.responses.clone()),
                false,
            )
            .await;
            let registry = forwarding_registry(upstream.address);
            let cache = Mutex::new(ResponseCache::default());
            let generation = AtomicU64::new(0);
            let request = Message::from_vec(&query("www.example.net.", RecordType::A)).unwrap();
            let response = build_response(
                &request,
                &registry,
                "red",
                UpstreamTransport::Udp,
                &cache,
                &generation,
            )
            .await;
            assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
            assert!(!response.metadata.authentic_data);
            assert!(cache.lock().unwrap().entries.is_empty());
        }
    }
}

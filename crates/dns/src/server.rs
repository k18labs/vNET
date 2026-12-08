//! UDP authoritative DNS adapter backed by a single network scope.

use crate::{DnsError, Fqdn, Registry};
use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{
        RData, Record, RecordType,
        rdata::{A, AAAA},
    },
};
use std::{
    io,
    net::SocketAddr,
    sync::{Arc, RwLock},
};
use thiserror::Error;
use tokio::{net::UdpSocket, task::JoinHandle};

const MAX_DATAGRAM: usize = 4096;
const DEFAULT_TTL: u32 = 30;

#[derive(Debug, Error)]
pub enum ServerError {
    #[error("failed to bind DNS socket: {0}")]
    Bind(#[source] io::Error),
    #[error("DNS registry lock was poisoned")]
    RegistryPoisoned,
    #[error(transparent)]
    Registry(#[from] DnsError),
}

/// A running UDP server. Dropping it stops the background task.
#[derive(Debug)]
pub struct AuthoritativeServer {
    local_addr: SocketAddr,
    task: JoinHandle<()>,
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
        let task = tokio::spawn(run(socket, registry, network));
        Ok(Self { local_addr, task })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn shutdown(mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }
}

impl Drop for AuthoritativeServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn run(socket: UdpSocket, registry: Arc<RwLock<Registry>>, network: String) {
    let mut buffer = [0_u8; MAX_DATAGRAM];
    loop {
        let Ok((length, peer)) = socket.recv_from(&mut buffer).await else {
            break;
        };
        // Hickory owns all packet decoding. Invalid input is ignored and cannot unwind the task.
        let Ok(request) = Message::from_vec(&buffer[..length]) else {
            continue;
        };
        let response = build_response(&request, &registry, &network);
        let Ok(bytes) = response.to_vec() else {
            continue;
        };
        let _ = socket.send_to(&bytes, peer).await;
    }
}

fn build_response(request: &Message, registry: &RwLock<Registry>, network: &str) -> Message {
    let mut response = Message::new();
    response
        .set_id(request.id())
        .set_message_type(MessageType::Response)
        .set_op_code(request.op_code())
        .set_authoritative(true)
        .set_recursion_desired(request.recursion_desired())
        .set_recursion_available(false);

    if request.message_type() != MessageType::Query
        || request.op_code() != OpCode::Query
        || request.queries().len() != 1
    {
        response.set_response_code(ResponseCode::FormErr);
        return response;
    }

    let query = request.queries()[0].clone();
    response.add_query(query.clone());
    let Ok(name) = Fqdn::parse(query.name().to_ascii()) else {
        response.set_response_code(ResponseCode::FormErr);
        return response;
    };
    let Ok(guard) = registry.read() else {
        response.set_response_code(ResponseCode::ServFail);
        return response;
    };
    let Ok(authoritative) = guard.is_authoritative(network, &name) else {
        response.set_response_code(ResponseCode::ServFail);
        return response;
    };
    if !authoritative {
        // The adapter never forwards and does not claim authority outside its private zone.
        response.set_authoritative(false);
        response.set_response_code(ResponseCode::Refused);
        return response;
    }
    let Ok(answers) = guard.resolve(network, &name) else {
        response.set_response_code(ResponseCode::ServFail);
        return response;
    };
    if answers.is_empty() {
        response.set_response_code(ResponseCode::NXDomain);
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
    response.set_response_code(ResponseCode::NoError);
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
        let mut message = Message::new();
        message
            .set_id(42)
            .set_message_type(MessageType::Query)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true)
            .add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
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

    #[tokio::test]
    async fn startup_query_scope_nxdomain_nodata_and_shutdown() {
        let server = AuthoritativeServer::bind("127.0.0.1:0".parse().unwrap(), registry(), "red")
            .await
            .unwrap();
        let a = exchange(&server, &query("api.svc.internal.", RecordType::A)).await;
        assert!(a.authoritative());
        assert_eq!(a.response_code(), ResponseCode::NoError);
        assert_eq!(a.answers().len(), 1);
        let aaaa = exchange(&server, &query("api.svc.internal.", RecordType::AAAA)).await;
        assert_eq!(aaaa.response_code(), ResponseCode::NoError);
        assert!(aaaa.answers().is_empty());
        let missing = exchange(&server, &query("missing.svc.internal.", RecordType::A)).await;
        assert_eq!(missing.response_code(), ResponseCode::NXDomain);
        let outside = exchange(&server, &query("example.com.", RecordType::A)).await;
        assert_eq!(outside.response_code(), ResponseCode::Refused);
        assert!(!outside.authoritative());
        server.shutdown().await;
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
        assert_eq!(answer.response_code(), ResponseCode::NoError);
        assert_eq!(answer.answers().len(), 1);
    }
}

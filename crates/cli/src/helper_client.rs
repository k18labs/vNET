use std::{fmt, path::PathBuf};

pub struct HelperClient {
    #[cfg(target_os = "linux")]
    socket: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelperClientError {
    Unavailable,
    Timeout,
    ConnectionFailed,
    MalformedResponse,
    InvalidResponse,
    UnexpectedReceipt,
    Service(vnet_helper_protocol::ProtocolError),
}

impl fmt::Display for HelperClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => write!(formatter, "local helper is unavailable"),
            Self::Timeout => write!(formatter, "local helper timed out"),
            Self::ConnectionFailed => write!(formatter, "failed to connect to local helper"),
            Self::MalformedResponse => {
                write!(formatter, "local helper returned a malformed response")
            }
            Self::InvalidResponse => {
                write!(formatter, "local helper returned an invalid acknowledgment")
            }
            Self::UnexpectedReceipt => write!(
                formatter,
                "local helper acknowledged an unexpected revision or status"
            ),
            Self::Service(error) => {
                write!(formatter, "local helper rejected the request: {error:?}")
            }
        }
    }
}

impl std::error::Error for HelperClientError {}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        io::{self, Read, Write},
        os::{fd::AsRawFd, unix::net::UnixStream},
        sync::atomic::{AtomicU64, Ordering},
        time::{Duration, Instant},
    };
    use vnet_helper_protocol::{
        MAX_FRAME, Operation, Receipt, ReconcileStatus, Request, Response, VERSION,
    };

    const CLIENT_TIMEOUT: Duration = Duration::from_secs(10 * 60);
    static REQUEST_SEQUENCE: AtomicU64 = AtomicU64::new(1);

    impl HelperClient {
        pub fn new(socket: PathBuf) -> Self {
            Self { socket }
        }

        pub fn reconcile(
            &self,
            network: &str,
            expected_revision: i64,
            expected_status: ReconcileStatus,
        ) -> Result<Receipt, HelperClientError> {
            self.reconcile_operation(
                Operation::ReconcileNetwork {
                    network: network.to_owned(),
                },
                expected_revision,
                expected_status,
            )
        }

        pub fn reconcile_overlay(
            &self,
            network: &str,
            expected_revision: i64,
        ) -> Result<Receipt, HelperClientError> {
            self.reconcile_operation(
                Operation::ReconcileOverlay {
                    network: network.to_owned(),
                },
                expected_revision,
                ReconcileStatus::Applied,
            )
        }

        fn reconcile_operation(
            &self,
            operation: Operation,
            expected_revision: i64,
            expected_status: ReconcileStatus,
        ) -> Result<Receipt, HelperClientError> {
            let mut stream = UnixStream::connect(&self.socket).map_err(map_connect_error)?;
            let request = Request {
                version: VERSION,
                request_id: format!(
                    "{}-{}",
                    std::process::id(),
                    REQUEST_SEQUENCE.fetch_add(1, Ordering::Relaxed)
                ),
                operation,
            };
            exchange(
                &mut stream,
                request,
                expected_revision,
                expected_status,
                CLIENT_TIMEOUT,
            )
        }
    }

    fn map_connect_error(error: io::Error) -> HelperClientError {
        match error.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                HelperClientError::Unavailable
            }
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => HelperClientError::Timeout,
            _ => HelperClientError::ConnectionFailed,
        }
    }

    fn exchange(
        stream: &mut UnixStream,
        request: Request,
        expected_revision: i64,
        expected_status: ReconcileStatus,
        timeout: Duration,
    ) -> Result<Receipt, HelperClientError> {
        stream.set_nonblocking(true).map_err(map_transport_error)?;
        let body = serde_json::to_vec(&request).map_err(|_| HelperClientError::InvalidResponse)?;
        if body.is_empty() || body.len() > MAX_FRAME {
            return Err(HelperClientError::InvalidResponse);
        }
        let deadline = Instant::now() + timeout;
        write_deadline(stream, &(body.len() as u32).to_be_bytes(), deadline)?;
        write_deadline(stream, &body, deadline)?;
        let response_body = read_frame_deadline(stream, deadline)?;
        let response: Response = serde_json::from_slice(&response_body)
            .map_err(|_| HelperClientError::MalformedResponse)?;
        let unauthenticated = response.request_id.is_empty()
            && matches!(
                &response.result,
                Err(vnet_helper_protocol::ProtocolError::Unauthorized)
            );
        if response.version != VERSION
            || (!unauthenticated && response.request_id != request.request_id)
        {
            return Err(HelperClientError::InvalidResponse);
        }
        let receipt = response.result.map_err(HelperClientError::Service)?;
        if receipt.revision != expected_revision || receipt.status != expected_status {
            return Err(HelperClientError::UnexpectedReceipt);
        }
        Ok(receipt)
    }

    fn map_transport_error(error: io::Error) -> HelperClientError {
        if error.kind() == io::ErrorKind::TimedOut || error.kind() == io::ErrorKind::WouldBlock {
            HelperClientError::Timeout
        } else {
            HelperClientError::MalformedResponse
        }
    }

    fn wait_fd(
        stream: &UnixStream,
        events: i16,
        deadline: Instant,
    ) -> Result<(), HelperClientError> {
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(HelperClientError::Timeout);
            }
            let millis = remaining
                .as_millis()
                .saturating_add(1)
                .min(i32::MAX as u128) as i32;
            let mut descriptor = libc::pollfd {
                fd: stream.as_raw_fd(),
                events,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut descriptor, 1, millis) };
            if ready > 0 {
                return Ok(());
            }
            if ready == 0 {
                return Err(HelperClientError::Timeout);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(map_transport_error(error));
            }
        }
    }

    fn write_deadline(
        stream: &UnixStream,
        bytes: &[u8],
        deadline: Instant,
    ) -> Result<(), HelperClientError> {
        let mut offset = 0;
        while offset < bytes.len() {
            wait_fd(stream, libc::POLLOUT, deadline)?;
            match (&*stream).write(&bytes[offset..]) {
                Ok(0) => return Err(HelperClientError::MalformedResponse),
                Ok(count) => offset += count,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(map_transport_error(error)),
            }
        }
        Ok(())
    }

    fn read_exact_deadline(
        stream: &UnixStream,
        bytes: &mut [u8],
        deadline: Instant,
    ) -> Result<(), HelperClientError> {
        let mut offset = 0;
        while offset < bytes.len() {
            wait_fd(stream, libc::POLLIN, deadline)?;
            match (&*stream).read(&mut bytes[offset..]) {
                Ok(0) => return Err(HelperClientError::MalformedResponse),
                Ok(count) => offset += count,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(map_transport_error(error)),
            }
        }
        Ok(())
    }

    fn read_frame_deadline(
        stream: &UnixStream,
        deadline: Instant,
    ) -> Result<Vec<u8>, HelperClientError> {
        let mut header = [0u8; 4];
        read_exact_deadline(stream, &mut header, deadline)?;
        let length = u32::from_be_bytes(header) as usize;
        if length == 0 || length > MAX_FRAME {
            return Err(HelperClientError::MalformedResponse);
        }
        let mut body = vec![0; length];
        read_exact_deadline(stream, &mut body, deadline)?;
        Ok(body)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use vnet_helper_protocol::{ProtocolError, read_frame, write_frame};

        fn request() -> Request {
            Request {
                version: VERSION,
                request_id: "test-request".into(),
                operation: Operation::ReconcileNetwork {
                    network: "blue".into(),
                },
            }
        }

        #[test]
        fn unavailable_helper_is_reported() {
            let path = std::env::temp_dir().join(format!(
                "vnet-helper-unavailable-{}.sock",
                std::process::id()
            ));
            let error = HelperClient::new(path)
                .reconcile("blue", 1, ReconcileStatus::Applied)
                .unwrap_err();
            assert_eq!(error, HelperClientError::Unavailable);
        }

        #[test]
        fn only_missing_or_refused_socket_connects_enable_root_fallback() {
            for kind in [io::ErrorKind::NotFound, io::ErrorKind::ConnectionRefused] {
                let error = map_connect_error(io::Error::from(kind));
                assert_eq!(error, HelperClientError::Unavailable);
                assert!(crate::root_fallback_allowed(&error, 0));
            }

            for kind in [io::ErrorKind::TimedOut, io::ErrorKind::WouldBlock] {
                let error = map_connect_error(io::Error::from(kind));
                assert_eq!(error, HelperClientError::Timeout);
                assert!(!crate::root_fallback_allowed(&error, 0));
            }

            let error = map_connect_error(io::Error::from(io::ErrorKind::PermissionDenied));
            assert_eq!(error, HelperClientError::ConnectionFailed);
            assert!(!crate::root_fallback_allowed(&error, 0));
        }

        #[test]
        fn response_timeout_is_bounded() {
            let (mut client, _server) = UnixStream::pair().unwrap();
            let error = exchange(
                &mut client,
                request(),
                1,
                ReconcileStatus::Applied,
                Duration::from_millis(10),
            )
            .unwrap_err();
            assert_eq!(error, HelperClientError::Timeout);
        }

        #[test]
        fn malformed_acknowledgment_is_rejected() {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let responder = std::thread::spawn(move || {
                let _ = read_frame(&mut server).unwrap();
                write_frame(&mut server, b"not-json").unwrap();
            });
            let error = exchange(
                &mut client,
                request(),
                1,
                ReconcileStatus::Applied,
                Duration::from_secs(1),
            )
            .unwrap_err();
            responder.join().unwrap();
            assert_eq!(error, HelperClientError::MalformedResponse);
        }

        #[test]
        fn successful_present_reconcile_returns_exact_receipt() {
            assert_successful_status(ReconcileStatus::Applied, 7);
        }

        #[test]
        fn successful_removed_reconcile_returns_exact_receipt() {
            assert_successful_status(ReconcileStatus::Removed, 9);
        }

        fn assert_successful_status(status: ReconcileStatus, revision: i64) {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let response_status = status.clone();
            let responder = std::thread::spawn(move || {
                let request: Request =
                    serde_json::from_slice(&read_frame(&mut server).unwrap()).unwrap();
                let response = Response {
                    version: VERSION,
                    request_id: request.request_id,
                    result: Ok(Receipt {
                        revision,
                        status: response_status,
                    }),
                };
                write_frame(&mut server, &serde_json::to_vec(&response).unwrap()).unwrap();
            });
            let receipt = exchange(
                &mut client,
                request(),
                revision,
                status.clone(),
                Duration::from_secs(1),
            )
            .unwrap();
            responder.join().unwrap();
            assert_eq!(receipt.revision, revision);
            assert_eq!(receipt.status, status);
        }

        #[test]
        fn rejects_wrong_revision_or_status() {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let responder = std::thread::spawn(move || {
                let request: Request =
                    serde_json::from_slice(&read_frame(&mut server).unwrap()).unwrap();
                let response = Response {
                    version: VERSION,
                    request_id: request.request_id,
                    result: Ok(Receipt {
                        revision: 8,
                        status: ReconcileStatus::Removed,
                    }),
                };
                write_frame(&mut server, &serde_json::to_vec(&response).unwrap()).unwrap();
            });
            let error = exchange(
                &mut client,
                request(),
                7,
                ReconcileStatus::Applied,
                Duration::from_secs(1),
            )
            .unwrap_err();
            responder.join().unwrap();
            assert_eq!(error, HelperClientError::UnexpectedReceipt);
        }

        #[test]
        fn preserves_typed_helper_errors() {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let responder = std::thread::spawn(move || {
                let request: Request =
                    serde_json::from_slice(&read_frame(&mut server).unwrap()).unwrap();
                let response = Response {
                    version: VERSION,
                    request_id: request.request_id,
                    result: Err(ProtocolError::RemoteOwned),
                };
                write_frame(&mut server, &serde_json::to_vec(&response).unwrap()).unwrap();
            });
            let error = exchange(
                &mut client,
                request(),
                1,
                ReconcileStatus::Applied,
                Duration::from_secs(1),
            )
            .unwrap_err();
            responder.join().unwrap();
            assert_eq!(
                error,
                HelperClientError::Service(ProtocolError::RemoteOwned)
            );
        }

        #[test]
        fn reports_early_authentication_denial_without_a_request_id() {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let responder = std::thread::spawn(move || {
                let _request = read_frame(&mut server).unwrap();
                let response = Response {
                    version: VERSION,
                    request_id: String::new(),
                    result: Err(ProtocolError::Unauthorized),
                };
                write_frame(&mut server, &serde_json::to_vec(&response).unwrap()).unwrap();
            });
            let error = exchange(
                &mut client,
                request(),
                1,
                ReconcileStatus::Applied,
                Duration::from_secs(1),
            )
            .unwrap_err();
            responder.join().unwrap();
            assert_eq!(
                error,
                HelperClientError::Service(ProtocolError::Unauthorized)
            );
        }

        #[test]
        fn rejects_mismatched_request_id_and_version() {
            for (version, request_id) in [(VERSION + 1, "test-request"), (VERSION, "other")] {
                let (mut client, mut server) = UnixStream::pair().unwrap();
                let responder = std::thread::spawn(move || {
                    let _request: Request =
                        serde_json::from_slice(&read_frame(&mut server).unwrap()).unwrap();
                    let response = Response {
                        version,
                        request_id: request_id.into(),
                        result: Ok(Receipt {
                            revision: 1,
                            status: ReconcileStatus::Applied,
                        }),
                    };
                    write_frame(&mut server, &serde_json::to_vec(&response).unwrap()).unwrap();
                });
                let error = exchange(
                    &mut client,
                    request(),
                    1,
                    ReconcileStatus::Applied,
                    Duration::from_secs(1),
                )
                .unwrap_err();
                responder.join().unwrap();
                assert_eq!(error, HelperClientError::InvalidResponse);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod other {
    use super::*;

    impl HelperClient {
        pub fn new(_socket: PathBuf) -> Self {
            Self
        }

        pub fn reconcile(
            &self,
            _network: &str,
            _revision: i64,
            _status: vnet_helper_protocol::ReconcileStatus,
        ) -> Result<vnet_helper_protocol::Receipt, HelperClientError> {
            Err(HelperClientError::Unavailable)
        }
    }
}

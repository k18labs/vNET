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
    Workload(vnet_helper_protocol::WorkloadError),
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
            Self::Workload(error) => write!(formatter, "local workload failed: {error}"),
        }
    }
}

impl std::error::Error for HelperClientError {}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{collections::VecDeque, io::IsTerminal};
    use std::{
        io::{self, Read, Write},
        os::{fd::AsRawFd, unix::net::UnixStream},
        sync::atomic::{AtomicU64, Ordering},
        time::{Duration, Instant},
    };
    use vnet_helper_protocol::{
        MAX_FRAME, MAX_WORKLOAD_CHUNK, Operation, Receipt, ReconcileStatus, Request, Response,
        RunWorkload, VERSION, WorkloadFrame, WorkloadSignal,
    };

    const CLIENT_TIMEOUT: Duration = Duration::from_secs(10 * 60);
    // A started workload lives until it exits or the operator disconnects.
    const ACTIVE_WORKLOAD_TIMEOUT: Option<Duration> = None;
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
                Some(expected_revision),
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
                Some(expected_revision),
                ReconcileStatus::Applied,
            )
        }

        pub fn vm_attach(
            &self,
            request: vnet_helper_protocol::VmAttach,
        ) -> Result<vnet_helper_protocol::VmEndpointReceipt, HelperClientError> {
            self.reconcile_operation(Operation::VmAttach(request), None, ReconcileStatus::Applied)?
                .vm_endpoint
                .ok_or(HelperClientError::UnexpectedReceipt)
        }

        pub fn vm_detach(
            &self,
            request: vnet_helper_protocol::VmDetach,
        ) -> Result<Receipt, HelperClientError> {
            self.reconcile_operation(Operation::VmDetach(request), None, ReconcileStatus::Applied)
        }

        pub fn run(&self, workload: RunWorkload) -> Result<u8, HelperClientError> {
            let mut stream = UnixStream::connect(&self.socket).map_err(map_connect_error)?;
            stream.set_nonblocking(true).map_err(map_transport_error)?;
            let request = Request {
                version: VERSION,
                request_id: format!(
                    "{}-{}",
                    std::process::id(),
                    REQUEST_SEQUENCE.fetch_add(1, Ordering::Relaxed)
                ),
                operation: Operation::RunWorkload(workload.clone()),
            };
            let body = vnet_helper_protocol::encode_request(&request)
                .map_err(|_| HelperClientError::InvalidResponse)?;
            let mut initial = Vec::with_capacity(body.len() + 4);
            initial.extend_from_slice(&(body.len() as u32).to_be_bytes());
            initial.extend_from_slice(&body);
            let deadline = Instant::now() + CLIENT_TIMEOUT;
            write_deadline(&stream, &initial, deadline)?;
            run_session(&mut stream, workload.interactive)
        }

        fn reconcile_operation(
            &self,
            operation: Operation,
            expected_revision: Option<i64>,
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
        expected_revision: Option<i64>,
        expected_status: ReconcileStatus,
        timeout: Duration,
    ) -> Result<Receipt, HelperClientError> {
        stream.set_nonblocking(true).map_err(map_transport_error)?;
        let body = vnet_helper_protocol::encode_request(&request)
            .map_err(|_| HelperClientError::InvalidResponse)?;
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
        let wrong_revision = match expected_revision {
            Some(expected) => receipt.revision != expected,
            None => receipt.revision <= 0,
        };
        if wrong_revision
            || receipt.status != expected_status
            || receipt.vm_endpoint.is_some() != matches!(request.operation, Operation::VmAttach(_))
        {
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

    struct RawTerminal(Option<(i32, libc::termios)>);

    impl RawTerminal {
        fn enter(interactive: bool) -> io::Result<Self> {
            if !interactive || !io::stdin().is_terminal() || !io::stdout().is_terminal() {
                return Ok(Self(None));
            }
            Self::enter_fd(libc::STDIN_FILENO, true)
        }

        fn enter_fd(fd: i32, enabled: bool) -> io::Result<Self> {
            if !enabled {
                return Ok(Self(None));
            }
            let mut original = unsafe { std::mem::zeroed::<libc::termios>() };
            if unsafe { libc::tcgetattr(fd, &mut original) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut raw = original;
            unsafe { libc::cfmakeraw(&mut raw) };
            if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(Some((fd, original))))
        }
    }

    impl Drop for RawTerminal {
        fn drop(&mut self) {
            if let Some((fd, original)) = self.0 {
                unsafe { libc::tcsetattr(fd, libc::TCSANOW, &original) };
            }
        }
    }

    struct NonblockingFd {
        fd: i32,
        flags: i32,
    }

    impl NonblockingFd {
        fn set(fd: i32) -> io::Result<Self> {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { fd, flags })
        }
    }

    impl Drop for NonblockingFd {
        fn drop(&mut self) {
            unsafe { libc::fcntl(self.fd, libc::F_SETFL, self.flags) };
        }
    }

    fn run_session(stream: &mut UnixStream, interactive: bool) -> Result<u8, HelperClientError> {
        let actual_interactive = should_use_pty(
            interactive,
            io::stdin().is_terminal(),
            io::stdout().is_terminal(),
        );
        let _terminal = RawTerminal::enter(actual_interactive).map_err(map_transport_error)?;
        let mut stdout = io::stdout();
        let mut stderr = io::stderr();
        run_session_with_io(
            stream,
            actual_interactive,
            libc::STDIN_FILENO,
            &mut stdout,
            &mut stderr,
        )
    }

    fn run_session_with_io(
        stream: &mut UnixStream,
        actual_interactive: bool,
        stdin_fd: i32,
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
    ) -> Result<u8, HelperClientError> {
        run_session_with_io_and_signals(stream, actual_interactive, stdin_fd, stdout, stderr, None)
    }

    fn run_session_with_io_and_signals(
        stream: &mut UnixStream,
        actual_interactive: bool,
        stdin_fd: i32,
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
        injected_signals: Option<std::sync::mpsc::Receiver<i32>>,
    ) -> Result<u8, HelperClientError> {
        use signal_hook::{
            consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGWINCH},
            iterator::Signals,
        };

        let _stdin_flags = NonblockingFd::set(stdin_fd).map_err(map_transport_error)?;
        let mut signals = if injected_signals.is_none() {
            Some(
                Signals::new([SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGWINCH])
                    .map_err(map_transport_error)?,
            )
        } else {
            None
        };
        let mut outgoing: VecDeque<Vec<u8>> = VecDeque::new();
        let mut write_offset = 0usize;
        let mut incoming = Vec::with_capacity(MAX_WORKLOAD_CHUNK + 5);
        let mut stdin_credit = 0usize;
        let mut started = false;
        let mut eof_sent = false;
        let mut session_error = None;
        let deadline = ACTIVE_WORKLOAD_TIMEOUT.map(|timeout| Instant::now() + timeout);

        loop {
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err(HelperClientError::Timeout);
            }
            let want_stdin = started && !eof_sent && stdin_credit > 0;
            let mut descriptors = [
                libc::pollfd {
                    fd: stream.as_raw_fd(),
                    events: libc::POLLIN
                        | if outgoing.is_empty() {
                            0
                        } else {
                            libc::POLLOUT
                        },
                    revents: 0,
                },
                libc::pollfd {
                    fd: stdin_fd,
                    events: if want_stdin { libc::POLLIN } else { 0 },
                    revents: 0,
                },
            ];
            let ready =
                unsafe { libc::poll(descriptors.as_mut_ptr(), descriptors.len() as _, 250) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(map_transport_error(error));
            }
            let pending = injected_signals
                .as_ref()
                .map(|receiver| receiver.try_iter().collect::<Vec<_>>())
                .unwrap_or_else(|| {
                    signals
                        .as_mut()
                        .map(|signals| signals.pending().collect())
                        .unwrap_or_default()
                });
            for signal in pending {
                if let Some(signal) = signal_to_workload(signal) {
                    outgoing.push_back(encode_workload_frame(&WorkloadFrame::Signal(signal))?);
                } else if signal == SIGWINCH
                    && actual_interactive
                    && let Some((rows, cols)) = terminal_size()
                {
                    outgoing.push_back(encode_workload_frame(&WorkloadFrame::WindowSize {
                        rows,
                        cols,
                    })?);
                }
            }
            if started
                && !eof_sent
                && stdin_credit == 0
                && stdin_closed_without_pending_bytes(stdin_fd)
            {
                eof_sent = true;
                outgoing.push_back(encode_workload_frame(&WorkloadFrame::StdinEof)?);
            }
            if descriptors[1].revents & (libc::POLLIN | libc::POLLHUP) != 0 && want_stdin {
                let mut buffer = vec![0; stdin_credit.min(MAX_WORKLOAD_CHUNK)];
                match unsafe { libc::read(stdin_fd, buffer.as_mut_ptr().cast(), buffer.len()) } {
                    count if count > 0 => {
                        buffer.truncate(count as usize);
                        stdin_credit -= buffer.len();
                        outgoing
                            .push_back(encode_workload_frame(&WorkloadFrame::StdinData(buffer))?);
                    }
                    0 => {
                        eof_sent = true;
                        outgoing.push_back(encode_workload_frame(&WorkloadFrame::StdinEof)?);
                    }
                    _ => {
                        let error = io::Error::last_os_error();
                        if error.kind() != io::ErrorKind::WouldBlock
                            && error.kind() != io::ErrorKind::Interrupted
                        {
                            return Err(map_transport_error(error));
                        }
                    }
                }
            }
            if descriptors[0].revents & libc::POLLIN != 0 {
                let mut buffer = [0u8; 64 * 1024];
                match (&*stream).read(&mut buffer) {
                    Ok(0) => return Err(HelperClientError::MalformedResponse),
                    Ok(count) => {
                        incoming.extend_from_slice(&buffer[..count]);
                        while let Some(frame) = take_workload_frame(&mut incoming)? {
                            match frame {
                                WorkloadFrame::Started => {
                                    if started {
                                        return Err(HelperClientError::InvalidResponse);
                                    }
                                    started = true;
                                    stdin_credit = MAX_WORKLOAD_CHUNK;
                                    if actual_interactive
                                        && let Some((rows, cols)) = terminal_size()
                                    {
                                        outgoing.push_back(encode_workload_frame(
                                            &WorkloadFrame::WindowSize { rows, cols },
                                        )?);
                                    }
                                }
                                WorkloadFrame::StartError(error) => {
                                    return Err(HelperClientError::Workload(error));
                                }
                                WorkloadFrame::StdinCredit(credit) => {
                                    stdin_credit = add_stdin_credit(started, stdin_credit, credit)?;
                                }
                                WorkloadFrame::StdoutData(data) => {
                                    stdout.write_all(&data).map_err(map_transport_error)?;
                                    stdout.flush().map_err(map_transport_error)?;
                                }
                                WorkloadFrame::StderrData(data) => {
                                    stderr.write_all(&data).map_err(map_transport_error)?;
                                    stderr.flush().map_err(map_transport_error)?;
                                }
                                WorkloadFrame::SessionError(error) => session_error = Some(error),
                                WorkloadFrame::Exit(status) => {
                                    if !started {
                                        return Err(HelperClientError::InvalidResponse);
                                    }
                                    if let Some(error) = session_error {
                                        eprintln!("vnet helper: {error}");
                                    }
                                    return Ok(status);
                                }
                                _ => return Err(HelperClientError::InvalidResponse),
                            }
                        }
                    }
                    Err(error)
                        if error.kind() == io::ErrorKind::WouldBlock
                            || error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(map_transport_error(error)),
                }
            }
            if descriptors[0].revents & libc::POLLOUT != 0
                && let Some(frame) = outgoing.front()
            {
                match (&*stream).write(&frame[write_offset..]) {
                    Ok(0) => return Err(HelperClientError::MalformedResponse),
                    Ok(count) => {
                        write_offset += count;
                        if write_offset == frame.len() {
                            outgoing.pop_front();
                            write_offset = 0;
                        }
                    }
                    Err(error)
                        if error.kind() == io::ErrorKind::WouldBlock
                            || error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(map_transport_error(error)),
                }
            }
        }
    }

    fn signal_to_workload(signal: i32) -> Option<WorkloadSignal> {
        match signal {
            libc::SIGHUP => Some(WorkloadSignal::Hup),
            libc::SIGINT => Some(WorkloadSignal::Int),
            libc::SIGQUIT => Some(WorkloadSignal::Quit),
            libc::SIGTERM => Some(WorkloadSignal::Term),
            _ => None,
        }
    }

    fn should_use_pty(requested: bool, stdin_terminal: bool, stdout_terminal: bool) -> bool {
        requested && stdin_terminal && stdout_terminal
    }

    fn terminal_size() -> Option<(u16, u16)> {
        let mut size = unsafe { std::mem::zeroed::<libc::winsize>() };
        (unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) } == 0
            && size.ws_row > 0
            && size.ws_col > 0)
            .then_some((size.ws_row, size.ws_col))
    }

    fn stdin_closed_without_pending_bytes(stdin_fd: i32) -> bool {
        let mut descriptor = libc::pollfd {
            fd: stdin_fd,
            events: libc::POLLIN | libc::POLLHUP,
            revents: 0,
        };
        if unsafe { libc::poll(&mut descriptor, 1, 0) } <= 0 {
            return false;
        }
        let mut unread = 0i32;
        let has_unread = unsafe { libc::ioctl(stdin_fd, libc::FIONREAD, &mut unread) == 0 };
        if has_unread
            && should_send_stdin_eof(
                descriptor.revents & libc::POLLHUP != 0,
                unread.max(0) as usize,
            )
        {
            return true;
        }
        let mut metadata = unsafe { std::mem::zeroed::<libc::stat>() };
        if unsafe { libc::fstat(stdin_fd, &mut metadata) } != 0
            || metadata.st_mode & libc::S_IFMT != libc::S_IFREG
        {
            return false;
        }
        let position = unsafe { libc::lseek(stdin_fd, 0, libc::SEEK_CUR) };
        position >= 0 && position as libc::off_t >= metadata.st_size
    }

    fn should_send_stdin_eof(pipe_closed: bool, unread_bytes: usize) -> bool {
        pipe_closed && unread_bytes == 0
    }

    fn add_stdin_credit(
        started: bool,
        remaining: usize,
        increment: u32,
    ) -> Result<usize, HelperClientError> {
        if !started || increment == 0 || increment as usize > MAX_WORKLOAD_CHUNK {
            return Err(HelperClientError::InvalidResponse);
        }
        remaining
            .checked_add(increment as usize)
            .filter(|total| *total <= MAX_WORKLOAD_CHUNK)
            .ok_or(HelperClientError::InvalidResponse)
    }

    fn encode_workload_frame(frame: &WorkloadFrame) -> Result<Vec<u8>, HelperClientError> {
        let mut bytes = Vec::new();
        vnet_helper_protocol::write_workload_frame(&mut bytes, frame)
            .map_err(|_| HelperClientError::InvalidResponse)?;
        Ok(bytes)
    }

    fn take_workload_frame(
        bytes: &mut Vec<u8>,
    ) -> Result<Option<WorkloadFrame>, HelperClientError> {
        if bytes.len() < 5 {
            return Ok(None);
        }
        let length = u32::from_be_bytes(bytes[1..5].try_into().unwrap()) as usize;
        if length > MAX_WORKLOAD_CHUNK {
            return Err(HelperClientError::MalformedResponse);
        }
        if bytes.len() < length + 5 {
            return Ok(None);
        }
        let frame = vnet_helper_protocol::read_workload_frame(&mut std::io::Cursor::new(
            &bytes[..length + 5],
        ))
        .map_err(|_| HelperClientError::MalformedResponse)?;
        bytes.drain(..length + 5);
        Ok(Some(frame))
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
        use vnet_helper_protocol::{ProtocolError, WorkloadFrame, read_frame, write_frame};

        #[test]
        fn vm_client_checks_operation_specific_receipts() {
            use std::os::unix::net::UnixListener;
            use vnet_helper_protocol::{VmAttach, VmDetach};
            let socket =
                std::env::temp_dir().join(format!("vnet-vm-client-{}", std::process::id()));
            let listener = UnixListener::bind(&socket).unwrap();
            let client = HelperClient::new(socket.clone());
            let attach = VmAttach {
                network: "blue".into(),
                subnet: "apps".into(),
                endpoint: "api".into(),
                domain_uuid: "bccd0000-1000-2000-3000-000000000001".into(),
                mac: "52:54:00:11:22:33".into(),
                requested_address: None,
            };
            let detach = VmDetach {
                network: "blue".into(),
                endpoint: "api".into(),
                domain_uuid: attach.domain_uuid.clone(),
            };
            let respond = std::thread::spawn(move || {
                for (kind, vm_payload) in [
                    ("VmAttach", true),
                    ("VmAttach", false),
                    ("VmDetach", true),
                    ("VmDetach", false),
                ] {
                    let (mut stream, _) = listener.accept().unwrap();
                    let request: serde_json::Value =
                        serde_json::from_slice(&read_frame(&mut stream).unwrap()).unwrap();
                    assert_eq!(request["operation"]["kind"], kind);
                    let mut receipt = serde_json::json!({"revision":3,"status":"applied"});
                    if vm_payload {
                        receipt["vm_endpoint"] = serde_json::json!({"tap_name":"vtguest","address":"10.0.0.2","prefix_length":24,"gateway":"10.0.0.1","dns_address":null,"dns_domain":null});
                    }
                    let body = serde_json::json!({"version":1,"request_id":request["request_id"],"result":{"Ok":receipt}});
                    write_frame(&mut stream, &serde_json::to_vec(&body).unwrap()).unwrap();
                }
            });
            assert_eq!(
                client.vm_attach(attach.clone()).unwrap().tap_name,
                "vtguest"
            );
            assert_eq!(
                client.vm_attach(attach),
                Err(HelperClientError::UnexpectedReceipt)
            );
            assert_eq!(
                client.vm_detach(detach.clone()),
                Err(HelperClientError::UnexpectedReceipt)
            );
            assert_eq!(client.vm_detach(detach).unwrap().revision, 3);
            respond.join().unwrap();
            std::fs::remove_file(socket).unwrap();
        }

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
        fn run_request_round_trips_argv_environment_cwd_and_tty_mode() {
            let workload = RunWorkload {
                network: "blue".into(),
                subnet: "app".into(),
                endpoint: "api".into(),
                argv: vec!["/bin/echo".into(), "hello".into()],
                env: vec![("PATH".into(), "/bin".into())],
                cwd: "/tmp".into(),
                interactive: true,
            };
            let request = Request {
                version: VERSION,
                request_id: "run-test".into(),
                operation: Operation::RunWorkload(workload.clone()),
            };
            let body = vnet_helper_protocol::encode_request(&request).unwrap();
            let decoded = vnet_helper_protocol::decode_request(&body).unwrap();
            assert_eq!(decoded.operation, Operation::RunWorkload(workload));
        }

        #[test]
        fn stdin_credit_rejects_unsolicited_zero_and_over_window_grants() {
            assert_eq!(
                add_stdin_credit(false, 0, 1),
                Err(HelperClientError::InvalidResponse)
            );
            assert_eq!(add_stdin_credit(true, 0, 65_536), Ok(65_536));
            assert_eq!(
                add_stdin_credit(true, 65_000, 537),
                Err(HelperClientError::InvalidResponse)
            );
            assert_eq!(
                add_stdin_credit(true, 0, 0),
                Err(HelperClientError::InvalidResponse)
            );
        }

        #[test]
        fn active_workloads_have_no_absolute_session_deadline() {
            assert_eq!(ACTIVE_WORKLOAD_TIMEOUT, None);
            let started_at = Instant::now();
            assert!(
                !ACTIVE_WORKLOAD_TIMEOUT
                    .map(|timeout| started_at + timeout <= Instant::now())
                    .unwrap_or(false)
            );
        }

        #[test]
        fn stdin_eof_can_be_sent_with_zero_credit_after_all_buffered_bytes() {
            assert!(should_send_stdin_eof(true, 0));
            assert!(!should_send_stdin_eof(true, 1));
            assert!(!should_send_stdin_eof(false, 0));
        }

        #[test]
        fn regular_file_eof_is_detected_after_exact_credit_window() {
            use std::io::{Seek, SeekFrom};
            use std::os::fd::AsRawFd;

            let path = std::env::temp_dir().join(format!("vnet-cli-stdin-{}", std::process::id()));
            std::fs::write(&path, b"finished").unwrap();
            let mut input = std::fs::File::open(&path).unwrap();
            input.seek(SeekFrom::End(0)).unwrap();
            assert!(stdin_closed_without_pending_bytes(input.as_raw_fd()));
            std::fs::remove_file(path).unwrap();
        }

        #[test]
        fn fragmented_output_frames_are_buffered_and_preserve_order() {
            let mut encoded = Vec::new();
            vnet_helper_protocol::write_workload_frame(&mut encoded, &WorkloadFrame::Started)
                .unwrap();
            vnet_helper_protocol::write_workload_frame(
                &mut encoded,
                &WorkloadFrame::StdoutData(b"out".to_vec()),
            )
            .unwrap();
            vnet_helper_protocol::write_workload_frame(
                &mut encoded,
                &WorkloadFrame::StderrData(b"err".to_vec()),
            )
            .unwrap();
            vnet_helper_protocol::write_workload_frame(&mut encoded, &WorkloadFrame::Exit(37))
                .unwrap();
            let mut buffered = encoded[..3].to_vec();
            assert_eq!(take_workload_frame(&mut buffered).unwrap(), None);
            buffered.extend_from_slice(&encoded[3..]);
            assert_eq!(
                take_workload_frame(&mut buffered).unwrap(),
                Some(WorkloadFrame::Started)
            );
            assert_eq!(
                take_workload_frame(&mut buffered).unwrap(),
                Some(WorkloadFrame::StdoutData(b"out".to_vec()))
            );
            assert_eq!(
                take_workload_frame(&mut buffered).unwrap(),
                Some(WorkloadFrame::StderrData(b"err".to_vec()))
            );
            assert_eq!(
                take_workload_frame(&mut buffered).unwrap(),
                Some(WorkloadFrame::Exit(37))
            );
        }

        #[test]
        fn supported_signals_map_to_helper_control_frames() {
            assert_eq!(signal_to_workload(libc::SIGINT), Some(WorkloadSignal::Int));
            assert_eq!(
                signal_to_workload(libc::SIGTERM),
                Some(WorkloadSignal::Term)
            );
            assert_eq!(signal_to_workload(libc::SIGWINCH), None);
        }

        #[test]
        fn pty_requires_interactive_request_and_both_terminal_streams() {
            assert!(should_use_pty(true, true, true));
            assert!(!should_use_pty(false, true, true));
            assert!(!should_use_pty(true, false, true));
            assert!(!should_use_pty(true, true, false));
        }

        #[test]
        fn raw_terminal_is_restored_when_session_returns_with_error() {
            let mut master = -1;
            let mut slave = -1;
            assert_eq!(
                unsafe {
                    libc::openpty(
                        &mut master,
                        &mut slave,
                        std::ptr::null_mut(),
                        std::ptr::null(),
                        std::ptr::null(),
                    )
                },
                0
            );
            let mut before = unsafe { std::mem::zeroed::<libc::termios>() };
            assert_eq!(unsafe { libc::tcgetattr(slave, &mut before) }, 0);
            {
                let _raw = RawTerminal::enter_fd(slave, true).unwrap();
                let mut during = unsafe { std::mem::zeroed::<libc::termios>() };
                assert_eq!(unsafe { libc::tcgetattr(slave, &mut during) }, 0);
                assert_ne!(during.c_lflag, before.c_lflag);
                let simulated_session_error: Result<(), ()> = Err(());
                assert!(simulated_session_error.is_err());
            }
            let mut after = unsafe { std::mem::zeroed::<libc::termios>() };
            assert_eq!(unsafe { libc::tcgetattr(slave, &mut after) }, 0);
            assert_eq!(after.c_iflag, before.c_iflag);
            assert_eq!(after.c_oflag, before.c_oflag);
            assert_eq!(after.c_cflag, before.c_cflag);
            assert_eq!(after.c_lflag, before.c_lflag);
            unsafe {
                libc::close(master);
                libc::close(slave);
            }
        }

        #[test]
        fn run_session_relays_stdin_split_outputs_and_exit_status() {
            use std::os::fd::RawFd;

            let mut fds = [-1 as RawFd; 2];
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            let input = b"input";
            assert_eq!(
                unsafe { libc::write(fds[1], input.as_ptr().cast(), input.len()) },
                input.len() as isize
            );
            unsafe { libc::close(fds[1]) };

            let (mut client, mut server) = UnixStream::pair().unwrap();
            let responder = std::thread::spawn(move || {
                vnet_helper_protocol::write_workload_frame(&mut server, &WorkloadFrame::Started)
                    .unwrap();
                let mut stdin = Vec::new();
                loop {
                    match vnet_helper_protocol::read_workload_frame(&mut server).unwrap() {
                        WorkloadFrame::StdinData(data) => stdin.extend_from_slice(&data),
                        WorkloadFrame::StdinEof => break,
                        other => panic!("unexpected client frame: {other:?}"),
                    }
                }
                vnet_helper_protocol::write_workload_frame(
                    &mut server,
                    &WorkloadFrame::StdoutData(b"out".to_vec()),
                )
                .unwrap();
                vnet_helper_protocol::write_workload_frame(
                    &mut server,
                    &WorkloadFrame::StderrData(b"err".to_vec()),
                )
                .unwrap();
                vnet_helper_protocol::write_workload_frame(&mut server, &WorkloadFrame::Exit(23))
                    .unwrap();
                stdin
            });

            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let status =
                run_session_with_io(&mut client, false, fds[0], &mut stdout, &mut stderr).unwrap();
            unsafe { libc::close(fds[0]) };
            assert_eq!(status, 23);
            assert_eq!(stdout, b"out");
            assert_eq!(stderr, b"err");
            assert_eq!(responder.join().unwrap(), input);
        }

        #[test]
        fn run_session_delivers_signal_when_stdin_credit_is_exhausted() {
            use std::os::fd::{FromRawFd, RawFd};

            let mut fds = [-1 as RawFd; 2];
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            let writer_fd = fds[1];
            let writer = std::thread::spawn(move || {
                let mut writer = unsafe { std::fs::File::from_raw_fd(writer_fd) };
                writer.write_all(&vec![b'x'; MAX_WORKLOAD_CHUNK]).unwrap();
                // Keep stdin open until the session returns so EOF cannot unblock it.
                writer
            });

            let (mut client, mut server) = UnixStream::pair().unwrap();
            server
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let (signal_sender, signal_receiver) = std::sync::mpsc::channel();
            let responder = std::thread::spawn(move || {
                vnet_helper_protocol::write_workload_frame(&mut server, &WorkloadFrame::Started)
                    .unwrap();
                let mut received = 0;
                while received < MAX_WORKLOAD_CHUNK {
                    match vnet_helper_protocol::read_workload_frame(&mut server).unwrap() {
                        WorkloadFrame::StdinData(data) => received += data.len(),
                        other => panic!("expected stdin data, received {other:?}"),
                    }
                }
                assert_eq!(received, MAX_WORKLOAD_CHUNK);
                signal_sender.send(libc::SIGTERM).unwrap();
                match vnet_helper_protocol::read_workload_frame(&mut server).unwrap() {
                    WorkloadFrame::Signal(WorkloadSignal::Term) => {}
                    other => {
                        panic!("expected signal after stdin credit ran out, received {other:?}")
                    }
                }
                vnet_helper_protocol::write_workload_frame(&mut server, &WorkloadFrame::Exit(143))
                    .unwrap();
            });

            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let status = run_session_with_io_and_signals(
                &mut client,
                false,
                fds[0],
                &mut stdout,
                &mut stderr,
                Some(signal_receiver),
            )
            .unwrap();
            unsafe { libc::close(fds[0]) };
            drop(writer.join().unwrap());
            responder.join().unwrap();
            assert_eq!(status, 143);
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
                Some(1),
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
                Some(1),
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
                        vm_endpoint: None,
                        revision,
                        status: response_status,
                    }),
                };
                write_frame(&mut server, &serde_json::to_vec(&response).unwrap()).unwrap();
            });
            let receipt = exchange(
                &mut client,
                request(),
                Some(revision),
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
                        vm_endpoint: None,
                        revision: 8,
                        status: ReconcileStatus::Removed,
                    }),
                };
                write_frame(&mut server, &serde_json::to_vec(&response).unwrap()).unwrap();
            });
            let error = exchange(
                &mut client,
                request(),
                Some(7),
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
                Some(1),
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
                Some(1),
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
                            vm_endpoint: None,
                            revision: 1,
                            status: ReconcileStatus::Applied,
                        }),
                    };
                    write_frame(&mut server, &serde_json::to_vec(&response).unwrap()).unwrap();
                });
                let error = exchange(
                    &mut client,
                    request(),
                    Some(1),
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
        pub fn vm_attach(
            &self,
            _request: vnet_helper_protocol::VmAttach,
        ) -> Result<vnet_helper_protocol::VmEndpointReceipt, HelperClientError> {
            Err(HelperClientError::Unavailable)
        }

        pub fn vm_detach(
            &self,
            _request: vnet_helper_protocol::VmDetach,
        ) -> Result<vnet_helper_protocol::Receipt, HelperClientError> {
            Err(HelperClientError::Unavailable)
        }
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

        pub fn run(
            &self,
            _workload: vnet_helper_protocol::RunWorkload,
        ) -> Result<u8, HelperClientError> {
            Err(HelperClientError::Unavailable)
        }
    }
}

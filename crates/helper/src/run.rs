use crate::deadline::write_deadline;
use std::{
    collections::VecDeque,
    fs::{self, File},
    io::{self, BufRead, Cursor, Read, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::{net::UnixStream, process::ExitStatusExt},
    process::{Child, Stdio},
    time::{Duration, Instant},
};
use vnet_controller::{RunProcess, RunSession};
use vnet_helper_protocol::{
    MAX_WORKLOAD_CHUNK, WorkloadError, WorkloadFrame, read_workload_frame, write_workload_frame,
};

// Give a workload's cleanup handler time while keeping disconnect cleanup bounded.
const DISCONNECT_TERMINATION_GRACE: Duration = Duration::from_secs(2);

fn number(result: i32) -> io::Result<i32> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn proc_identity(pid: i64) -> io::Result<(u8, u64)> {
    if !(1..=i64::from(i32::MAX)).contains(&pid) {
        return Err(io::Error::other("invalid recorded PID"));
    }
    // comm can contain spaces, closing parentheses and non-UTF8 bytes.
    let stat = fs::read(format!("/proc/{pid}/stat"))?;
    let tail = stat
        .iter()
        .rposition(|&byte| byte == b')')
        .map(|end| &stat[end + 1..]);
    let mut fields = tail
        .unwrap_or_default()
        .split(|b| b.is_ascii_whitespace())
        .filter(|f| !f.is_empty());
    let state = fields.next().and_then(|s| s.first()).copied();
    let start = fields
        .nth(18)
        .and_then(|s| std::str::from_utf8(s).ok())
        .and_then(|s| s.parse().ok());
    state
        .zip(start)
        .ok_or_else(|| io::Error::other("invalid process stat"))
}

fn boot_id() -> io::Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned())
}

pub(crate) fn recorded_child_alive(session: &RunSession) -> io::Result<bool> {
    let Some(process) = &session.process else {
        return Ok(false);
    };
    if boot_id()? != process.boot_id {
        return Ok(false);
    }
    let matches_start = || match proc_identity(process.child_pid) {
        Ok((_, start)) => Ok(start == process.child_start_time),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    };
    if !matches_start()? {
        return Ok(false);
    }
    // A leader can become a zombie while other threads still execute. A
    // process pidfd (flags=0) becomes readable only when the group exits.
    let pidfd = match process_fd(process.child_pid as u32) {
        Err(err) if err.raw_os_error() == Some(libc::ESRCH) => return Ok(false),
        result => result?,
    };
    if !matches_start()? {
        return Ok(false);
    }
    let mut fd = pollfd(Some(&pidfd), libc::POLLIN);
    loop {
        match number(unsafe { libc::poll(&mut fd, 1, 0) }) {
            Ok(0) => return Ok(true),
            Ok(_) if fd.revents & (libc::POLLIN | libc::POLLHUP) != 0 => return Ok(false),
            Ok(_) => return Err(io::Error::other("invalid recovery pidfd poll result")),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

fn process_fd(pid: u32) -> io::Result<OwnedFd> {
    let fd = number(unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32)?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub(crate) fn process_identity(pid: u32) -> io::Result<RunProcess> {
    Ok(RunProcess {
        child_pid: i64::from(pid),
        child_start_time: proc_identity(i64::from(pid))?.1,
        boot_id: boot_id()?,
    })
}

pub(crate) fn send(stream: &UnixStream, frame: &WorkloadFrame) -> io::Result<()> {
    let mut bytes = Vec::new();
    write_workload_frame(&mut bytes, frame).map_err(io::Error::other)?;
    write_deadline(stream, &bytes, Instant::now() + Duration::from_secs(5))
}

fn nonblocking(file: &File) -> io::Result<()> {
    let fd = file.as_raw_fd();
    let flags = number(unsafe { libc::fcntl(fd, libc::F_GETFL) })?;
    number(unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) })?;
    Ok(())
}

pub(crate) struct Streams {
    input: Option<File>,
    outputs: [Option<File>; 2],
    interactive: bool,
}

impl Streams {
    pub(crate) fn open(interactive: bool) -> io::Result<(Self, [Stdio; 3])> {
        let (input, output, err, child) = if interactive {
            let flags = libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOCTTY;
            let fd = number(unsafe { libc::posix_openpt(flags) })?;
            let master = unsafe { File::from_raw_fd(fd) };
            number(unsafe { libc::grantpt(fd) })?;
            number(unsafe { libc::unlockpt(fd) })?;
            let fd = number(unsafe { libc::ioctl(fd, libc::TIOCGPTPEER, flags) })?;
            let slave = unsafe { File::from_raw_fd(fd) };
            let child = [
                slave.try_clone()?.into(),
                slave.try_clone()?.into(),
                slave.into(),
            ];
            (master.try_clone()?, master, None, child)
        } else {
            let (stdin, input) = io::pipe()?;
            let (output, stdout) = io::pipe()?;
            let (err, stderr) = io::pipe()?;
            (
                File::from(OwnedFd::from(input)),
                File::from(OwnedFd::from(output)),
                Some(File::from(OwnedFd::from(err))),
                [stdin.into(), stdout.into(), stderr.into()],
            )
        };
        for file in [&input, &output].into_iter().chain(err.as_ref()) {
            nonblocking(file)?;
        }
        Ok((
            Self {
                input: Some(input),
                outputs: [Some(output), err],
                interactive,
            },
            child,
        ))
    }
}

pub(crate) struct StartedWorkload {
    pub(crate) child: Child,
    pub(crate) streams: Streams,
    pub(crate) session: RunSession,
    pub(crate) cgroup: crate::cgroup::RunCgroup,
}

fn signal_group(child: &Child, signal: i32) -> io::Result<()> {
    // The supervisor is the only waiter and retains the unreaped leader.
    // Consequently this numeric process-group ID cannot have been recycled.
    if unsafe { libc::kill(-(child.id() as i32), signal) } < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            return Err(err);
        }
    }
    Ok(())
}

fn read_ready(file: &mut impl Read, buffer: &mut [u8]) -> io::Result<Option<usize>> {
    match file.read(buffer) {
        Ok(n) => Ok(Some(n)),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

fn flush_ready(file: &mut impl Write, pending: &mut Cursor<Vec<u8>>) -> io::Result<()> {
    match file.write(pending.fill_buf()?) {
        Ok(0) => Err(io::ErrorKind::WriteZero.into()),
        Ok(n) => {
            pending.consume(n);
            Ok(())
        }
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

// Read exactly one bounded frame without blocking the other direction during
// a partial header/payload. The protocol codec validates all frame contents.
#[derive(Default)]
struct Incoming {
    bytes: Vec<u8>,
}

impl Incoming {
    fn read(
        &mut self,
        stream: &mut UnixStream,
        credit: usize,
    ) -> io::Result<Option<WorkloadFrame>> {
        let mut target = 5;
        if self.bytes.len() >= 5 {
            target += u32::from_be_bytes(self.bytes[1..5].try_into().unwrap()) as usize;
        }
        let mut buf = [0; 8192];
        let limit = (target - self.bytes.len()).min(buf.len());
        match read_ready(stream, &mut buf[..limit])? {
            None => return Ok(None),
            Some(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Some(n) => self.bytes.extend_from_slice(&buf[..n]),
        }
        if self.bytes.len() < 5 {
            return Ok(None);
        }
        let length = u32::from_be_bytes(self.bytes[1..5].try_into().unwrap()) as usize;
        // Reject impossible client headers immediately, even without a payload.
        let valid = match self.bytes[0] {
            3 => length <= credit,
            4 => length == 0,
            5 => length == 1,
            6 => length == 4,
            _ => false,
        };
        if !valid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid workload input header or stdin credit exceeded",
            ));
        }
        if self.bytes.len() < 5 + length {
            return Ok(None);
        }
        let frame = read_workload_frame(&mut self.bytes.as_slice())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        self.bytes.clear();
        Ok(Some(frame))
    }
}

fn pollfd(file: Option<&impl AsRawFd>, events: i16) -> libc::pollfd {
    libc::pollfd {
        fd: file.map_or(-1, AsRawFd::as_raw_fd),
        events,
        revents: 0,
    }
}

struct Input {
    frame: Incoming,
    pending: VecDeque<u8>,
    credit: usize,
    eof: bool,
}

impl Input {
    fn refund(&self) -> usize {
        if self.eof {
            0
        } else {
            MAX_WORKLOAD_CHUNK - self.credit - self.pending.len()
        }
    }

    fn feed(&mut self, streams: &mut Streams) -> io::Result<()> {
        let Some(file) = &mut streams.input else {
            return Ok(());
        };
        match file.write(self.pending.as_slices().0) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                self.pending.drain(..n);
            }
            Err(err)
                if err.kind() == io::ErrorKind::BrokenPipe
                    || err.raw_os_error() == Some(libc::EIO) =>
            {
                streams.input = None;
                self.pending.clear();
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(err) => return Err(err),
        }
        if self.eof && self.pending.is_empty() {
            streams.input = None;
        }
        Ok(())
    }

    fn receive(
        &mut self,
        stream: &mut UnixStream,
        streams: &mut Streams,
        child: &Child,
    ) -> io::Result<()> {
        let Some(frame) = self.frame.read(stream, self.credit)? else {
            return Ok(());
        };
        match frame {
            WorkloadFrame::StdinData(data) if !self.eof => {
                self.credit -= data.len();
                if streams.input.is_some() {
                    self.pending.extend(data);
                }
            }
            WorkloadFrame::StdinEof if !self.eof => {
                self.eof = true;
                if streams.interactive
                    && let Some(master) = &streams.input
                {
                    let mut termios = std::mem::MaybeUninit::uninit();
                    number(unsafe { libc::tcgetattr(master.as_raw_fd(), termios.as_mut_ptr()) })?;
                    self.pending
                        .push_back(unsafe { termios.assume_init() }.c_cc[libc::VEOF]);
                } else if self.pending.is_empty() {
                    streams.input = None;
                }
            }
            WorkloadFrame::Signal(sig) => signal_group(child, sig as i32)?,
            WorkloadFrame::WindowSize { rows, cols } if streams.interactive => {
                if let Some(master) = &streams.outputs[0] {
                    let size = libc::winsize {
                        ws_row: rows,
                        ws_col: cols,
                        ws_xpixel: 0,
                        ws_ypixel: 0,
                    };
                    number(unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &size) })?;
                }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected workload input frame",
                ));
            }
        }
        Ok(())
    }
}

fn relay(stream: &mut UnixStream, child: &Child, streams: &mut Streams) -> io::Result<()> {
    let pidfd = process_fd(child.id())?;
    let mut exited = false;
    let mut remaining = [usize::MAX; 2];
    let mut input = Input {
        frame: Incoming::default(),
        pending: VecDeque::new(),
        credit: MAX_WORKLOAD_CHUNK,
        eof: false,
    };
    let mut output: Cursor<Vec<u8>> = Cursor::default();
    loop {
        let writing = !output.fill_buf()?.is_empty();
        let feeding = !input.pending.is_empty();
        if exited && !writing && streams.outputs.iter().all(Option::is_none) {
            return Ok(());
        }
        let mut events = libc::POLLRDHUP;
        if writing {
            events |= libc::POLLOUT;
        }
        if !exited {
            events |= libc::POLLIN;
        }
        let mut fds = [
            pollfd(Some(stream), events),
            pollfd((!exited).then_some(&pidfd), libc::POLLIN),
            pollfd(
                streams.input.as_ref().filter(|_| feeding && !exited),
                libc::POLLOUT,
            ),
            pollfd(
                streams.outputs[0].as_ref().filter(|_| !writing),
                libc::POLLIN,
            ),
            pollfd(
                streams.outputs[1].as_ref().filter(|_| !writing),
                libc::POLLIN,
            ),
        ];
        // A pending credit can unblock the client even when every descriptor
        // is idle. Also collect readable output before queuing that credit.
        let timeout = if !exited && !writing && input.refund() > 0 {
            0
        } else {
            -1
        };
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, timeout) } < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if fds[0].revents & (libc::POLLHUP | libc::POLLRDHUP | libc::POLLERR) != 0 {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        if fds[1].revents != 0 {
            exited = true;
            streams.input = None;
            // Drain bytes buffered at leader exit. Descendants may keep a
            // descriptor open indefinitely and are not part of its exit status.
            for (i, item) in streams.outputs.iter_mut().enumerate() {
                if let Some(file) = item {
                    let mut count: i32 = 0;
                    number(unsafe { libc::ioctl(file.as_raw_fd(), libc::FIONREAD, &mut count) })?;
                    remaining[i] = count as usize;
                    if count == 0 {
                        *item = None;
                    }
                }
            }
        }
        if fds[0].revents & libc::POLLIN != 0 && !exited {
            input.receive(stream, streams, child)?;
        }
        if fds[0].revents & libc::POLLOUT != 0 {
            flush_ready(stream, &mut output)?;
        }
        if fds[2].revents != 0 && !exited {
            input.feed(streams)?;
        }
        if !writing {
            let mut bytes = Vec::new();
            let refund = input.refund();
            if !exited && refund > 0 {
                write_workload_frame(&mut bytes, &WorkloadFrame::StdinCredit(refund as u32))
                    .map_err(io::Error::other)?;
                input.credit += refund;
            }
            for (i, item) in streams.outputs.iter_mut().enumerate() {
                if fds[i + 3].revents == 0 {
                    continue;
                }
                let Some(file) = item else {
                    continue;
                };
                let mut buf = [0; 8192];
                let limit = buf.len().min(remaining[i]);
                let read = match read_ready(file, &mut buf[..limit]) {
                    Err(err) if streams.interactive && err.raw_os_error() == Some(libc::EIO) => {
                        Some(0)
                    }
                    result => result?,
                };
                if let Some(n) = read {
                    if n > 0 {
                        let data = buf[..n].to_vec();
                        let frame = if i == 0 {
                            WorkloadFrame::StdoutData(data)
                        } else {
                            WorkloadFrame::StderrData(data)
                        };
                        write_workload_frame(&mut bytes, &frame).map_err(io::Error::other)?;
                        if exited {
                            remaining[i] -= n;
                        }
                    }
                    if n == 0 || remaining[i] == 0 {
                        *item = None;
                    }
                }
            }
            output = Cursor::new(bytes);
        }
    }
}

pub(crate) fn supervise(
    stream: &mut UnixStream,
    mut run: StartedWorkload,
    cleanup: impl FnOnce(&RunSession) -> Result<(), WorkloadError>,
) -> io::Result<()> {
    let result = send(stream, &WorkloadFrame::Started)
        .and_then(|()| relay(stream, &run.child, &mut run.streams));
    if result.is_err() {
        if let Err(error) = signal_group(&run.child, libc::SIGTERM) {
            eprintln!("vnet-helper: could not terminate workload group: {error}");
        }
        std::thread::sleep(DISCONNECT_TERMINATION_GRACE);
        if let Err(error) = signal_group(&run.child, libc::SIGKILL) {
            eprintln!("vnet-helper: could not kill workload group: {error}");
            let _ = run.child.kill();
        }
    }
    drop(run.streams);
    // Enforce the cgroup boundary even if reaping the original child later
    // encounters an error. The persisted run intent remains if we cannot
    // confirm emptiness, so endpoint cleanup stays fail closed.
    let contained = run.cgroup.remove();
    let status = run.child.wait()?;
    let code = status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)) as u8;
    // A normal leader exit does not imply its descendants have exited. The
    // cgroup must be empty before removing the endpoint that provides access.
    let cleaned = match contained {
        Ok(()) => cleanup(&run.session),
        Err(error) => {
            eprintln!(
                "vnet-helper: workload cgroup for invocation {} did not empty: {error}",
                run.session.invocation_id
            );
            Err(WorkloadError::CleanupFailed)
        }
    };
    if let Err(error) = cleaned {
        eprintln!(
            "vnet-helper: cleanup of invocation {} failed: {error}",
            run.session.invocation_id
        );
        send(
            stream,
            &WorkloadFrame::SessionError(WorkloadError::CleanupFailed),
        )?;
    } else if let Err(error) = result {
        let code = if error.kind() == io::ErrorKind::InvalidData {
            WorkloadError::InvalidRequest
        } else {
            WorkloadError::IoFailed
        };
        send(stream, &WorkloadFrame::SessionError(code))?;
    }
    send(stream, &WorkloadFrame::Exit(code))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::process::CommandExt, process::Command};
    use vnet_core::Endpoint;

    fn endpoint() -> Endpoint {
        Endpoint {
            id: "incarnation".into(),
            network: "net".into(),
            subnet: "sub".into(),
            name: "worker".into(),
            address: "10.1.1.3".parse().unwrap(),
            attachment: vnet_core::EndpointAttachment::Namespace,
            mac: None,
            domain_uuid: None,
        }
    }

    fn session(endpoint: &Endpoint, pid: u32) -> io::Result<RunSession> {
        Ok(RunSession {
            invocation_id: "fixture".into(),
            endpoint: endpoint.clone(),
            process: Some(process_identity(pid)?),
        })
    }

    #[test]
    fn recovery_blocks_when_zombie_leader_has_a_live_thread() {
        let mut child = Command::new("/usr/bin/python3").args(["-c",
            "import ctypes,threading,time; threading.Thread(target=time.sleep,args=(15,)).start(); ctypes.CDLL(None).pthread_exit(None)"]).spawn().unwrap();
        let active = session(&endpoint(), child.id()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while proc_identity(i64::from(child.id())).unwrap().0 != b'Z' {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        let alive = recorded_child_alive(&active).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(
            alive,
            "group leader exited while another workload thread was alive"
        );
    }

    #[test]
    fn recovery_requires_a_live_child_from_the_same_boot_and_start_time() {
        let active = session(&endpoint(), std::process::id()).unwrap();
        assert!(recorded_child_alive(&active).unwrap());
        let mut stale = active.clone();
        stale.process.as_mut().unwrap().child_start_time += 1;
        assert!(!recorded_child_alive(&stale).unwrap());
        stale = active;
        stale.process.as_mut().unwrap().boot_id = "previous-boot".into();
        assert!(!recorded_child_alive(&stale).unwrap());
        let mut child = Command::new("/bin/true").spawn().unwrap();
        let dead = session(&endpoint(), child.id()).unwrap();
        while proc_identity(i64::from(child.id())).unwrap().0 != b'Z' {
            std::thread::yield_now();
        }
        assert!(!recorded_child_alive(&dead).unwrap());
        child.wait().unwrap();
        assert!(!recorded_child_alive(&dead).unwrap());
    }

    #[test]
    fn partial_input_header_does_not_block_output_or_child_exit() {
        let (mut server, mut client) = UnixStream::pair().unwrap();
        server.set_nonblocking(true).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let (streams, [stdin, stdout, stderr]) = Streams::open(false).unwrap();
        let child = Command::new("/bin/sh")
            .args(["-c", "read line; printf '%s' \"$line\"; exit 23"])
            .stdin(stdin)
            .stdout(stdout)
            .stderr(stderr)
            .process_group(0)
            .spawn()
            .unwrap();
        let session = session(&endpoint(), child.id()).unwrap();
        let worker = std::thread::spawn(move || {
            supervise(
                &mut server,
                StartedWorkload {
                    streams,
                    child,
                    session,
                    cgroup: crate::cgroup::RunCgroup::empty_for_test(),
                },
                |_| Ok(()),
            )
        });
        assert_eq!(
            read_workload_frame(&mut client).unwrap(),
            WorkloadFrame::Started
        );
        write_workload_frame(
            &mut client,
            &WorkloadFrame::StdinData(b"complete\n".to_vec()),
        )
        .unwrap();
        client.write_all(&[3, 0]).unwrap();
        let mut next = || loop {
            let frame = read_workload_frame(&mut client).unwrap();
            if !matches!(frame, WorkloadFrame::StdinCredit(_)) {
                break frame;
            }
        };
        assert_eq!(next(), WorkloadFrame::StdoutData(b"complete".to_vec()));
        assert_eq!(next(), WorkloadFrame::Exit(23));
        worker.join().unwrap().unwrap();
    }
}

use crate::{
    deadline::{read_deadline, wait_fd, write_deadline},
    peer::{PeerIdentity, require_unchanged_credentials},
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::CString,
    fs::{self, File, Metadata},
    io::{self, Read, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    os::unix::{ffi::OsStrExt, fs::MetadataExt, process::CommandExt},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use vnet_helper_protocol::{MAX_FRAME, RunWorkload};

const INTERNAL: &str = "--internal-workload-trampoline";
const INPUT: RawFd = 3;
const STATUS: RawFd = 4;
const NETNS: RawFd = 5;
const TIMEOUT: Duration = Duration::from_secs(5);
// The socket frame plus Linux's maximum 65,536 supplementary groups as JSON.
const MAX_PRIVATE_FRAME: usize = MAX_FRAME + 65536 * 11 + 128;

#[derive(Serialize, Deserialize)]
struct Launch {
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
    workload: RunWorkload,
}

pub(crate) fn internal_mode() -> bool {
    std::env::args_os().skip(1).eq([INTERNAL])
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn checked(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn same_file(first: &Metadata, second: &Metadata) -> bool {
    (first.dev(), first.ino()) == (second.dev(), second.ino())
}

fn trusted_image(path: &str) -> io::Result<Metadata> {
    let image = fs::metadata(path)?;
    if !image.is_file() || image.uid() != 0 || image.mode() & 0o022 != 0 {
        return Err(invalid(
            "helper executable must be root-owned and protected",
        ));
    }
    Ok(image)
}

fn verify_root_helper(pid: u32) -> io::Result<()> {
    let peer = fs::metadata(format!("/proc/{pid}/exe"))?;
    let status = fs::read(format!("/proc/{pid}/status"))?;
    let root = status
        .split(|&b| b == b'\n')
        .find_map(|l| l.strip_prefix(b"Uid:"))
        .and_then(|ids| std::str::from_utf8(ids).ok())
        .is_some_and(|ids| ids.split_whitespace().eq(["0"; 4]));
    if !root || !same_file(&trusted_image("/proc/self/exe")?, &peer) {
        return Err(invalid(
            "trampoline and parent must be the same root helper",
        ));
    }
    Ok(())
}

// Keep the source descriptors above every fixed destination to avoid dup2 cycles.
fn source_fd(fd: &impl AsRawFd) -> io::Result<OwnedFd> {
    let raw = checked(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, NETNS + 1) })?;
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn nonblocking(file: &File) -> io::Result<()> {
    let flags = checked(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) })?;
    checked(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) })?;
    Ok(())
}

/// A verified child waiting for permission to exec. Dropping it withholds the
/// ACK and reaps it, including on failures while persisting the invocation.
pub(crate) struct Prepared {
    input: File,
    status: File,
    // Rust drops fields in order. Signal cancellation via EOF before reaping
    // so a trampoline blocked on its ACK always gets a chance to exit.
    child: ReapOnDrop,
}

struct ReapOnDrop(Option<Child>);

impl Drop for ReapOnDrop {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Prepared {
    pub(crate) fn id(&self) -> u32 {
        self.child.0.as_ref().expect("prepared child").id()
    }

    /// Return the child, including its standard streams, after the exec-status
    /// pipe closes. A failed exec returns the workload errno and reaps the child.
    pub(crate) fn start(mut self) -> io::Result<Child> {
        let deadline = Instant::now() + TIMEOUT;
        write_deadline(&self.input, b"A", deadline)?;
        wait_fd(&self.status, libc::POLLIN, deadline)?;
        let mut first = [0];
        if self.status.read(&mut first)? != 0 {
            return Err(self.reported_error(first[0], deadline));
        }
        Ok(self.child.0.take().expect("prepared child"))
    }

    fn reported_error(&self, mark: u8, deadline: Instant) -> io::Error {
        if mark != b'E' {
            return invalid("invalid trampoline status");
        }
        let mut errno = [0; 4];
        match read_deadline(&self.status, &mut errno, deadline) {
            Ok(()) => io::Error::from_raw_os_error(i32::from_be_bytes(errno)),
            Err(error) => error,
        }
    }

    fn expect(&self, mark: u8, deadline: Instant) -> io::Result<()> {
        let mut byte = [0];
        read_deadline(&self.status, &mut byte, deadline)?;
        if byte[0] != mark {
            return Err(self.reported_error(byte[0], deadline));
        }
        Ok(())
    }
}

pub(crate) fn prepare(
    peer: &PeerIdentity,
    namespace: &File,
    workload: &RunWorkload,
    [stdin, stdout, stderr]: [Stdio; 3],
) -> io::Result<Prepared> {
    let (uid, gid, groups) = peer.credentials();
    if uid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "workload requires a non-root peer",
        ));
    }
    let payload = serde_json::to_vec(&Launch {
        uid,
        gid,
        groups: groups.to_owned(),
        workload: workload.clone(),
    })?;
    if payload.len() > MAX_PRIVATE_FRAME {
        return Err(invalid("oversize trampoline payload"));
    }
    let (child_input, parent_input) = io::pipe()?;
    let (parent_status, child_status) = io::pipe()?;
    let input = File::from(OwnedFd::from(parent_input));
    let status = File::from(OwnedFd::from(parent_status));
    nonblocking(&input)?;
    nonblocking(&status)?;
    let sources = [
        source_fd(&child_input)?,
        source_fd(&child_status)?,
        source_fd(namespace)?,
    ];
    let fds = sources.each_ref().map(AsRawFd::as_raw_fd);
    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg(INTERNAL)
        .env_clear()
        .current_dir("/")
        .stdin(stdin)
        .stdout(stdout)
        .stderr(stderr);
    // SAFETY: all three sources remain owned until spawn returns. Only dup2
    // and errno access run here between fork and exec in the threaded helper.
    unsafe {
        cmd.pre_exec(move || {
            for (source, target) in fds.into_iter().zip([INPUT, STATUS, NETNS]) {
                checked(libc::dup2(source, target))?;
            }
            Ok(())
        });
    }
    peer.revalidate()?;
    let child = cmd.spawn()?;
    let waiting = Prepared {
        child: ReapOnDrop(Some(child)),
        input,
        status,
    };
    drop((sources, child_input, child_status));
    let deadline = Instant::now() + TIMEOUT;
    waiting.expect(b'H', deadline)?;
    verify_root_helper(waiting.id())?;
    write_deadline(
        &waiting.input,
        &(payload.len() as u32).to_be_bytes(),
        deadline,
    )?;
    write_deadline(&waiting.input, &payload, deadline)?;
    waiting.expect(b'R', deadline)?;
    verify_child(waiting.id(), namespace, peer)?;
    Ok(waiting)
}

pub(super) fn verify_child(pid: u32, namespace: &File, peer: &PeerIdentity) -> io::Result<()> {
    if !same_file(
        &namespace.metadata()?,
        &fs::metadata(format!("/proc/{pid}/ns/net"))?,
    ) {
        return Err(invalid("child did not enter the pinned namespace"));
    }
    let status = fs::read(format!("/proc/{pid}/status"))?;
    let (uid, gid, groups) = peer.credentials();
    require_unchanged_credentials(&status, uid, gid, groups)?;
    verify_privileges(&status)
}

fn verify_privileges(status: &[u8]) -> io::Result<()> {
    for field in [
        b"CapEff:".as_slice(),
        b"CapPrm:",
        b"CapInh:",
        b"CapBnd:",
        b"CapAmb:",
        b"NoNewPrivs:",
    ] {
        let expected = if field == b"NoNewPrivs:" {
            "1"
        } else {
            "0000000000000000"
        };
        let value = status
            .split(|&b| b == b'\n')
            .find_map(|line| line.strip_prefix(field))
            .and_then(|value| std::str::from_utf8(value).ok());
        if value.map(str::trim) != Some(expected) {
            return Err(invalid("child retained privileges"));
        }
    }
    Ok(())
}

fn private_pipe(fd: RawFd, access: libc::c_int) -> io::Result<File> {
    let path = format!("/proc/self/fd/{fd}");
    let meta = fs::metadata(&path)?;
    let link = fs::read_link(&path)?;
    let flags = checked(unsafe { libc::fcntl(fd, libc::F_GETFL) })?;
    if meta.mode() & libc::S_IFMT != libc::S_IFIFO
        || meta.uid() != 0
        || !link.as_os_str().as_bytes().starts_with(b"pipe:[")
        || flags & libc::O_ACCMODE != access
    {
        return Err(invalid("expected a private root-helper pipe"));
    }
    checked(unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) })?;
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(crate) fn enter() -> io::Result<()> {
    let parent = unsafe { libc::getppid() };
    verify_root_helper(parent as u32)?;
    if unsafe { libc::geteuid() } != 0 {
        return Err(invalid("root trampoline required"));
    }
    // A fresh, single-threaded image. Remove even unrelated non-CLOEXEC FDs.
    checked(unsafe { libc::syscall(libc::SYS_close_range, NETNS as u32 + 1, u32::MAX, 0) } as i32)?;
    let input = private_pipe(INPUT, libc::O_RDONLY)?;
    let mut status = private_pipe(STATUS, libc::O_WRONLY)?;
    if same_file(&input.metadata()?, &status.metadata()?) {
        return Err(invalid("aliased trampoline pipes"));
    }
    status.write_all(b"H")?;
    let result = run_child(input, &mut status, parent);
    if let Err(error) = &result {
        let mut report = [b'E'; 5];
        report[1..].copy_from_slice(&error.raw_os_error().unwrap_or(libc::EINVAL).to_be_bytes());
        let _ = status.write_all(&report);
    }
    result
}

fn run_child(mut input: File, status: &mut File, parent: i32) -> io::Result<()> {
    let mut size = [0; 4];
    input.read_exact(&mut size)?;
    let size = u32::from_be_bytes(size) as usize;
    if size > MAX_PRIVATE_FRAME {
        return Err(invalid("oversize trampoline payload"));
    }
    let mut frame = vec![0; size];
    input.read_exact(&mut frame)?;
    let launch: Launch = serde_json::from_slice(&frame)?;
    checked(unsafe { libc::setns(NETNS, libc::CLONE_NEWNET) })?;
    checked(unsafe { libc::close(NETNS) })?;
    drop_privileges(&launch)?;
    // Linux clears PDEATHSIG on credential changes. Close the parent-exit
    // race after arming it, while this process still holds the private pipes.
    prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as _)?;
    if unsafe { libc::getppid() } != parent {
        return Err(invalid("helper parent exited"));
    }
    if launch.workload.interactive {
        checked(unsafe { libc::setsid() })?;
        checked(unsafe { libc::ioctl(0, libc::TIOCSCTTY, 0) })?;
        checked(unsafe { libc::tcsetpgrp(0, libc::getpgrp()) })?;
    } else {
        checked(unsafe { libc::setpgid(0, 0) })?;
    }
    status.write_all(b"R")?;
    let mut ack = [0];
    input.read_exact(&mut ack)?;
    if ack != *b"A" {
        return Err(invalid("invalid launch acknowledgment"));
    }
    drop(input);
    exec_workload(&launch.workload)
}

fn prctl(option: i32, arg: libc::c_ulong) -> io::Result<()> {
    checked(unsafe {
        libc::prctl(
            option,
            arg,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    })?;
    Ok(())
}

fn drop_privileges(launch: &Launch) -> io::Result<()> {
    if launch.uid == 0 {
        return Err(invalid("workload requires a non-root UID"));
    }
    prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL as _)?;
    let last: u32 = fs::read_to_string("/proc/sys/kernel/cap_last_cap")?
        .trim()
        .parse()
        .map_err(|_| invalid("invalid kernel capability limit"))?;
    for cap in 0..=last {
        prctl(libc::PR_CAPBSET_DROP, cap.into())?;
    }
    let (uid, gid) = (launch.uid, launch.gid);
    checked(unsafe { libc::setgroups(launch.groups.len(), launch.groups.as_ptr()) })?;
    checked(unsafe { libc::setresgid(gid, gid, gid) })?;
    checked(unsafe { libc::setresuid(uid, uid, uid) })?;
    // Linux capability ABI v3: {version, pid}, followed by two words each
    // containing {effective, permitted, inheritable} for 64 capability bits.
    let header = [0x2008_0522_u32, 0];
    let data = [[0_u32; 3]; 2];
    checked(unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), data.as_ptr()) } as i32)?;
    prctl(libc::PR_SET_NO_NEW_PRIVS, 1)
}

fn exec_workload(run: &RunWorkload) -> io::Result<()> {
    // Access the supplied working directory, environment and executable only
    // after credential drop and the parent's namespace and capability checks.
    std::env::set_current_dir(&run.cwd)?;
    // Rust ignores SIGPIPE at startup. Restore normal pipeline behavior for
    // the fresh workload image, as std::process::Command does on spawn.
    if unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) } == libc::SIG_ERR {
        return Err(io::Error::last_os_error());
    }
    let args = run
        .argv
        .iter()
        .map(|s| CString::new(s.as_str()))
        .collect::<Result<Vec<_>, _>>()?;
    let program = run.argv.first().ok_or_else(|| invalid("empty argv"))?;
    let env = run
        .env
        .iter()
        .map(|(k, v)| CString::new(format!("{k}={v}")))
        .collect::<Result<Vec<_>, _>>()?;
    let pointers = |values: &[CString]| {
        values
            .iter()
            .map(|v| v.as_ptr())
            .chain(std::iter::once(std::ptr::null()))
            .collect::<Vec<_>>()
    };
    let argv = pointers(&args);
    let envp = pointers(&env);
    let exec = |path: &Path| -> io::Result<()> {
        let path = CString::new(path.as_os_str().as_bytes())?;
        unsafe { libc::execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
        Err(io::Error::last_os_error())
    };
    if program.contains('/') {
        return exec(Path::new(program));
    }
    // execvp can invoke /bin/sh on ENOEXEC. Perform PATH lookup with execve
    // directly so an executable without a valid image or shebang fails closed.
    let path = run
        .env
        .iter()
        .find(|(k, _)| k == "PATH")
        .map_or("/bin:/usr/bin", |(_, v)| v.as_str());
    let mut errno = libc::ENOENT;
    for dir in std::env::split_paths(path) {
        let error = exec(&dir.join(program)).unwrap_err();
        match error.raw_os_error() {
            Some(libc::ENOENT | libc::ENOTDIR) => (),
            Some(libc::EACCES) => errno = libc::EACCES,
            _ => return Err(error),
        }
    }
    Err(io::Error::from_raw_os_error(errno))
}

#[test]
fn verification_requires_every_capability_set_and_no_new_privs() {
    let fields = [
        "CapInh:",
        "CapPrm:",
        "CapEff:",
        "CapBnd:",
        "CapAmb:",
        "NoNewPrivs:",
    ];
    let status = fields.map(|k| {
        format!(
            "{k}\t{}",
            if k == "NoNewPrivs:" {
                "1"
            } else {
                "0000000000000000"
            }
        )
    });
    verify_privileges(status.join("\n").as_bytes()).unwrap();
    for (i, field) in fields.iter().enumerate() {
        let mut modified = status.clone();
        modified[i].clear();
        assert!(verify_privileges(modified.join("\n").as_bytes()).is_err());
        modified[i] = format!(
            "{field}\t{}",
            if *field == "NoNewPrivs:" {
                "0"
            } else {
                "0000000000000001"
            }
        );
        assert!(verify_privileges(modified.join("\n").as_bytes()).is_err());
    }
}

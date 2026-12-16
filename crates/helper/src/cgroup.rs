//! Per-invocation cgroup-v2 containment for helper-launched workloads.
//!
//! A process group is insufficient here: a workload can call `setsid()` and
//! escape it. The helper is run in a delegated systemd cgroup subtree and
//! moves the blocked trampoline into a private child cgroup before permitting
//! exec. The cgroup is emptied before the endpoint namespace is removed.

use std::{
    ffi::CString,
    fs, io,
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::MetadataExt,
        io::AsRawFd,
    },
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

const EMPTY_TIMEOUT: Duration = Duration::from_secs(5);

fn context(error: io::Error, operation: &str) -> io::Error {
    io::Error::new(error.kind(), format!("{operation}: {error}"))
}

fn decode_mount_field(field: &str) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(field.len());
    let mut bytes = field.as_bytes().iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        if byte == b'\\' {
            let digits: Vec<_> = bytes.clone().take(3).collect();
            if digits.len() == 3 && digits.iter().all(u8::is_ascii_digit) {
                let value = (digits[0] - b'0') * 64 + (digits[1] - b'0') * 8 + digits[2] - b'0';
                for _ in 0..3 {
                    bytes.next();
                }
                decoded.push(value);
                continue;
            }
        }
        decoded.push(byte);
    }
    decoded
}

fn cgroup_v2_mount() -> io::Result<PathBuf> {
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    for line in mounts.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        if right.split_ascii_whitespace().next() != Some("cgroup2") {
            continue;
        }
        let mountpoint = left
            .split_ascii_whitespace()
            .nth(4)
            .ok_or_else(|| io::Error::other("invalid cgroup v2 mountinfo entry"))?;
        let path = PathBuf::from(std::ffi::OsString::from_vec(decode_mount_field(mountpoint)));
        if path.is_absolute() {
            return Ok(path);
        }
    }
    Err(io::Error::other(
        "local vnet run requires a cgroup v2 mount",
    ))
}

pub(crate) struct RunCgroup {
    path: PathBuf,
}

impl RunCgroup {
    #[cfg(test)]
    pub(crate) fn empty_for_test() -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "vnet-helper-cgroup-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir(&path).expect("create test cgroup directory");
        fs::write(path.join("cgroup.kill"), b"").expect("create fake cgroup.kill");
        fs::write(path.join("cgroup.events"), b"populated 0\n").expect("create fake cgroup.events");
        Self { path }
    }

    /// Create a private workload cgroup below this helper's delegated cgroup
    /// and move the still-blocked trampoline into it.
    pub(crate) fn attach(pid: u32, invocation_id: &str) -> io::Result<Self> {
        let root = cgroup_v2_mount()?;
        // cgroup.events and cgroup.kill are defined for non-root cgroups, so
        // validate them on the newly created invocation child below.
        for file in ["cgroup.controllers", "cgroup.procs"] {
            let path = root.join(file);
            if !path.exists() {
                return Err(io::Error::other(format!(
                    "local vnet run requires a delegated cgroup v2 hierarchy; missing {}",
                    path.display()
                )));
            }
        }

        let membership = fs::read_to_string("/proc/self/cgroup")
            .map_err(|error| context(error, "cannot read helper cgroup membership"))?;
        let relative = membership
            .lines()
            .find_map(|line| line.strip_prefix("0::"))
            .ok_or_else(|| io::Error::other("helper is not in a unified cgroup v2 hierarchy"))?;
        let relative = relative.trim_matches('/');
        if !relative.is_empty()
            && relative
                .split('/')
                .any(|part| part == ".." || part.is_empty())
        {
            return Err(io::Error::other("invalid helper cgroup path"));
        }
        let parent = if relative.is_empty() {
            root.clone()
        } else {
            root.join(relative)
        };
        let parent = fs::canonicalize(parent)
            .map_err(|error| context(error, "cannot resolve helper cgroup path"))?;
        let canonical_root = fs::canonicalize(root)
            .map_err(|error| context(error, "cannot resolve cgroup v2 mount"))?;
        if !parent.starts_with(&canonical_root)
            || fs::metadata(&parent)
                .map_err(|error| context(error, "cannot inspect helper cgroup"))?
                .uid()
                != 0
        {
            return Err(io::Error::other("helper cgroup escaped cgroup v2 mount"));
        }

        if invocation_id.len() != 36
            || !invocation_id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
        {
            return Err(io::Error::other("invalid workload invocation identifier"));
        }
        let path = parent.join(format!("vnet-run-{invocation_id}"));
        let path_c = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::other("invalid workload cgroup path"))?;
        if unsafe { libc::mkdir(path_c.as_ptr(), 0o700) } < 0 {
            let error = io::Error::last_os_error();
            return Err(io::Error::new(
                error.kind(),
                format!(
                    "cannot create delegated workload cgroup at {}: {error}",
                    path.display()
                ),
            ));
        }
        let result = (|| {
            if !path.join("cgroup.kill").exists() || !path.join("cgroup.events").exists() {
                return Err(io::Error::other(
                    "local vnet run requires non-root cgroup.events and kernel cgroup.kill support (Linux 5.14 or newer)",
                ));
            }
            let membership = fs::OpenOptions::new()
                .write(true)
                .open(path.join("cgroup.procs"))
                .map_err(|error| context(error, "cannot open workload cgroup.procs"))?;
            let pid = format!("{pid}\n");
            // cgroup.procs accepts one PID per write. Keep the digits and
            // newline in a single syscall rather than a formatter that could
            // split the value across writes.
            let written =
                unsafe { libc::write(membership.as_raw_fd(), pid.as_ptr().cast(), pid.len()) };
            if written < 0 {
                return Err(context(
                    io::Error::last_os_error(),
                    "cannot move trampoline into workload cgroup",
                ));
            }
            if written as usize != pid.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short write moving trampoline into workload cgroup",
                ));
            }
            Ok(())
        })();
        if let Err(error) = result {
            let _ = fs::remove_dir(&path);
            return Err(error);
        }
        Ok(Self { path })
    }

    /// Kill every process in the invocation, including descendants that have
    /// created new sessions, then wait until the kernel reports the cgroup is
    /// empty. Call this before cleaning the vNET endpoint.
    pub(crate) fn terminate_and_wait(&self) -> io::Result<()> {
        fs::write(self.path.join("cgroup.kill"), b"1")?;
        let deadline = Instant::now() + EMPTY_TIMEOUT;
        loop {
            let events = fs::read_to_string(self.path.join("cgroup.events"))?;
            if events.lines().any(|line| line == "populated 0") {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "workload cgroup remained populated after cgroup.kill",
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    pub(crate) fn remove(self) -> io::Result<()> {
        self.terminate_and_wait()?;
        #[cfg(test)]
        for entry in fs::read_dir(&self.path)? {
            fs::remove_file(entry?.path())?;
        }
        fs::remove_dir(&self.path)
    }
}

impl Drop for RunCgroup {
    fn drop(&mut self) {
        // Best effort for pre-exec failures. Once a workload has started,
        // supervise() explicitly checks this operation before endpoint cleanup.
        let _ = fs::write(self.path.join("cgroup.kill"), b"1");
        if fs::read_to_string(self.path.join("cgroup.events"))
            .is_ok_and(|events| events.lines().any(|line| line == "populated 0"))
        {
            let _ = fs::remove_dir(&self.path);
        }
    }
}

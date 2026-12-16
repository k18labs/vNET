//! Cross-process hierarchical token buckets for policy-decision capture.
//!
//! Each call opens a trusted 0600 state file, takes `flock(LOCK_EX|LOCK_NB)`,
//! refills the host and network buckets from CLOCK_BOOTTIME, and commits the
//! state only while holding the lock. Any unsafe state or lock contention is
//! reported as suppression (`false`); audit collection never waits on a peer.

use std::{
    ffi::CString,
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
};

const MAGIC: &[u8; 8] = b"VNRLIM01";
const VERSION: u32 = 1;
const FIXED_HEADER: usize = 8 + 4 + 16 + 4 + 4 + 4 + 4 + 8 + 8 + 4;
const ENTRY_SIZE: usize = 32 + 8 + 8 + 8;
const MAX_NETWORKS_HARD: usize = 4096;
const IDLE_PRUNE_NS: u64 = 24 * 60 * 60 * 1_000_000_000;
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

/// Cross-process host and per-network event limiter.
///
/// Construct one value and share it among collectors. Separate values opened
/// on the same trusted path coordinate through `flock`, including across
/// helper and agent processes. `try_take` is intentionally fail-closed for
/// audit records: `false` means the event should be suppressed.
#[derive(Clone, Debug)]
pub struct SharedRateLimit {
    path: PathBuf,
    host_rate: u32,
    host_burst: u32,
    network_rate: u32,
    network_burst: u32,
    max_networks: usize,
}

#[derive(Clone, Debug, PartialEq)]
struct Bucket {
    tokens: f64,
    last_ns: u64,
    last_used_ns: u64,
}

#[derive(Clone, Debug, PartialEq)]
struct State {
    boot_id: [u8; 16],
    host_tokens: f64,
    host_last_ns: u64,
    networks: Vec<([u8; 32], Bucket)>,
}

impl SharedRateLimit {
    /// Create a limiter configuration. File validation happens on each
    /// `try_take`; an unavailable or unsafe state file suppresses the event.
    pub fn new(
        path: impl Into<PathBuf>,
        host_rate_per_second: u32,
        host_burst: u32,
        network_rate_per_second: u32,
        network_burst: u32,
        max_networks: usize,
    ) -> io::Result<Self> {
        if host_rate_per_second == 0
            || host_burst == 0
            || network_rate_per_second == 0
            || network_burst == 0
            || max_networks == 0
            || max_networks > MAX_NETWORKS_HARD
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid rate-limit configuration",
            ));
        }
        Ok(Self {
            path: path.into(),
            host_rate: host_rate_per_second,
            host_burst,
            network_rate: network_rate_per_second,
            network_burst,
            max_networks,
        })
    }

    /// Atomically consume one host token and one token for `network`.
    /// Returns false on a quota limit, file contention, unsafe/corrupt state,
    /// clock failure, or a full network map.
    pub fn try_take(&self, network: &str) -> bool {
        if network.is_empty() || network.len() > 256 || network.chars().any(char::is_control) {
            return false;
        }
        self.try_take_inner(network)
    }

    fn try_take_inner(&self, network: &str) -> bool {
        let network_id = sha256(network.as_bytes());
        let Ok(mut file) = open_state_file(&self.path) else {
            return false;
        };
        // SAFETY: flock only observes the valid descriptor and never waits.
        let lock = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if lock != 0 {
            return false;
        }
        // Take both samples after acquiring the lock so this process cannot
        // commit an older timestamp after a peer has already committed newer
        // state.
        let result = (|| {
            let boot_id =
                read_boot_id().ok_or_else(|| io::Error::other("could not read boot ID"))?;
            let now_ns =
                boottime_ns().ok_or_else(|| io::Error::other("could not read BOOTTIME"))?;
            self.update_locked(&mut file, network_id, boot_id, now_ns)
        })();
        // SAFETY: this descriptor holds the exclusive flock acquired above.
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
        result.unwrap_or(false)
    }

    fn update_locked(
        &self,
        file: &mut File,
        network_id: [u8; 32],
        boot_id: [u8; 16],
        now_ns: u64,
    ) -> io::Result<bool> {
        if file.metadata()?.len() as usize > FIXED_HEADER + MAX_NETWORKS_HARD * ENTRY_SIZE {
            return Ok(false);
        }
        let mut bytes = Vec::new();
        file.seek(SeekFrom::Start(0))?;
        file.read_to_end(&mut bytes)?;
        let mut state = if bytes.is_empty() {
            State {
                boot_id,
                host_tokens: f64::from(self.host_burst),
                host_last_ns: now_ns,
                networks: Vec::new(),
            }
        } else {
            let Some((
                stored,
                stored_host_rate,
                stored_host_burst,
                stored_net_rate,
                stored_net_burst,
            )) = decode(&bytes)
            else {
                return Ok(false);
            };
            if stored.boot_id == boot_id {
                if stored_host_rate != self.host_rate
                    || stored_host_burst != self.host_burst
                    || stored_net_rate != self.network_rate
                    || stored_net_burst != self.network_burst
                {
                    return Ok(false);
                }
                stored
            } else {
                State {
                    boot_id,
                    host_tokens: f64::from(self.host_burst),
                    host_last_ns: now_ns,
                    networks: Vec::new(),
                }
            }
        };

        refill(
            &mut state.host_tokens,
            &mut state.host_last_ns,
            self.host_rate,
            self.host_burst,
            now_ns,
        );
        state
            .networks
            .retain(|(_, bucket)| now_ns.saturating_sub(bucket.last_used_ns) < IDLE_PRUNE_NS);
        let index = match state.networks.iter().position(|(id, _)| *id == network_id) {
            Some(index) => index,
            None if state.networks.len() < self.max_networks => {
                state.networks.push((
                    network_id,
                    Bucket {
                        tokens: f64::from(self.network_burst),
                        last_ns: now_ns,
                        last_used_ns: now_ns,
                    },
                ));
                state.networks.len() - 1
            }
            None => {
                let encoded = encode(
                    &state,
                    self.host_rate,
                    self.host_burst,
                    self.network_rate,
                    self.network_burst,
                );
                file.seek(SeekFrom::Start(0))?;
                file.write_all(&encoded)?;
                file.set_len(encoded.len() as u64)?;
                return Ok(false);
            }
        };
        let bucket = &mut state.networks[index].1;
        refill(
            &mut bucket.tokens,
            &mut bucket.last_ns,
            self.network_rate,
            self.network_burst,
            now_ns,
        );
        bucket.last_used_ns = bucket.last_used_ns.max(now_ns);

        // Refill state is retained even when one bucket rejects. Crucially,
        // neither bucket loses a token unless both have one.
        let accepted = state.host_tokens >= 1.0 && bucket.tokens >= 1.0;
        if accepted {
            state.host_tokens -= 1.0;
            bucket.tokens -= 1.0;
        }
        let encoded = encode(
            &state,
            self.host_rate,
            self.host_burst,
            self.network_rate,
            self.network_burst,
        );
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&encoded)?;
        file.set_len(encoded.len() as u64)?;
        Ok(accepted)
    }
}

fn refill(tokens: &mut f64, last_ns: &mut u64, rate: u32, burst: u32, now_ns: u64) {
    if now_ns < *last_ns {
        // Preserve the newer timestamp: a later call must not count elapsed
        // time from a regressed sample a second time.
        return;
    }
    let elapsed = now_ns - *last_ns;
    *tokens = (*tokens + elapsed as f64 * f64::from(rate) / 1_000_000_000.0).min(f64::from(burst));
    *last_ns = now_ns;
}

fn open_state_file(path: &Path) -> io::Result<File> {
    let mut components = path.components().peekable();
    let mut directory = if path.is_absolute() {
        open_directory(Path::new("/"))?
    } else {
        open_directory(Path::new("."))?
    };
    let mut name = None;
    while let Some(component) = components.next() {
        match component {
            std::path::Component::RootDir if path.is_absolute() => {}
            std::path::Component::CurDir if !path.is_absolute() && name.is_none() => {}
            std::path::Component::Normal(part) if components.peek().is_some() => {
                let create_if_missing =
                    components.peek().is_some() && components.clone().count() == 1;
                // The only directory we create is the requested final parent,
                // e.g. /run/vnet. Ancestor directories must already be trusted.
                directory = match open_directory_at(&directory, part) {
                    Ok(next) => next,
                    Err(error) if create_if_missing && error.kind() == io::ErrorKind::NotFound => {
                        mkdir_at(&directory, part, 0o700)?;
                        open_directory_at(&directory, part)?
                    }
                    Err(error) => return Err(error),
                };
            }
            std::path::Component::Normal(part) => name = Some(part.to_os_string()),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "limiter path contains unsupported component",
                ));
            }
        }
    }
    let name = name.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "limiter state path has no filename",
        )
    })?;
    // Root-owned sticky directories such as /tmp are allowed while traversing
    // ancestors, but the final state directory must be private to its owner.
    validate_directory(&directory, false)?;
    let c_name = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in limiter filename"))?;
    // SAFETY: c_name is NUL terminated and directory is an open directory fd.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a newly owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o600
        || metadata.nlink() != 1
        || metadata.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe limiter state file",
        ));
    }
    Ok(file)
}

fn open_directory(path: &Path) -> io::Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in directory path"))?;
    // SAFETY: c_path is NUL terminated and open returns a new descriptor.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: open returned a newly owned descriptor.
    let directory = unsafe { OwnedFd::from_raw_fd(fd) };
    validate_directory(&directory, true)?;
    Ok(directory)
}

fn open_directory_at(parent: &OwnedFd, name: &std::ffi::OsStr) -> io::Result<OwnedFd> {
    let c_name = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in directory name"))?;
    // SAFETY: c_name is NUL terminated and parent is an open directory fd.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a newly owned descriptor.
    let directory = unsafe { OwnedFd::from_raw_fd(fd) };
    validate_directory(&directory, true)?;
    Ok(directory)
}

fn mkdir_at(parent: &OwnedFd, name: &std::ffi::OsStr, mode: u32) -> io::Result<()> {
    let c_name = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in directory name"))?;
    // SAFETY: c_name is NUL terminated and parent is an open directory fd.
    if unsafe { libc::mkdirat(parent.as_raw_fd(), c_name.as_ptr(), mode) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn validate_directory(directory: &OwnedFd, allow_sticky_root: bool) -> io::Result<()> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat writes the complete stat structure for this valid fd.
    if unsafe { libc::fstat(directory.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstat succeeded and initialized the structure.
    let stat = unsafe { stat.assume_init() };
    let mode = stat.st_mode;
    let owner = stat.st_uid;
    let safe_owner = owner == unsafe { libc::geteuid() } || owner == 0;
    let sticky_root = allow_sticky_root && owner == 0 && mode & 0o1000 != 0;
    if mode & libc::S_IFMT != libc::S_IFDIR || !safe_owner || (mode & 0o022 != 0 && !sticky_root) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "untrusted limiter directory",
        ));
    }
    Ok(())
}

fn boottime_ns() -> Option<u64> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` points to writable storage for clock_gettime.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut now) } != 0
        || now.tv_sec < 0
        || now.tv_nsec < 0
    {
        return None;
    }
    (now.tv_sec as u64)
        .checked_mul(1_000_000_000)?
        .checked_add(now.tv_nsec as u64)
}

fn read_boot_id() -> Option<[u8; 16]> {
    let text = std::fs::read_to_string(BOOT_ID_PATH).ok()?;
    let mut compact = [0u8; 32];
    let mut index = 0;
    for byte in text.trim().bytes() {
        if byte == b'-' {
            continue;
        }
        if !byte.is_ascii_hexdigit() || index == compact.len() {
            return None;
        }
        compact[index] = byte.to_ascii_lowercase();
        index += 1;
    }
    if index != compact.len() {
        return None;
    }
    let mut result = [0u8; 16];
    for (i, pair) in compact.as_chunks::<2>().0.iter().enumerate() {
        result[i] = (hex(pair[0])? << 4) | hex(pair[1])?;
    }
    Some(result)
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn sha256(input: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(input).into()
}

fn encode(
    state: &State,
    host_rate: u32,
    host_burst: u32,
    network_rate: u32,
    network_burst: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(FIXED_HEADER + state.networks.len() * ENTRY_SIZE);
    out.extend_from_slice(MAGIC);
    put_u32(&mut out, VERSION);
    out.extend_from_slice(&state.boot_id);
    put_u32(&mut out, host_rate);
    put_u32(&mut out, host_burst);
    put_u32(&mut out, network_rate);
    put_u32(&mut out, network_burst);
    put_u64(&mut out, state.host_last_ns);
    put_f64(&mut out, state.host_tokens);
    put_u32(&mut out, state.networks.len() as u32);
    for (id, bucket) in &state.networks {
        out.extend_from_slice(id);
        put_f64(&mut out, bucket.tokens);
        put_u64(&mut out, bucket.last_ns);
        put_u64(&mut out, bucket.last_used_ns);
    }
    out
}

fn decode(bytes: &[u8]) -> Option<(State, u32, u32, u32, u32)> {
    if bytes.len() < FIXED_HEADER || &bytes[..8] != MAGIC {
        return None;
    }
    let mut at = 8;
    if take_u32(bytes, &mut at)? != VERSION {
        return None;
    }
    let boot_id = take(bytes, &mut at, 16)?.try_into().ok()?;
    let host_rate = take_u32(bytes, &mut at)?;
    let host_burst = take_u32(bytes, &mut at)?;
    let network_rate = take_u32(bytes, &mut at)?;
    let network_burst = take_u32(bytes, &mut at)?;
    let host_last_ns = take_u64(bytes, &mut at)?;
    let host_tokens = take_f64(bytes, &mut at)?;
    let count = take_u32(bytes, &mut at)? as usize;
    if count > MAX_NETWORKS_HARD
        || bytes.len() != FIXED_HEADER + count * ENTRY_SIZE
        || host_rate == 0
        || host_burst == 0
        || network_rate == 0
        || network_burst == 0
        || !valid_tokens(host_tokens, host_burst)
    {
        return None;
    }
    let mut networks = Vec::with_capacity(count);
    for _ in 0..count {
        let id = take(bytes, &mut at, 32)?.try_into().ok()?;
        let tokens = take_f64(bytes, &mut at)?;
        let last_ns = take_u64(bytes, &mut at)?;
        let last_used_ns = take_u64(bytes, &mut at)?;
        if !valid_tokens(tokens, network_burst) || last_used_ns < last_ns {
            return None;
        }
        if networks.iter().any(|(existing, _)| existing == &id) {
            return None;
        }
        networks.push((
            id,
            Bucket {
                tokens,
                last_ns,
                last_used_ns,
            },
        ));
    }
    Some((
        State {
            boot_id,
            host_tokens,
            host_last_ns,
            networks,
        },
        host_rate,
        host_burst,
        network_rate,
        network_burst,
    ))
}

fn valid_tokens(tokens: f64, burst: u32) -> bool {
    tokens.is_finite() && tokens >= 0.0 && tokens <= f64::from(burst)
}
fn put_u32(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(&n.to_le_bytes());
}
fn put_u64(out: &mut Vec<u8>, n: u64) {
    out.extend_from_slice(&n.to_le_bytes());
}
fn put_f64(out: &mut Vec<u8>, n: f64) {
    put_u64(out, n.to_bits());
}
fn take<'a>(bytes: &'a [u8], at: &mut usize, len: usize) -> Option<&'a [u8]> {
    let end = at.checked_add(len)?;
    let value = bytes.get(*at..end)?;
    *at = end;
    Some(value)
}
fn take_u32(bytes: &[u8], at: &mut usize) -> Option<u32> {
    Some(u32::from_le_bytes(take(bytes, at, 4)?.try_into().ok()?))
}
fn take_u64(bytes: &[u8], at: &mut usize) -> Option<u64> {
    Some(u64::from_le_bytes(take(bytes, at, 8)?.try_into().ok()?))
}
fn take_f64(bytes: &[u8], at: &mut usize) -> Option<f64> {
    Some(f64::from_bits(take_u64(bytes, at)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        process::Command,
        sync::{
            Arc, Barrier,
            atomic::{AtomicU64, Ordering},
        },
        thread,
    };

    static NEXT_TEMP_DIR: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vnet-shared-rate-{label}-{}-{}-{}",
            unsafe { libc::geteuid() },
            std::process::id(),
            NEXT_TEMP_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn hierarchy_refills_and_network_rejection_does_not_consume_host_token() {
        let dir = temp_dir("hierarchy");
        let path = dir.join("state");
        let limiter = SharedRateLimit::new(&path, 1, 2, 1, 1, 8).unwrap();
        assert!(limiter.try_take("net-a"));
        assert!(!limiter.try_take("net-a")); // network bucket is empty
        assert!(limiter.try_take("net-b")); // host token was not consumed by rejection
        assert!(!limiter.try_take("net-c")); // aggregate host bucket is now empty
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn decoder_rejects_corrupt_or_duplicate_network_entries() {
        let state = State {
            boot_id: [3; 16],
            host_tokens: 1.0,
            host_last_ns: 50,
            networks: vec![],
        };
        let bytes = encode(&state, 10, 10, 5, 5);
        assert!(decode(&bytes).is_some());
        assert!(decode(b"corrupt").is_none());

        let duplicated = State {
            networks: vec![
                (
                    [7; 32],
                    Bucket {
                        tokens: 1.0,
                        last_ns: 50,
                        last_used_ns: 50
                    }
                );
                2
            ],
            ..state
        };
        assert!(decode(&encode(&duplicated, 10, 10, 5, 5)).is_none());
    }

    #[test]
    fn refill_uses_elapsed_boottime_and_regression_grants_no_tokens() {
        let mut tokens = 0.0;
        let mut last_ns = 1_000_000_000;
        refill(&mut tokens, &mut last_ns, 2, 5, 2_500_000_000);
        assert_eq!(tokens, 3.0);
        assert_eq!(last_ns, 2_500_000_000);

        refill(&mut tokens, &mut last_ns, 2, 5, 2_000_000_000);
        assert_eq!(tokens, 3.0);
        assert_eq!(last_ns, 2_500_000_000);

        refill(&mut tokens, &mut last_ns, 2, 5, 3_000_000_000);
        assert_eq!(tokens, 4.0);
        assert_eq!(last_ns, 3_000_000_000);
    }

    #[test]
    fn prior_boot_resets_buckets_before_comparing_rate_configuration() {
        let dir = temp_dir("boot-reset");
        let path = dir.join("state");
        let old_state = State {
            boot_id: [1; 16],
            host_tokens: 0.0,
            host_last_ns: 90,
            networks: vec![(
                sha256(b"net-a"),
                Bucket {
                    tokens: 0.0,
                    last_ns: 90,
                    last_used_ns: 90,
                },
            )],
        };
        let mut old_file = open_state_file(&path).unwrap();
        old_file.write_all(&encode(&old_state, 1, 1, 1, 1)).unwrap();
        drop(old_file);
        let limiter = SharedRateLimit::new(&path, 2, 3, 4, 5, 8).unwrap();
        let mut file = open_state_file(&path).unwrap();
        assert!(
            limiter
                .update_locked(&mut file, sha256(b"net-a"), [2; 16], 100)
                .unwrap()
        );
        let (state, host_rate, host_burst, net_rate, net_burst) =
            decode(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!((host_rate, host_burst, net_rate, net_burst), (2, 3, 4, 5));
        assert_eq!(state.boot_id, [2; 16]);
        assert_eq!(state.host_tokens, 2.0);
        assert_eq!(state.networks[0].1.tokens, 4.0);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn file_backed_instances_share_host_quota() {
        let dir = temp_dir("sharing");
        let path = dir.join("state");
        let _ = std::fs::remove_file(&path);
        let first = SharedRateLimit::new(&path, 1, 1, 10, 10, 8).unwrap();
        let second = SharedRateLimit::new(&path, 1, 1, 10, 10, 8).unwrap();
        assert!(first.try_take("net-a"));
        assert!(!second.try_take("net-b"));
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn subprocess_observes_shared_host_quota_for_different_network() {
        const CHILD: &str = "VNET_SHARED_RATE_LIMIT_CHILD";
        const STATE: &str = "VNET_SHARED_RATE_LIMIT_STATE";
        const MARKER: &str = "VNET_SHARED_RATE_LIMIT_COMPLETED";
        if std::env::var_os(CHILD).is_some() {
            let path = PathBuf::from(std::env::var_os(STATE).unwrap());
            let child = SharedRateLimit::new(path, 1, 1, 10, 10, 8).unwrap();
            assert!(!child.try_take("net-child"));
            std::fs::write(std::env::var_os(MARKER).unwrap(), b"completed").unwrap();
            return;
        }

        let dir = temp_dir("subprocess");
        let path = dir.join("state");
        let marker = dir.join("child-completed");
        let boot_id = read_boot_id().unwrap();
        let persisted = State {
            boot_id,
            host_tokens: 0.0,
            // A future timestamp prevents refill regardless of child startup
            // delay; refill preserves this timestamp on a regressed sample.
            host_last_ns: u64::MAX,
            networks: vec![],
        };
        let mut state_file = open_state_file(&path).unwrap();
        state_file
            .write_all(&encode(&persisted, 1, 1, 10, 10))
            .unwrap();
        drop(state_file);

        let status = Command::new(std::env::current_exe().unwrap())
            // libtest's display name omits the crate prefix, so use its
            // function-name substring filter instead of a module-qualified
            // --exact match.
            .arg("subprocess_observes_shared_host_quota_for_different_network")
            .arg("--nocapture")
            .env(CHILD, "1")
            .env(STATE, &path)
            .env(MARKER, &marker)
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(std::fs::read(&marker).unwrap(), b"completed");
        std::fs::remove_file(&marker).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn flock_contention_suppresses_without_waiting() {
        let dir = temp_dir("lock");
        let path = dir.join("state");
        let limiter = SharedRateLimit::new(&path, 10, 10, 10, 10, 8).unwrap();
        let held = open_state_file(&path).unwrap();
        assert_eq!(
            unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        assert!(!limiter.try_take("net-a"));
        assert_eq!(unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_UN) }, 0);
        assert!(limiter.try_take("net-a"));
        drop(held);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn concurrent_instances_never_exceed_shared_burst() {
        let dir = temp_dir("race");
        let path = dir.join("state");
        let barrier = Arc::new(Barrier::new(3));
        let mut joins = Vec::new();
        for network in ["net-a", "net-b"] {
            let limiter = SharedRateLimit::new(&path, 1, 5, 10, 10, 8).unwrap();
            let barrier = Arc::clone(&barrier);
            joins.push(thread::spawn(move || {
                barrier.wait();
                (0..20).filter(|_| limiter.try_take(network)).count()
            }));
        }
        barrier.wait();
        let accepted: usize = joins.into_iter().map(|j| j.join().unwrap()).sum();
        assert!(accepted <= 5);
        let _ = std::fs::remove_file(&path);
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn network_map_is_bounded_and_refuses_new_network_when_full() {
        let dir = temp_dir("cap");
        let path = dir.join("state");
        let limiter = SharedRateLimit::new(&path, 10, 10, 10, 10, 1).unwrap();
        assert!(limiter.try_take("net-a"));
        assert!(!limiter.try_take("net-b"));
        let bytes = std::fs::read(&path).unwrap();
        let (state, _, _, _, _) = decode(&bytes).unwrap();
        assert_eq!(state.networks.len(), 1);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn creates_missing_runtime_directory_with_private_permissions() {
        let base = temp_dir("runtime-parent");
        let dir = base.join("run-vnet");
        let path = dir.join("state");
        let limiter = SharedRateLimit::new(&path, 1, 1, 1, 1, 1).unwrap();
        assert!(limiter.try_take("net-a"));
        assert_eq!(
            std::fs::symlink_metadata(&dir).unwrap().mode() & 0o777,
            0o700
        );
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
        std::fs::remove_dir(&base).unwrap();
    }

    #[test]
    fn refuses_symlink_and_unsafe_ancestor_paths() {
        let base = temp_dir("unsafe-path");
        let real = base.join("real");
        std::fs::create_dir(&real).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(open_state_file(&link.join("state")).is_err());

        let unsafe_ancestor = base.join("writable");
        std::fs::create_dir(&unsafe_ancestor).unwrap();
        std::fs::set_permissions(
            &unsafe_ancestor,
            std::os::unix::fs::PermissionsExt::from_mode(0o777),
        )
        .unwrap();
        assert!(open_state_file(&unsafe_ancestor.join("nested").join("state")).is_err());
        std::fs::set_permissions(
            &unsafe_ancestor,
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        std::fs::remove_dir(&unsafe_ancestor).unwrap();
        std::fs::remove_file(link).unwrap();
        std::fs::remove_dir(real).unwrap();
        std::fs::remove_dir(base).unwrap();
    }
}

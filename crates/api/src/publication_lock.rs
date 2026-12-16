use std::{
    fs::{File, OpenOptions},
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    thread,
    time::{Duration, Instant},
};

const PUBLICATION_LOCK_RETRY_WINDOW: Duration = Duration::from_secs(5);
const PUBLICATION_LOCK_RETRY_INITIAL: Duration = Duration::from_millis(5);
const PUBLICATION_LOCK_RETRY_MAX: Duration = Duration::from_millis(100);

/// Serializes the source-store changes and snapshot publication of one controller.
#[derive(Clone, Default)]
pub struct PublicationLock {
    local: Arc<Mutex<()>>,
    path: Option<PathBuf>,
    group_gid: Option<u32>,
}

/// Closing the file releases the OS lock, including when a daemon exits.
/// The persistent lock file must never be unlinked between publications.
pub struct PublicationGuard<'a> {
    _file: Option<File>,
    _local: MutexGuard<'a, ()>,
}

impl PublicationLock {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path: Some(path),
            ..Self::default()
        }
    }

    /// Resolve the controller database to the same stable sidecar lock path
    /// used by the daemon and direct CLI writers.
    pub fn database_path(database: &Path) -> io::Result<PathBuf> {
        let mut database = database.canonicalize()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if database.metadata()?.nlink() != 1 {
                return Err(io::Error::other(
                    "controller database has multiple hard links",
                ));
            }
        }
        database.as_mut_os_string().push(".publication.lock");
        Ok(database)
    }

    pub fn for_database(database: &Path) -> io::Result<Self> {
        Ok(Self::new(Self::database_path(database)?))
    }

    /// Use a root-owned, operator-group lock file beside a provisioned database.
    /// The database directory must be root-owned, setgid, and writable only by this group.
    #[cfg(unix)]
    pub fn for_database_in_group(database: &Path, gid: u32) -> io::Result<Self> {
        Ok(Self {
            path: Some(Self::database_path(database)?),
            group_gid: Some(gid),
            ..Self::default()
        })
    }

    pub fn acquire(&self) -> io::Result<PublicationGuard<'_>> {
        let local = self
            .local
            .lock()
            .map_err(|_| io::Error::other("publication mutex poisoned"))?;
        let file = self
            .path
            .as_deref()
            .map(|path| lock_file(path, self.group_gid))
            .transpose()?;
        Ok(PublicationGuard {
            _file: file,
            _local: local,
        })
    }

    /// Retry short-lived cross-process contention for synchronous CLI callers.
    /// API request handlers should use `acquire` so they can return promptly.
    pub fn acquire_with_retry(&self) -> io::Result<PublicationGuard<'_>> {
        let deadline = Instant::now() + PUBLICATION_LOCK_RETRY_WINDOW;
        let mut delay = PUBLICATION_LOCK_RETRY_INITIAL;
        loop {
            match self.acquire() {
                Ok(guard) => return Ok(guard),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(error);
                    }
                    thread::sleep(delay.min(remaining));
                    delay = delay.saturating_mul(2).min(PUBLICATION_LOCK_RETRY_MAX);
                }
                Err(error) => return Err(error),
            }
        }
    }
}

#[cfg(unix)]
fn lock_file(path: &Path, group_gid: Option<u32>) -> io::Result<File> {
    use std::os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    };
    use std::path::Component;

    if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
        return Err(io::Error::other(
            "expected an absolute publication lock path",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing lock directory"))?;
    // Validate from the root down. In a trusted sticky directory (e.g. /tmp),
    // another user cannot replace the next component once its owner is verified.
    let uid = unsafe { libc::geteuid() };
    for dir in parent.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let meta = std::fs::symlink_metadata(dir)?;
        let group_parent_ok = group_gid.is_some_and(|gid| {
            dir == parent && meta.uid() == 0 && meta.gid() == gid && meta.mode() & 0o7777 == 0o2770
        });
        let regular_parent_ok = (meta.uid() == uid || meta.uid() == 0)
            && (meta.mode() & 0o022 == 0 || meta.mode() & 0o1000 != 0);
        if !meta.is_dir() || (!group_parent_ok && !regular_parent_ok) {
            return Err(io::Error::other("untrusted publication lock directory"));
        }
    }
    let file = if let Some(gid) = group_gid {
        if uid == 0 {
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o660)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
                .open(path)
            {
                Ok(file) => {
                    if unsafe { libc::fchown(file.as_raw_fd(), 0, gid) } != 0
                        || unsafe { libc::fchmod(file.as_raw_fd(), 0o660) } != 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    file
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
                    .open(path)?,
                Err(error) => return Err(error),
            }
        } else {
            OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
                .open(path)?
        }
    } else {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)?
    };
    let meta = file.metadata()?;
    let trusted_file = if let Some(gid) = group_gid {
        meta.uid() == 0 && meta.gid() == gid && meta.mode() & 0o7777 == 0o660
    } else {
        meta.uid() == uid && meta.mode() & 0o7777 == 0o600
    };
    if !meta.is_file() || !trusted_file || meta.nlink() != 1 {
        return Err(io::Error::other("untrusted publication lock file"));
    }
    // The workspace MSRV predates std::fs::File::try_lock.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

#[cfg(windows)]
fn lock_file(path: &Path, _group_gid: Option<u32>) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;

    // An exclusive open denies readers, writers, and deletion until handle close.
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(path)
}

#[cfg(not(any(unix, windows)))]
fn lock_file(_: &Path, _group_gid: Option<u32>) -> io::Result<File> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "publication locking is unsupported",
    ))
}

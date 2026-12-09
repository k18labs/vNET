use std::{
    fs::{File, OpenOptions},
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
};

/// Serializes the source-store changes and snapshot publication of one controller.
#[derive(Clone, Default)]
pub struct PublicationLock {
    local: Arc<Mutex<()>>,
    path: Option<PathBuf>,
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

    pub fn acquire(&self) -> io::Result<PublicationGuard<'_>> {
        let local = self
            .local
            .lock()
            .map_err(|_| io::Error::other("publication mutex poisoned"))?;
        let file = self.path.as_deref().map(lock_file).transpose()?;
        Ok(PublicationGuard {
            _file: file,
            _local: local,
        })
    }
}

#[cfg(unix)]
fn lock_file(path: &Path) -> io::Result<File> {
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
        if !meta.is_dir()
            || (meta.uid() != uid && meta.uid() != 0)
            || (meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0)
        {
            return Err(io::Error::other("untrusted publication lock directory"));
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != uid || meta.nlink() != 1 || meta.mode() & 0o7777 != 0o600 {
        return Err(io::Error::other("untrusted publication lock file"));
    }
    // The workspace MSRV predates std::fs::File::try_lock.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

#[cfg(windows)]
fn lock_file(path: &Path) -> io::Result<File> {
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
fn lock_file(_: &Path) -> io::Result<File> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "publication locking is unsupported",
    ))
}

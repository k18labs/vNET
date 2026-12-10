use std::{
    fs, io,
    mem::{size_of, size_of_val},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::Path,
};

#[derive(Debug)]
pub(crate) struct PeerIdentity {
    pid: libc::pid_t,
    pidfd: OwnedFd,
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
    netns: NamespaceId,
}

impl PeerIdentity {
    pub(crate) fn credentials(&self) -> (u32, u32, &[u32]) {
        (self.uid, self.gid, &self.groups)
    }

    pub(crate) fn capture(stream: &UnixStream, allowed_uids: &[u32]) -> io::Result<Self> {
        let cred = peer_credentials(stream)?;
        if !allowed_uids.contains(&cred.uid) || cred.pid <= 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "peer UID or PID is not allowed",
            ));
        }
        let pidfd = peer_pidfd(stream)?;
        require_live_peer(&pidfd)?;
        let groups = peer_groups(stream)?;
        let netns = NamespaceId::read(format!("/proc/{}/ns/net", cred.pid))?;
        require_host_netns(netns, NamespaceId::read("/proc/self/ns/net")?)?;
        // Confirm that the numeric procfs path was read while the socket peer was alive.
        require_live_peer(&pidfd)?;
        Ok(Self {
            pid: cred.pid,
            pidfd,
            uid: cred.uid,
            gid: cred.gid,
            groups,
            netns,
        })
    }

    pub(crate) fn revalidate(&self) -> io::Result<()> {
        require_live_peer(&self.pidfd)?;
        let proc_dir = format!("/proc/{}", self.pid);
        let peer = NamespaceId::read(format!("{proc_dir}/ns/net"))?;
        require_host_netns(peer, NamespaceId::read("/proc/self/ns/net")?)?;
        require_host_netns(peer, self.netns)?;
        let status = fs::read(format!("{proc_dir}/status"))?;
        require_unchanged_credentials(&status, self.uid, self.gid, &self.groups)?;
        require_live_peer(&self.pidfd)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NamespaceId {
    dev: u64,
    ino: u64,
}

impl NamespaceId {
    fn read(path: impl AsRef<Path>) -> io::Result<Self> {
        let metadata = fs::metadata(path)?;
        Ok(Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
        })
    }
}

fn peer_credentials(stream: &UnixStream) -> io::Result<libc::ucred> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: cred is a writable ucred and len is its buffer size.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<libc::ucred>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid peer credentials",
        ));
    }
    Ok(cred)
}

fn peer_pidfd(stream: &UnixStream) -> io::Result<OwnedFd> {
    let mut raw: libc::c_int = -1;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: raw is a writable file descriptor-sized buffer.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&mut raw as *mut libc::c_int).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid peer pidfd");
    if raw < 0 {
        return Err(invalid());
    }
    // SAFETY: SO_PEERPIDFD returns a new, owned pidfd associated with this socket peer.
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw) };
    if len as usize != size_of::<libc::c_int>() {
        return Err(invalid());
    }
    Ok(pidfd)
}

fn peer_groups(stream: &UnixStream) -> io::Result<Vec<libc::gid_t>> {
    let mut groups = vec![0; 32];
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid peer groups");
    loop {
        let mut len = size_of_val(groups.as_slice()) as libc::socklen_t;
        // SAFETY: groups contains len writable bytes and is aligned for gid_t.
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERGROUPS,
                groups.as_mut_ptr().cast(),
                &mut len,
            )
        };
        let count = len as usize / size_of::<libc::gid_t>();
        if !(len as usize).is_multiple_of(size_of::<libc::gid_t>()) {
            return Err(invalid());
        }
        if result == 0 {
            if count > groups.len() {
                return Err(invalid());
            }
            groups.truncate(count);
            return Ok(groups);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ERANGE) {
            return Err(error);
        }
        if count <= groups.len() {
            return Err(invalid());
        }
        // SO_PEERGROUPS reports the required length on ERANGE.
        groups.resize(count, 0);
    }
}

fn require_live_peer(pidfd: &OwnedFd) -> io::Result<()> {
    let mut descriptor = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: descriptor is a writable pollfd for the lifetime of the call.
    if unsafe { libc::poll(&mut descriptor, 1, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if descriptor.revents != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "peer process has exited",
        ));
    }
    Ok(())
}

fn require_host_netns(peer: NamespaceId, expected: NamespaceId) -> io::Result<()> {
    if peer != expected {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "peer network namespace differs from the expected host namespace",
        ));
    }
    Ok(())
}

pub(crate) fn require_unchanged_credentials(
    status: &[u8],
    uid: u32,
    gid: u32,
    groups: &[u32],
) -> io::Result<()> {
    // Linux reports real, effective, saved, and filesystem IDs in that order.
    if status_ids(status, b"Uid:")? != [uid; 4]
        || status_ids(status, b"Gid:")? != [gid; 4]
        || status_ids(status, b"Groups:")? != groups
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "live peer credentials differ from the authenticated socket credentials",
        ));
    }
    Ok(())
}

fn status_ids(status: &[u8], label: &[u8]) -> io::Result<Vec<u32>> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid peer procfs status");
    let ids = status
        .split(|&byte| byte == b'\n')
        .find_map(|line| line.strip_prefix(label))
        .ok_or_else(invalid)?;
    std::str::from_utf8(ids)
        .map_err(|_| invalid())?
        .split_ascii_whitespace()
        .map(|id| id.parse().map_err(|_| invalid()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &[u8] = b"Name:\tclient\nUid:\t1000\t1000\t1000\t1000\nGid:\t1001\t1001\t1001\t1001\nGroups:\t27 1001 \n";

    #[test]
    fn capture_denies_a_uid_outside_the_allowlist() {
        let (server, _client) = UnixStream::pair().unwrap();
        let uid = unsafe { libc::geteuid() };
        let error = PeerIdentity::capture(&server, &[uid.wrapping_add(1)]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn capture_and_revalidation_accept_a_live_unchanged_peer() {
        let (server, _client) = UnixStream::pair().unwrap();
        let uid = unsafe { libc::geteuid() };
        match PeerIdentity::capture(&server, &[uid]) {
            Ok(peer) => peer.revalidate().unwrap(),
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EACCES) | Some(libc::ENOPROTOOPT)
                ) =>
            {
                eprintln!("skipping socket peer credential test: {error}");
            }
            Err(error) => panic!("peer authentication unexpectedly failed: {error}"),
        }
    }

    #[test]
    fn exited_peer_is_rejected() {
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            unsafe { libc::_exit(0) }
        }
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, child, 0) as i32 };
        assert!(fd >= 0);
        // SAFETY: pidfd_open returned an owned descriptor.
        let pidfd = unsafe { OwnedFd::from_raw_fd(fd) };
        assert_eq!(
            unsafe { libc::waitpid(child, std::ptr::null_mut(), 0) },
            child
        );
        assert_eq!(
            require_live_peer(&pidfd).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn host_namespace_requires_matching_device_and_inode() {
        let host = NamespaceId { dev: 4, ino: 71 };
        require_host_netns(host, host).unwrap();
        for peer in [
            NamespaceId { dev: 5, ino: 71 },
            NamespaceId { dev: 4, ino: 72 },
        ] {
            assert_eq!(
                require_host_netns(peer, host).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }

    #[test]
    fn revalidation_rejects_changes_to_uid_gid_or_groups() {
        require_unchanged_credentials(STATUS, 1000, 1001, &[27, 1001]).unwrap();
        for (uid, gid, groups) in [
            (1009, 1001, &[27, 1001][..]),
            (1000, 1009, &[27, 1001][..]),
            (1000, 1001, &[1001][..]),
            (1000, 1001, &[27, 1001, 1002][..]),
        ] {
            assert_eq!(
                require_unchanged_credentials(STATUS, uid, gid, groups)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }

    #[test]
    fn revalidation_checks_saved_and_filesystem_ids() {
        let status = b"Uid:\t1000\t1000\t0\t1000\nGid:\t1001\t1001\t1001\t1001\nGroups:\t\n";
        assert_eq!(
            require_unchanged_credentials(status, 1000, 1001, &[])
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        let status = b"Uid:\t1000\t1000\t1000\t1000\nGid:\t1001\t1001\t1001\t0\nGroups:\t\n";
        assert_eq!(
            require_unchanged_credentials(status, 1000, 1001, &[])
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn revalidation_accepts_empty_groups_but_requires_the_status_field() {
        let status =
            b"Name:\tbad-utf8-\xff\nUid:\t1000\t1000\t1000\t1000\nGid:\t1001\t1001\t1001\t1001\n";
        assert_eq!(
            require_unchanged_credentials(status, 1000, 1001, &[])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let status = [status.as_slice(), b"Groups:\t\n"].concat();
        require_unchanged_credentials(&status, 1000, 1001, &[]).unwrap();
    }
}

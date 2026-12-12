//! Root-owned creation receipts tie an unpredictable link alias to the actual
//! namespace inodes present when vNET created the tunnel and its UDP socket.
use super::{LinuxBackend, ObservedRoute, invalid};
use crate::{OverlayContext, SocketNamespace};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

const DIRECTORY: &str = "/run/vnet-overlay-owners";

#[cfg(unix)]
pub(super) fn namespace_id(namespace: Option<&str>) -> io::Result<String> {
    use std::os::unix::fs::MetadataExt;
    let path = namespace
        .map(|name| Path::new("/run/netns").join(name))
        .unwrap_or_else(|| PathBuf::from("/proc/self/ns/net"));
    let st = fs::metadata(path)?;
    Ok(format!("{}:{}", st.dev(), st.ino()))
}
#[cfg(not(unix))]
pub(super) fn namespace_id(_: Option<&str>) -> io::Result<String> {
    Err(io::Error::other("WireGuard namespaces require Linux"))
}

pub(super) fn verify_root(context: &OverlayContext) -> io::Result<()> {
    if context.socket_namespace() == &SocketNamespace::Root
        && namespace_identity("/proc/thread-self/net/netlink")?
            != namespace_identity("/proc/1/net/netlink")?
    {
        return Err(invalid(
            "run reconciliation from the host root network namespace",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::InterfaceName;

    #[test]
    fn root_socket_scope_compares_netlink_proc_entries_without_ptrace() {
        let context = OverlayContext::new(InterfaceName::new("wg-test").unwrap(), None, 254)
            .with_socket_namespace(SocketNamespace::Root);
        verify_root(&context).unwrap();
    }
}

#[cfg(unix)]
fn namespace_identity(path: &str) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::metadata(path)?;
    Ok((metadata.dev(), metadata.ino()))
}

// sysfs assigns an inode to the netdevice object. Interface names and ifindices
// alone can both be reused when an interface is replaced.
pub(super) fn link_object(context: &OverlayContext) -> io::Result<u64> {
    let mut cmd = LinuxBackend::command(context, "stat");
    cmd.args([
        "-Lc",
        "%i",
        &format!("/sys/class/net/{}", context.interface().as_str()),
    ]);
    LinuxBackend::checked_text(cmd)?
        .trim()
        .parse()
        .map_err(|_| invalid("invalid interface object inode"))
}

fn path(context: &OverlayContext) -> PathBuf {
    let scope = context
        .namespace()
        .map(|n| format!("ns-{n}"))
        .unwrap_or_else(|| "current".into());
    let name = if context.owner().is_some() {
        format!("{scope}.membership")
    } else {
        format!("{scope}.link-{}", context.interface().as_str())
    };
    Path::new(DIRECTORY).join(name)
}
fn check_directory() -> io::Result<()> {
    let st = fs::symlink_metadata(DIRECTORY)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if st.uid() != 0 || st.mode() & 0o022 != 0 {
            return Err(invalid("untrusted interface ownership directory"));
        }
    }
    if !st.is_dir() {
        return Err(invalid("invalid interface ownership directory"));
    }
    Ok(())
}
fn create_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(path) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            result => result,
        }
    }
    #[cfg(not(unix))]
    {
        match fs::create_dir(path) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            result => result,
        }
    }
}
pub(super) fn read(context: &OverlayContext) -> io::Result<Option<Value>> {
    let read_file = || {
        check_directory()?;
        let path = path(context);
        let st = fs::symlink_metadata(&path)?;
        if !st.is_file() {
            return Err(invalid("invalid interface ownership file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if st.uid() != 0 || st.mode() & 0o022 != 0 {
                return Err(invalid("untrusted interface ownership file"));
            }
        }
        fs::read(path)
    };
    match read_file() {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(io::Error::other),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
pub(super) fn new_record(context: &OverlayContext) -> io::Result<Value> {
    verify_root(context)?;
    let uuid = fs::read_to_string("/proc/sys/kernel/random/uuid")?;
    Ok(json!({
        "interface": context.interface().as_str(),
        "owner": context.owner().map(ToString::to_string),
        "target": namespace_id(context.namespace())?,
        "socket": namespace_id(LinuxBackend::socket_namespace(context))?,
        "alias": format!("vnet-overlay:{}", uuid.trim())
    }))
}
pub(super) fn write(context: &OverlayContext, record: &Value) -> io::Result<()> {
    create_directory(Path::new(DIRECTORY))?;
    check_directory()?;
    let path = path(context);
    let nonce = fs::read_to_string("/proc/sys/kernel/random/uuid")?;
    let tmp = path.with_extension(format!("new-{}", nonce.trim()));
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    let result = (|| {
        file.write_all(&serde_json::to_vec(record)?)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        fs::File::open(DIRECTORY)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
pub(super) fn check_other_interface(context: &OverlayContext) -> io::Result<()> {
    if let Some(record) = read(context)? {
        let other = record["interface"]
            .as_str()
            .ok_or_else(|| invalid("invalid interface ownership record"))?;
        if record["target"] == namespace_id(context.namespace())?
            && other != context.interface().as_str()
            && LinuxBackend::interface_is_up(context.namespace(), other)?.is_some()
        {
            return Err(invalid("network already has an owned overlay interface"));
        }
    }
    Ok(())
}
pub(super) struct VerifiedReceipt {
    record: Value,
    pub(super) pending: BTreeSet<ObservedRoute>,
}

impl VerifiedReceipt {
    pub(super) fn forget_route(
        self,
        context: &OverlayContext,
        route: &ObservedRoute,
    ) -> io::Result<()> {
        if self.pending.contains(route) {
            let mut remaining = self.pending.clone();
            remaining.remove(route);
            return self.store_pending(context, remaining);
        }
        Ok(())
    }

    pub(super) fn store_pending(
        mut self,
        context: &OverlayContext,
        pending: BTreeSet<ObservedRoute>,
    ) -> io::Result<()> {
        if pending == self.pending {
            return Ok(());
        }
        self.record["pending_legacy_cleanup"] = serde_json::to_value(pending)?;
        write(context, &self.record)
    }
}

pub(super) fn verify_link(context: &OverlayContext) -> io::Result<Value> {
    verify_root(context)?;
    let record = read(context)?.ok_or_else(|| invalid("missing interface ownership record"))?;
    let mut cmd = LinuxBackend::command(context, "ip");
    cmd.args([
        "-j",
        "-d",
        "link",
        "show",
        "dev",
        context.interface().as_str(),
    ]);
    let link: Vec<Value> = serde_json::from_str(&LinuxBackend::checked_text(cmd)?)?;
    if !link.first().is_some_and(|row| {
        row["linkinfo"]["info_kind"] == "wireguard"
            && row["ifalias"].is_string()
            && row["ifalias"] == record["alias"]
    }) || record["object"] != link_object(context)?
        || record["target"] != namespace_id(context.namespace())?
        || record["socket"] != namespace_id(LinuxBackend::socket_namespace(context))?
        || record["owner"] != json!(context.owner().map(ToString::to_string))
        || record["interface"] != context.interface().as_str()
    {
        return Err(invalid("interface ownership or socket namespace mismatch"));
    }
    Ok(record)
}

pub(super) fn verify(context: &OverlayContext) -> io::Result<VerifiedReceipt> {
    let record = verify_link(context)?;
    // Older receipts predate the journal and have no pending routes. A
    // present, malformed field must never silently become an empty journal.
    let mut pending = BTreeSet::new();
    if let Some(value) = record.get("pending_legacy_cleanup") {
        pending = serde_json::from_value(value.clone())
            .map_err(|_| invalid("invalid pending legacy route cleanup record"))?;
        if serde_json::to_value(&pending)? != *value
            || pending.iter().any(|route: &ObservedRoute| {
                &route.device != context.interface()
                    || route.table != context.route_table()
                    || route.prefix != route.prefix.trunc()
                    || !route.legacy()
                    || !route.direct_unicast()
            })
        {
            return Err(invalid("invalid pending legacy route cleanup identity"));
        }
    }
    Ok(VerifiedReceipt { record, pending })
}

#[cfg(all(test, unix))]
mod owner_directory_tests {
    use super::*;
    use std::{
        os::unix::fs::PermissionsExt,
        sync::atomic::{AtomicU64, Ordering},
    };

    #[test]
    fn created_ownership_directory_is_private_even_with_group_umask() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "vnet-overlay-owners-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        create_directory(&path).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        fs::remove_dir(path).unwrap();
    }
}

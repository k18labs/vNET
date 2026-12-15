//! Root-owned creation receipts tie an unpredictable link alias to the actual
//! namespace inodes present when vNET created the tunnel and its UDP socket.
use super::{LinuxBackend, ObservedRoute, invalid};
use crate::{OverlayContext, SocketNamespace};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Read, Write},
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
    fn creation_records_reject_incomplete_or_ambiguous_identities() {
        let valid = json!({"state":"creating", "interface":"wg-test", "owner":null,
            "target":"4:5","socket":"4:6","index":123,"group":456,
            "alias":"vnet-overlay:1fcebc80-c5a8-4615-9579-a2dc5dbaa637"});
        assert!(intent(&valid).unwrap().is_some());
        for (key, value) in [
            ("state", json!("unknown")),
            ("index", json!(-1)),
            ("group", json!(0)),
            ("alias", json!("vnet-overlay:")),
            ("object", json!(123)),
        ] {
            let mut damaged = valid.clone();
            damaged[key] = value;
            assert!(intent(&damaged).is_err());
        }
        let mut missing_owner = valid;
        missing_owner.as_object_mut().unwrap().remove("owner");
        assert!(intent(&missing_owner).is_err());
    }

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
fn open_record(context: &OverlayContext) -> io::Result<fs::File> {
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
    fs::File::open(path)
}

fn locked_record(context: &OverlayContext, exclusive: bool) -> io::Result<fs::File> {
    // A writer can replace the name while a reader waits on the old inode.
    // Reopen in that case so the caller observes the current journal.
    loop {
        let file = open_record(context)?;
        if exclusive {
            file.lock()?;
        } else {
            file.lock_shared()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let opened = file.metadata()?;
            let named = fs::symlink_metadata(path(context))?;
            if (opened.dev(), opened.ino()) != (named.dev(), named.ino()) {
                continue;
            }
        }
        return Ok(file);
    }
}

pub(super) fn read(context: &OverlayContext) -> io::Result<Option<Value>> {
    let file = match locked_record(context, false) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    serde_json::from_reader(file)
        .map(Some)
        .map_err(io::Error::other)
}

// A utility can outlive its reconciler and issue a late netlink or sysctl
// write. Give it the locked journal descriptor for its entire lifetime so
// the next reconciler waits before inspecting state or withdrawing authority.
// The normal network writer lock still serializes complete reconciliations.
pub(super) fn mutation_guard(context: &OverlayContext) -> io::Result<fs::File> {
    locked_record(context, true)
}

pub(super) fn run_mutation(
    context: &OverlayContext,
    mut command: std::process::Command,
) -> io::Result<()> {
    command.stdin(mutation_guard(context)?);
    LinuxBackend::checked(command)
}

// An intent occupies the receipt's existing journal slot. One atomic rename
// publishes either state, including recovery after a process dies mid-write.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreationIntent {
    state: CreationState,
    interface: String,
    owner: Option<String>,
    target: String,
    socket: String,
    index: i32,
    group: i32,
    alias: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum CreationState {
    Creating,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Location {
    Missing,
    SocketUnmarked,
    SocketMarked,
    TargetMarked,
}

pub(super) fn intent(record: &Value) -> io::Result<Option<CreationIntent>> {
    if record.get("state").is_none() {
        return Ok(None);
    }
    let intent: CreationIntent = serde_json::from_value(record.clone())
        .map_err(|_| invalid("invalid WireGuard creation intent"))?;
    if serde_json::to_value(&intent)? != *record
        || intent.index <= 0
        || intent.group <= 0
        || !valid_alias(&intent.alias)
    {
        return Err(invalid("invalid WireGuard creation identity"));
    }
    Ok(Some(intent))
}

fn valid_alias(alias: &str) -> bool {
    alias.strip_prefix("vnet-overlay:").is_some_and(|uuid| {
        uuid.len() == 36
            && uuid.bytes().enumerate().all(|(i, c)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    c == b'-'
                } else {
                    c.is_ascii_hexdigit()
                }
            })
    })
}

fn random_id() -> io::Result<i32> {
    let mut random = fs::File::open("/dev/urandom")?;
    loop {
        let mut bytes = [0; 4];
        random.read_exact(&mut bytes)?;
        let id = i32::from_ne_bytes(bytes) & i32::MAX;
        if id != 0 {
            return Ok(id);
        }
    }
}

pub(super) fn clear(context: &OverlayContext) -> io::Result<()> {
    let _previous = locked_record(context, true)?;
    fs::remove_file(path(context))?;
    fs::File::open(DIRECTORY)?.sync_all()
}

impl CreationIntent {
    pub(super) fn new(context: &OverlayContext) -> io::Result<Self> {
        verify_root(context)?;
        Ok(Self {
            state: CreationState::Creating,
            interface: context.interface().as_str().into(),
            owner: context.owner().map(ToString::to_string),
            target: namespace_id(context.namespace())?,
            socket: namespace_id(LinuxBackend::socket_namespace(context))?,
            index: random_id()?,
            group: random_id()?,
            alias: format!(
                "vnet-overlay:{}",
                fs::read_to_string("/proc/sys/kernel/random/uuid")?.trim()
            ),
        })
    }

    fn inspect_at(&self, namespace: Option<&str>) -> io::Result<Option<Value>> {
        let mut cmd = LinuxBackend::command_in(namespace, "ip");
        cmd.args(["-N", "-d", "-j", "link", "show", "dev", &self.interface]);
        let out = LinuxBackend::output(cmd)?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.trim() == format!("Device \"{}\" does not exist.", self.interface) {
                return Ok(None);
            }
            return Err(super::command_error(out));
        }
        let rows: Vec<Value> = serde_json::from_slice(&out.stdout)?;
        match rows.as_slice() {
            [row]
                if row["ifname"] == self.interface
                    && row["linkinfo"]["info_kind"] == "wireguard" =>
            {
                Ok(Some(row.clone()))
            }
            _ => Err(invalid("unexpected device at WireGuard creation name")),
        }
    }

    fn matches_creation_ids(&self, row: &Value) -> bool {
        row["ifindex"] == self.index
            && (row["group"].as_str().and_then(|g| g.parse::<i32>().ok()) == Some(self.group)
                || row["group"] == self.group)
    }

    pub(super) fn locate(&self, context: &OverlayContext) -> io::Result<Location> {
        verify_root(context)?;
        let socket_ns = LinuxBackend::socket_namespace(context);
        if self.interface != context.interface().as_str()
            || self.owner != context.owner().map(ToString::to_string)
            || self.target != namespace_id(context.namespace())?
            || self.socket != namespace_id(socket_ns)?
        {
            return Err(invalid("WireGuard creation intent scope mismatch"));
        }
        let same = self.socket == self.target;
        let socket = self.inspect_at(socket_ns)?;
        let target = if same {
            None
        } else {
            self.inspect_at(context.namespace())?
        };
        match (socket, target) {
            (None, None) => Ok(Location::Missing),
            (Some(row), None) if self.matches_creation_ids(&row) => {
                if row.get("ifalias").is_none() {
                    Ok(Location::SocketUnmarked)
                } else if row["ifalias"] == self.alias {
                    Ok(if same {
                        Location::TargetMarked
                    } else {
                        Location::SocketMarked
                    })
                } else {
                    Err(invalid("WireGuard creation alias mismatch"))
                }
            }
            (None, Some(row))
                if self.matches_creation_ids(&row) && row["ifalias"] == self.alias =>
            {
                Ok(Location::TargetMarked)
            }
            _ => Err(invalid(
                "WireGuard creation identity mismatch or ambiguous location; verify support for requested ifindex and link group",
            )),
        }
    }

    pub(super) fn create(&self, context: &OverlayContext) -> io::Result<()> {
        write(context, &serde_json::to_value(self)?)?;
        #[cfg(test)]
        creation_checkpoint("before-create");
        let mut add = LinuxBackend::command_in(LinuxBackend::socket_namespace(context), "ip");
        add.args([
            "link",
            "add",
            "dev",
            &self.interface,
            "index",
            &self.index.to_string(),
            "group",
            &self.group.to_string(),
            "type",
            "wireguard",
        ]);
        run_mutation(context, add).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("WireGuard create with requested ifindex/group failed: {e}"),
            )
        })?;
        #[cfg(test)]
        creation_checkpoint("after-create");
        Ok(())
    }

    pub(super) fn rollback(&self, context: &OverlayContext) -> io::Result<()> {
        let record = read(context)?
            .ok_or_else(|| invalid("creation journal disappeared before rollback"))?;
        if record.get("state").is_some() {
            if record != serde_json::to_value(self)? {
                return Err(invalid("creation intent changed before rollback"));
            }
            self.retire(context)
        } else {
            let receipt = verify_link(context)?;
            if receipt["alias"] != self.alias {
                return Err(invalid("creation receipt changed before rollback"));
            }
            LinuxBackend::delete_link(context, context.namespace(), &self.interface)
        }
    }

    pub(super) fn retire(&self, context: &OverlayContext) -> io::Result<()> {
        let location = self.locate(context)?;
        if location != Location::Missing {
            let namespace = if location == Location::TargetMarked {
                context.namespace()
            } else {
                LinuxBackend::socket_namespace(context)
            };
            LinuxBackend::delete_link(context, namespace, &self.interface)?;
        }
        clear(context)
    }

    pub(super) fn finish(&self, context: &OverlayContext) -> io::Result<()> {
        let mut location = self.locate(context)?;
        let socket = LinuxBackend::socket_namespace(context);
        if location == Location::SocketUnmarked {
            let mut mark = LinuxBackend::command_in(socket, "ip");
            mark.args(["link", "set", "dev", &self.interface, "alias", &self.alias]);
            run_mutation(context, mark)?;
            #[cfg(test)]
            creation_checkpoint("after-alias");
            location = self.locate(context)?;
        }
        if location == Location::SocketMarked {
            let mut mov = LinuxBackend::command_in(socket, "ip");
            mov.args([
                "link",
                "set",
                "dev",
                &self.interface,
                "netns",
                context.namespace().unwrap_or("1"),
            ]);
            // iproute2 releases shipped with Ubuntu 22.04 reject `index` on
            // `link set`, even though newer releases accept it for namespace
            // moves. Linux preserves the existing ifindex when it is free in
            // the destination namespace; locate() verifies that the kernel
            // retained the requested identity before publishing a receipt.
            run_mutation(context, mov)?;
            #[cfg(test)]
            creation_checkpoint("after-move");
            location = self.locate(context)?;
        }
        if location != Location::TargetMarked {
            return Err(invalid(
                "expected marked WireGuard interface in target namespace",
            ));
        }
        let record = json!({
            "interface": self.interface, "owner": self.owner, "target": self.target,
            "socket": self.socket, "alias": self.alias, "object": link_object(context)?,
        });
        write(context, &record)?;
        #[cfg(test)]
        creation_checkpoint("after-receipt");
        Ok(())
    }
}

#[cfg(test)]
fn creation_checkpoint(stage: &str) {
    if std::env::var("VNET_TEST_WG_CRASH").as_deref() == Ok(stage) {
        std::process::Command::new("kill")
            .args(["-KILL", &std::process::id().to_string()])
            .status()
            .unwrap();
        panic!("failed to terminate test process");
    }
}

pub(super) fn write(context: &OverlayContext, record: &Value) -> io::Result<()> {
    create_directory(Path::new(DIRECTORY))?;
    check_directory()?;
    let _previous = match locked_record(context, true) {
        Ok(file) => Some(file),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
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

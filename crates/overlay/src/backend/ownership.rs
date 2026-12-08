//! Root-owned creation receipts tie an unpredictable link alias to the actual
//! namespace inodes present when vNET created the tunnel and its UDP socket.
use super::{LinuxBackend, invalid};
use crate::{OverlayContext, SocketNamespace};
use serde_json::{Value, json};
use std::{
    fs, io,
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
        && fs::read_link("/proc/self/ns/net")? != fs::read_link("/proc/1/ns/net")?
    {
        return Err(invalid(
            "run reconciliation from the host root network namespace",
        ));
    }
    Ok(())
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
pub(super) fn read(context: &OverlayContext) -> io::Result<Option<Value>> {
    match check_directory().and_then(|()| fs::read(path(context))) {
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
    fs::create_dir_all(DIRECTORY)?;
    check_directory()?;
    let path = path(context);
    let tmp = path.with_extension(format!("new-{}", std::process::id()));
    fs::write(&tmp, serde_json::to_vec(record)?)?;
    fs::rename(tmp, path)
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
pub(super) fn verify(context: &OverlayContext) -> io::Result<()> {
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
    Ok(())
}

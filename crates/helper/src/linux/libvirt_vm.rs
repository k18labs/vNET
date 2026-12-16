//! vNET serializes inspection and mutation under the publication and network locks.
//! Operators must serialize external libvirt start/stop and interface edits with
//! these operations. The libvirt connection is used only for inspection.
use super::{Service, current_desired_state, map_writer_error, validate_desired_state};
use std::{
    collections::HashMap,
    io,
    process::{Command, Output},
};
use vnet_controller::{DesiredState, PresentState, StoreError};
use vnet_core::{Endpoint, EndpointAttachment};
use vnet_dataplane::NetworkWriter;
use vnet_helper_protocol::{
    ProtocolError, Receipt, VmAttach, VmDetach, VmEndpointReceipt, valid_domain_uuid, valid_mac,
};

#[derive(Debug)]
pub(super) struct LibvirtDomainState {
    active: bool,
    interfaces: Vec<LibvirtInterface>,
}

#[derive(Debug)]
struct LibvirtInterface {
    tap_name: Option<String>,
    mac: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum VmAttachError {
    DomainAbsent,
    InspectionFailed,
}

impl From<VmAttachError> for ProtocolError {
    fn from(error: VmAttachError) -> Self {
        match error {
            VmAttachError::DomainAbsent => Self::VmDomainAbsent,
            VmAttachError::InspectionFailed => Self::VmInspectionFailed,
        }
    }
}

impl LibvirtDomainState {
    fn check_attach(&self, mac: &str, existing_tap: Option<&str>) -> Result<(), ProtocolError> {
        if self.active {
            return Err(ProtocolError::VmDomainActive);
        }
        let mut matching_interface = false;
        for iface in &self.interfaces {
            let same_mac = iface
                .mac
                .as_ref()
                .is_some_and(|m| m.eq_ignore_ascii_case(mac));
            let same_tap = existing_tap.is_some() && iface.tap_name.as_deref() == existing_tap;
            if same_mac || same_tap {
                if !(same_mac && same_tap) || matching_interface {
                    return Err(ProtocolError::VmInterfaceInUse);
                }
                matching_interface = true;
            }
        }
        Ok(())
    }

    fn check_detach(&self, tap: &str, mac: &str) -> Result<(), ProtocolError> {
        if self.active {
            return Err(ProtocolError::VmDomainActive);
        }
        if self.interfaces.iter().any(|i| {
            i.tap_name.as_deref() == Some(tap)
                || i.mac.as_ref().is_some_and(|m| m.eq_ignore_ascii_case(mac))
        }) {
            return Err(ProtocolError::VmInterfaceInUse);
        }
        Ok(())
    }
}

pub(super) fn inspect_system_domain(
    domain_uuid: &str,
) -> Result<LibvirtDomainState, VmAttachError> {
    inspect_with(domain_uuid, |program, args| {
        run_bounded(
            Command::new(program).args(args).env("LC_ALL", "C"),
            std::time::Duration::from_secs(30),
        )
    })
}

const MAX_VIRSH_OUTPUT: usize = 1024 * 1024;

fn read_command_output(
    child: &mut std::process::Child,
    deadline: std::time::Instant,
) -> io::Result<[Vec<u8>; 2]> {
    use std::{
        fs::File,
        io::Read,
        os::fd::{AsRawFd, OwnedFd},
        time::Instant,
    };
    let mut pipes = [
        File::from(OwnedFd::from(child.stdout.take().expect("stdout piped"))),
        File::from(OwnedFd::from(child.stderr.take().expect("stderr piped"))),
    ];
    let mut descriptors = pipes.each_ref().map(|pipe| libc::pollfd {
        fd: pipe.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    });
    let mut output = [Vec::new(), Vec::new()];
    let mut remaining_bytes = MAX_VIRSH_OUTPUT;
    let mut buffer = [0; 8192];
    // Both pipes must drain while the child is writing. Mark each descriptor
    // inactive at EOF so the other can still wake poll up independently.
    while descriptors.iter().any(|poll| poll.fd >= 0) {
        let remaining_time = deadline.saturating_duration_since(Instant::now());
        if remaining_time.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let millis = remaining_time
            .as_millis()
            .saturating_add(1)
            .min(i32::MAX as u128) as i32;
        // SAFETY: the array holds two writable pollfd entries for the duration of the call.
        let ready = unsafe { libc::poll(descriptors.as_mut_ptr(), descriptors.len() as _, millis) };
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        for (index, poll) in descriptors.iter_mut().enumerate() {
            if poll.revents == 0 {
                continue;
            }
            let count = pipes[index].read(&mut buffer)?;
            if count == 0 {
                poll.fd = -1;
                continue;
            }
            remaining_bytes = remaining_bytes.checked_sub(count).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "virsh output too large")
            })?;
            output[index].extend_from_slice(&buffer[..count]);
        }
    }
    Ok(output)
}

fn run_bounded(command: &mut Command, timeout: std::time::Duration) -> io::Result<Output> {
    use std::{
        process::Stdio,
        time::{Duration, Instant},
    };
    let deadline = Instant::now() + timeout;
    let mut child = command
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let result = (|| {
        let [stdout, stderr] = read_command_output(&mut child, deadline)?;
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(Output {
                    status,
                    stdout,
                    stderr,
                });
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(remaining.min(Duration::from_millis(10)));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn inspect_with(
    uuid: &str,
    mut run: impl FnMut(&str, &[&str]) -> io::Result<Output>,
) -> Result<LibvirtDomainState, VmAttachError> {
    use VmAttachError::InspectionFailed;
    if !valid_domain_uuid(uuid) {
        return Err(InspectionFailed);
    }
    let mut virsh = |args: &[&str]| {
        let output = run("/usr/bin/virsh", args).map_err(|_| InspectionFailed)?;
        if !output.status.success()
            || output.stdout.len().saturating_add(output.stderr.len()) > MAX_VIRSH_OUTPUT
        {
            return Err(InspectionFailed);
        }
        String::from_utf8(output.stdout).map_err(|_| InspectionFailed)
    };
    // A successful complete UUID inventory distinguishes deletion from a
    // connection/permission/lookup error without interpreting diagnostic text.
    let list = virsh(&["-c", "qemu:///system", "list", "--all", "--uuid"])?;
    let mut found = false;
    for id in list.lines().map(str::trim).filter(|s| !s.is_empty()) {
        if !valid_domain_uuid(id) {
            return Err(InspectionFailed);
        }
        found |= id.eq_ignore_ascii_case(uuid);
    }
    if !found {
        return Err(VmAttachError::DomainAbsent);
    }
    let state = virsh(&["-c", "qemu:///system", "domstate", uuid])?;
    let active = match state.trim() {
        "shut off" => false,
        "running" | "blocked" | "idle" | "paused" | "in shutdown" | "crashed" | "pmsuspended" => {
            true
        }
        _ => return Err(InspectionFailed),
    };
    let xml = virsh(&["-c", "qemu:///system", "dumpxml", uuid, "--inactive"])?;
    let doc = roxmltree::Document::parse(&xml).map_err(|_| InspectionFailed)?;
    let domain = doc.root_element();
    let stored_uuid = only_child(domain, "uuid")?
        .and_then(|n| n.text())
        .ok_or(InspectionFailed)?;
    if !domain.has_tag_name("domain") || !stored_uuid.eq_ignore_ascii_case(uuid) {
        return Err(InspectionFailed);
    }
    let devices = only_child(domain, "devices")?.ok_or(InspectionFailed)?;
    let mut interfaces = Vec::new();
    for iface in devices.children().filter(|n| n.has_tag_name("interface")) {
        let tap_name = only_child(iface, "target")?
            .map(|n| {
                n.attribute("dev")
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .ok_or(InspectionFailed)
            })
            .transpose()?;
        let mac = only_child(iface, "mac")?
            .map(|n| {
                n.attribute("address")
                    .filter(|s| valid_mac(s))
                    .map(str::to_owned)
                    .ok_or(InspectionFailed)
            })
            .transpose()?;
        interfaces.push(LibvirtInterface { tap_name, mac });
    }
    Ok(LibvirtDomainState { active, interfaces })
}

fn only_child<'a, 'input>(
    parent: roxmltree::Node<'a, 'input>,
    tag: &str,
) -> Result<Option<roxmltree::Node<'a, 'input>>, VmAttachError> {
    let mut nodes = parent.children().filter(|n| n.has_tag_name(tag));
    let child = nodes.next();
    if nodes.next().is_some() {
        return Err(VmAttachError::InspectionFailed);
    }
    Ok(child)
}

pub(super) type Inspect<'a> = &'a dyn Fn(&str) -> Result<LibvirtDomainState, VmAttachError>;

fn removal_identity<'a>(
    writer: &NetworkWriter<'_>,
    endpoint: &'a Endpoint,
) -> Result<(&'a str, &'a str, String), ProtocolError> {
    let uuid = endpoint
        .domain_uuid
        .as_deref()
        .ok_or(ProtocolError::InvalidDesiredState)?;
    let mac = endpoint
        .mac
        .as_deref()
        .ok_or(ProtocolError::InvalidDesiredState)?;
    let tap = writer.vm_tap_name(endpoint).map_err(map_writer_error)?;
    Ok((uuid, mac, tap))
}

pub(super) fn guard_removals(
    writer: &NetworkWriter<'_>,
    endpoints: &[Endpoint],
    inspect: Inspect<'_>,
) -> Result<(), ProtocolError> {
    let mut domains = HashMap::new();
    for endpoint in endpoints
        .iter()
        .filter(|e| e.attachment == EndpointAttachment::VmTap)
    {
        let (uuid, mac, tap) = removal_identity(writer, endpoint)?;
        match domains.entry(uuid).or_insert_with(|| inspect(uuid)) {
            Ok(state) => state.check_detach(&tap, mac)?,
            Err(VmAttachError::DomainAbsent) => (),
            Err(error) => return Err((*error).into()),
        }
    }
    Ok(())
}

impl Service {
    fn with_vm_writer(
        &self,
        network: &str,
        change: impl FnOnce(&NetworkWriter<'_>, &PresentState) -> Result<Receipt, ProtocolError>,
    ) -> Result<Receipt, ProtocolError> {
        let writer = NetworkWriter::acquire(network).map_err(map_writer_error)?;
        let _publication = self
            .publication
            .acquire()
            .map_err(|_| ProtocolError::Internal)?;
        self.require_local_authority()?;
        let state = current_desired_state(&self.store, network)?;
        validate_desired_state(network, &state)?;
        let DesiredState::Present(present) = state else {
            return Err(ProtocolError::NetworkAbsent);
        };
        change(&writer, &present)
    }

    pub(super) fn vm_attach(
        &self,
        request: &VmAttach,
        inspect: impl Fn(&str) -> Result<LibvirtDomainState, VmAttachError>,
    ) -> Result<Receipt, ProtocolError> {
        self.with_vm_writer(&request.network, |writer, present| {
            let existing = present
                .endpoints
                .iter()
                .find(|e| e.name == request.endpoint);
            let existing_tap = if let Some(endpoint) = existing {
                if endpoint.attachment != EndpointAttachment::VmTap
                    || !endpoint
                        .domain_uuid
                        .as_ref()
                        .is_some_and(|u| u.eq_ignore_ascii_case(&request.domain_uuid))
                    || !endpoint
                        .mac
                        .as_ref()
                        .is_some_and(|m| m.eq_ignore_ascii_case(&request.mac))
                {
                    return Err(ProtocolError::VmIdentityConflict);
                }
                Some(writer.vm_tap_name(endpoint).map_err(map_writer_error)?)
            } else {
                None
            };
            inspect(&request.domain_uuid)?.check_attach(&request.mac, existing_tap.as_deref())?;
            let ep = self
                .store
                .create_vm_endpoint(
                    &request.network,
                    &request.subnet,
                    &request.endpoint,
                    &request.domain_uuid,
                    &request.mac,
                    request.requested_address,
                )
                .map_err(|err| match err {
                    StoreError::EndpointExists(_)
                    | StoreError::VmEndpointIdentityConflict { .. } => {
                        ProtocolError::VmIdentityConflict
                    }
                    StoreError::Sql(_) | StoreError::Io(_) => ProtocolError::Internal,
                    _ => ProtocolError::InvalidDesiredState,
                })?;
            let mut receipt =
                self.reconcile_locked_with_domains(&request.network, writer, &inspect)?;
            let info = writer.vm_tap_info(&present.config, &ep).map_err(|error| {
                eprintln!(
                    "vnet-helper: could not verify VM endpoint `{}/{}`: {error}",
                    ep.network, ep.name
                );
                map_writer_error(error)
            })?;
            receipt.vm_endpoint = Some(VmEndpointReceipt {
                tap_name: info.tap_name,
                address: info.address,
                prefix_length: info.prefix_length,
                gateway: info.gateway,
                dns_address: info.dns_address,
                dns_domain: info.dns_domain,
            });
            Ok(receipt)
        })
    }

    pub(super) fn vm_detach(
        &self,
        request: &VmDetach,
        inspect: impl Fn(&str) -> Result<LibvirtDomainState, VmAttachError>,
    ) -> Result<Receipt, ProtocolError> {
        self.with_vm_writer(&request.network, |writer, present| {
            let Some(endpoint) = present
                .endpoints
                .iter()
                .chain(&present.removed_endpoints)
                .find(|ep| ep.name == request.endpoint)
            else {
                // A completed detach may be replayed. Nothing is removed.
                return self.reconcile_locked_with_domains(&request.network, writer, &inspect);
            };
            if endpoint.attachment != EndpointAttachment::VmTap
                || !endpoint
                    .domain_uuid
                    .as_ref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(&request.domain_uuid))
            {
                return Err(ProtocolError::VmIdentityConflict);
            }
            guard_removals(writer, std::slice::from_ref(endpoint), &inspect)?;
            if !self
                .store
                .request_removal_if_incarnation(endpoint)
                .map_err(|_| ProtocolError::Internal)?
            {
                return Err(ProtocolError::VmIdentityConflict);
            }
            self.reconcile_locked_with_domains(&request.network, writer, &inspect)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use vnet_controller::Store;

    const UUID: &str = "bccd0000-1000-2000-3000-000000000001";
    const XML: &str = r#"<domain type='kvm'><uuid>bccd0000-1000-2000-3000-000000000001</uuid>
        <devices><interface type='ethernet'><mac address='52:54:00:AA:BB:CC'/>
        <target dev='vtguest' managed='no'/></interface>
        <interface type='network'><mac address='52:54:00:00:00:02'/></interface></devices></domain>"#;

    #[test]
    fn only_a_successful_complete_uuid_inventory_proves_absence() {
        let output = |exit: i32, data: &str| {
            Ok(std::process::Output {
                status: std::process::ExitStatus::from_raw(exit << 8),
                stdout: data.as_bytes().to_vec(),
                stderr: vec![],
            })
        };
        for (exit, list, absent) in [
            (0, "", true),
            (0, "11110000-0000-0000-0000-000000000000\n", true),
            (0, UUID, false),
            (0, "invalid", false),
            (1, "", false),
        ] {
            let result = inspect_with(UUID, |_, args| match args {
                ["-c", "qemu:///system", "domstate", UUID] => output(1, ""),
                ["-c", "qemu:///system", "list", "--all", "--uuid"] => output(exit, list),
                _ => panic!("unexpected command {args:?}"),
            });
            assert_eq!(matches!(result, Err(VmAttachError::DomainAbsent)), absent);
            assert!(result.is_err());
        }
    }

    fn inspect(state: &str, xml: &str) -> Result<LibvirtDomainState, VmAttachError> {
        inspect_with(UUID, |program, args| {
            assert_eq!(program, "/usr/bin/virsh");
            let stdout = match args {
                ["-c", "qemu:///system", "list", "--all", "--uuid"] => UUID,
                ["-c", "qemu:///system", "domstate", UUID] => state,
                ["-c", "qemu:///system", "dumpxml", UUID, "--inactive"] => xml,
                _ => panic!("unexpected libvirt invocation: {args:?}"),
            };
            Ok(std::process::Output {
                status: std::process::ExitStatus::from_raw(0),
                stdout: stdout.as_bytes().to_vec(),
                stderr: vec![],
            })
        })
    }

    #[test]
    fn oversized_inventory_and_domain_xml_fail_closed() {
        let large = " ".repeat(1024 * 1024 + 1);
        assert!(inspect("shut off", &format!("{XML}{large}")).is_err());
        let result = inspect_with(UUID, |_, args| {
            Ok(Output {
                status: std::process::ExitStatus::from_raw(0),
                stdout: match args[2] {
                    "list" => format!("{UUID}\n{large}").into_bytes(),
                    "domstate" => b"shut off".to_vec(),
                    _ => XML.as_bytes().to_vec(),
                },
                stderr: vec![],
            })
        });
        assert!(result.is_err());
    }

    #[test]
    fn libvirt_diagnostics_share_the_output_limit_with_uuid_inventory() {
        const OTHER: &str = "11110000-0000-0000-0000-000000000000\n";
        for diagnostics in [MAX_VIRSH_OUTPUT + 1, MAX_VIRSH_OUTPUT - OTHER.len() + 1] {
            let result = inspect_with(UUID, |_, _| {
                Ok(Output {
                    status: std::process::ExitStatus::from_raw(0),
                    stdout: OTHER.as_bytes().to_vec(),
                    stderr: vec![b'x'; diagnostics],
                })
            });
            assert!(
                matches!(result, Err(VmAttachError::InspectionFailed)),
                "{result:?}"
            );
        }
    }

    #[test]
    fn command_reader_bounds_interleaved_stdout_and_stderr() {
        use std::time::Duration;
        const EMIT: &str = r#"
import os, sys, time
for _ in range(128):
    os.write(1, b'a' * 4096)
    os.write(2, b'b' * 4096)
os.write(2, sys.argv[1].encode())
if sys.argv[1]:
    time.sleep(30)
"#;
        let run = |extra: &str| {
            run_bounded(
                Command::new("/usr/bin/python3").args(["-c", EMIT, extra]),
                Duration::from_secs(5),
            )
        };
        let exact = run("").unwrap();
        for (bytes, expected) in [(exact.stdout, b'a'), (exact.stderr, b'b')] {
            assert_eq!(bytes.len(), 512 * 1024);
            assert!(bytes.iter().all(|&b| b == expected));
        }
        assert_eq!(run("x").unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn command_reader_stops_and_reaps_oversized_or_stalled_processes() {
        use std::time::Duration;
        let size_err = run_bounded(
            Command::new("/usr/bin/head").args(["-c", "1048577", "/dev/zero"]),
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(size_err.kind(), io::ErrorKind::InvalidData);
        let timeout = run_bounded(
            Command::new("/usr/bin/sleep").arg("30"),
            Duration::from_millis(30),
        )
        .unwrap_err();
        assert_eq!(timeout.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn inactive_domain_distinguishes_each_configured_interface() {
        let domain = inspect("shut off\n", XML).unwrap();
        assert!(!domain.active);
        assert_eq!(domain.interfaces.len(), 2);
        assert!(domain.check_attach("52:54:00:aa:bb:cc", None).is_err());
        assert!(
            domain
                .check_attach("52:54:00:aa:bb:cc", Some("vtguest"))
                .is_ok()
        );
        assert!(domain.check_attach("52:54:00:00:00:03", None).is_ok());
        for (tap, mac) in [
            ("vtguest", "52:54:00:aa:bb:cc"),
            ("vtguest", "52:54:00:00:00:03"),
            ("vtother", "52:54:00:00:00:02"),
        ] {
            assert!(domain.check_detach(tap, mac).is_err());
        }
        assert!(domain.check_detach("vtother", "52:54:00:00:00:03").is_ok());
    }

    #[test]
    fn vm_operations_reject_peers_outside_the_allowlist_before_inspection() {
        use std::os::unix::net::UnixStream;
        use vnet_helper_protocol::{
            Operation, Request, Response, VERSION, encode_request, read_frame, write_frame,
        };
        let service = Service {
            store: Store::in_memory().unwrap(),
            publication: Default::default(),
            identity_store: None,
            overlays: vec![],
            decision_audit: None,
            decision_collectors: Default::default(),
            decision_audit_shutting_down: std::sync::atomic::AtomicBool::new(false),
            retired_overlay_memberships: Default::default(),
            workload_slots: Default::default(),
            skip_dataplane_reconcile: false,
        };
        for operation in [
            Operation::VmAttach(VmAttach {
                network: "blue".into(),
                subnet: "app".into(),
                endpoint: "vm".into(),
                domain_uuid: UUID.into(),
                mac: "52:54:00:01:02:03".into(),
                requested_address: None,
            }),
            Operation::VmDetach(VmDetach {
                network: "blue".into(),
                endpoint: "vm".into(),
                domain_uuid: UUID.into(),
            }),
        ] {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let body = encode_request(&Request {
                version: VERSION,
                request_id: "vm-auth".into(),
                operation,
            })
            .unwrap();
            write_frame(&mut client, &body).unwrap();
            let uid = unsafe { libc::geteuid() };
            service.handle(&mut server, &[uid.wrapping_add(1)]).unwrap();
            let reply: Response =
                serde_json::from_slice(&read_frame(&mut client).unwrap()).unwrap();
            assert_eq!(reply.result, Err(ProtocolError::Unauthorized));
        }
    }

    #[test]
    fn active_or_unknown_state_cannot_authorize_a_change() {
        for state in [
            "running",
            "paused",
            "in shutdown",
            "pmsuspended",
            "idle",
            "crashed",
        ] {
            let domain = inspect(state, XML).unwrap();
            assert!(domain.active);
            assert!(domain.check_attach("52:54:00:00:00:03", None).is_err());
            assert!(domain.check_detach("vtother", "52:54:00:00:00:03").is_err());
        }
        for state in ["", "no state", "shut off\nrunning", "unexpected"] {
            assert!(inspect(state, XML).is_err());
        }
    }

    #[test]
    fn malformed_or_foreign_domain_xml_fails_closed() {
        for xml in [
            "<domain>",
            "<domain/>",
            &XML.replace(UUID, "00000000-0000-0000-0000-000000000001"),
            &XML.replace("address='52:54:00:AA:BB:CC'", "address='invalid'"),
            &XML.replace("dev='vtguest'", ""),
            &XML.replace("<devices>", "<devicesX>")
                .replace("</devices>", "</devicesX>"),
        ] {
            assert!(inspect("shut off", xml).is_err(), "{xml}");
        }
    }

    #[test]
    fn bad_selector_unavailable_virsh_and_failed_domain_lookup_fail_closed() {
        assert!(
            inspect_with("--unsafe", |_, _| panic!(
                "invalid UUID reached command runner"
            ))
            .is_err()
        );
        assert!(inspect_with(UUID, |_, _| Err(io::ErrorKind::NotFound.into())).is_err());
        assert!(
            inspect_with(UUID, |_, _| Ok(std::process::Output {
                status: std::process::ExitStatus::from_raw(256),
                stdout: vec![],
                stderr: b"domain not found".to_vec()
            }))
            .is_err()
        );
    }
    // Explicit invocation requires an isolated Linux network and mount namespace.
    #[test]
    #[ignore = "privileged helper/dataplane integration"]
    fn libvirt_vm_helper_lifecycle() {
        let store = Store::in_memory().unwrap();
        let network = format!("vm-hlp-{}", std::process::id());
        let mut config = vnet_core::NetworkConfig {
            network: vnet_core::NetworkSpec {
                name: network.clone(),
                cidr: "10.90.0.0/16".parse().unwrap(),
                default_policy: "deny".into(),
                encryption: "wireguard".into(),
            },
            subnets: vec![],
            policies: vec![],
            peering_policies: vec![],
            dns: None,
            gateway: None,
        };
        config.subnets.push(vnet_core::SubnetSpec {
            name: "app".into(),
            cidr: "10.90.1.0/24".parse().unwrap(),
        });
        store.apply(&config).unwrap();
        let service = Service {
            store: store.clone(),
            publication: Default::default(),
            identity_store: None,
            overlays: vec![],
            decision_audit: None,
            decision_collectors: Default::default(),
            decision_audit_shutting_down: std::sync::atomic::AtomicBool::new(false),
            retired_overlay_memberships: Default::default(),
            workload_slots: Default::default(),
            skip_dataplane_reconcile: false,
        };
        let req = VmAttach {
            network: network.clone(),
            subnet: "app".into(),
            endpoint: "vm1".into(),
            domain_uuid: UUID.into(),
            mac: "52:54:00:00:00:03".into(),
            requested_address: None,
        };
        fn inactive(_: &str) -> Result<LibvirtDomainState, VmAttachError> {
            inspect("shut off", XML)
        }
        assert_eq!(
            service.vm_attach(&req, |_| inspect("running", XML)),
            Err(ProtocolError::VmDomainActive)
        );
        assert!(store.endpoints(Some(&network)).unwrap().is_empty());
        let receipt = service.vm_attach(&req, inactive).unwrap();
        let tap = &receipt.vm_endpoint.as_ref().unwrap().tap_name;
        assert_eq!(service.vm_attach(&req, inactive).unwrap(), receipt);
        let configured = XML
            .replace("vtguest", tap)
            .replace("52:54:00:AA:BB:CC", &req.mac);
        assert_eq!(
            service
                .vm_attach(&req, |_| inspect("shut off", &configured))
                .unwrap(),
            receipt
        );
        let other = VmAttach {
            endpoint: "vm2".into(),
            mac: "52:54:00:00:00:04".into(),
            ..req.clone()
        };
        let second = service
            .vm_attach(&other, |_| inspect("shut off", &configured))
            .unwrap();
        assert_ne!(second.vm_endpoint.unwrap().tap_name, *tap);
        let detach = VmDetach {
            network: network.clone(),
            endpoint: req.endpoint.clone(),
            domain_uuid: UUID.into(),
        };
        assert_eq!(
            service.vm_detach(&detach, |_| inspect("running", XML)),
            Err(ProtocolError::VmDomainActive)
        );
        assert_eq!(
            service.vm_detach(&detach, |_| inspect("shut off", &configured)),
            Err(ProtocolError::VmInterfaceInUse)
        );
        let mut wrong = detach.clone();
        wrong.domain_uuid = "00000000-0000-0000-0000-000000000001".into();
        assert_eq!(
            service.vm_detach(&wrong, inactive),
            Err(ProtocolError::VmIdentityConflict)
        );
        assert_eq!(store.endpoints(Some(&network)).unwrap().len(), 2);
        let removed = service.vm_detach(&detach, inactive).unwrap();
        assert!(removed.vm_endpoint.is_none());
        assert_eq!(service.vm_detach(&detach, inactive).unwrap(), removed);
        assert_eq!(store.endpoints(Some(&network)).unwrap()[0].name, "vm2");

        // Generic reconciliation must retain the original VM identity in tombstones until libvirt releases it.
        store.request_endpoint_removal(&network, "vm2").unwrap();
        let writer = NetworkWriter::acquire(&network).unwrap();
        let guard = service.publication.acquire().unwrap();
        assert_eq!(
            service.reconcile_locked_with_domains(&network, &writer, &|_| inspect("running", XML)),
            Err(ProtocolError::VmDomainActive)
        );
        let DesiredState::Present(pending) = store.desired_state(&network).unwrap().unwrap() else {
            panic!("lost network")
        };
        assert_eq!(pending.removed_endpoints.len(), 1);
        assert_eq!(pending.removed_endpoints[0].name, "vm2");
        drop(guard);
        drop(writer);
        store.request_network_removal(&network).unwrap();
        let writer = NetworkWriter::acquire(&network).unwrap();
        let _guard = service.publication.acquire().unwrap();
        let configured_other = XML.replace("52:54:00:AA:BB:CC", &other.mac);
        assert_eq!(
            service.reconcile_locked_with_domains(&network, &writer, &|_| inspect(
                "shut off",
                &configured_other
            )),
            Err(ProtocolError::VmInterfaceInUse)
        );
        assert!(matches!(
            store.desired_state(&network).unwrap(),
            Some(DesiredState::Removed(_))
        ));
        service
            .reconcile_locked_with_domains(&network, &writer, &|_| Err(VmAttachError::DomainAbsent))
            .unwrap();
        assert!(store.desired_state(&network).unwrap().is_none());
        drop(_guard);
        drop(writer);

        store.set_authority_controller("remote-controller").unwrap();
        store.apply(&config).unwrap();
        store
            .create_vm_endpoint(&network, "app", "remote-guest", UUID, &req.mac, None)
            .unwrap();
        assert_eq!(service.reconcile(&network), Err(ProtocolError::RemoteOwned));
        assert_eq!(
            service.vm_attach(&req, |_| panic!("inspected remote network")),
            Err(ProtocolError::RemoteOwned)
        );
    }
}

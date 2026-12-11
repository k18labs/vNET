#![cfg(target_os = "linux")]

use std::{
    fs, io,
    os::unix::net::UnixListener,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};
use vnet_helper_protocol::{
    Operation, ProtocolError, Receipt, ReconcileStatus, Response, VERSION, VmAttach, VmDetach,
    VmEndpointReceipt, decode_request, encode_response, read_frame, write_frame,
};

const DOMAIN: &str = "01234567-89ab-cdef-0123-456789abcdef";
const MAC: &str = "52:54:00:AB:cd:Ef";
const TAP: &str = "vt0123456789ab";
const XML: &str = "<interface type='ethernet'>\n  <mac address='52:54:00:AB:cd:Ef'/>\n  <target dev='vt0123456789ab' managed='no'/>\n</interface>";
static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "vnet-vm-test-{}-{}",
            std::process::id(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn cli(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vnet"));
        command
            .current_dir(&self.0)
            .arg("--db")
            .arg(self.0.join("state.db"))
            .arg("--helper-socket")
            .arg(self.0.join("helper.sock"));
        command
    }

    fn attach(&self) -> Command {
        let mut command = self.cli();
        command.args([
            "vm",
            "attach",
            "--domain",
            DOMAIN,
            "--network",
            "blue",
            "--subnet",
            "app",
            "--name",
            "guest",
            "--mac",
            MAC,
        ]);
        command
    }

    fn detach(&self) -> Command {
        let mut command = self.cli();
        command.args([
            "vm",
            "detach",
            "--domain",
            DOMAIN,
            "--network",
            "blue",
            "--name",
            "guest",
        ]);
        command
    }

    fn exchange(
        &self,
        mut command: Command,
        result: Result<Receipt, ProtocolError>,
    ) -> (Output, Operation) {
        let listener = UnixListener::bind(self.0.join("helper.sock")).unwrap();
        listener.set_nonblocking(true).unwrap();
        let responder = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            return None;
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("accepting CLI request failed: {error}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let request = decode_request(&read_frame(&mut stream).unwrap()).unwrap();
            assert_eq!(request.version, VERSION);
            let response = Response {
                version: VERSION,
                request_id: request.request_id,
                result,
            };
            write_frame(&mut stream, &encode_response(&response).unwrap()).unwrap();
            Some(request.operation)
        });
        let output = command.output().unwrap();
        let operation = responder.join().unwrap().unwrap_or_else(|| {
            panic!(
                "CLI did not call the helper: {}",
                String::from_utf8_lossy(&output.stderr)
            )
        });
        (output, operation)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn vm_receipt(tap_name: &str) -> Receipt {
    Receipt {
        revision: 7,
        status: ReconcileStatus::Applied,
        vm_endpoint: Some(VmEndpointReceipt {
            tap_name: tap_name.into(),
            address: "10.42.1.7".parse().unwrap(),
            prefix_length: 24,
            gateway: "10.42.1.1".parse().unwrap(),
            dns_address: Some("10.42.1.1".parse().unwrap()),
            dns_domain: Some("blue.internal".into()),
        }),
    }
}

fn successful_stdout(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn failed_stderr(output: Output) -> String {
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn attach_json_reports_helper_settings_and_exact_xml() {
    let fixture = Fixture::new();
    let mut command = fixture.attach();
    command.args(["--address", "10.42.1.7", "--format", "json"]);
    let (output, operation) = fixture.exchange(command, Ok(vm_receipt(TAP)));
    assert_eq!(
        operation,
        Operation::VmAttach(VmAttach {
            network: "blue".into(),
            subnet: "app".into(),
            endpoint: "guest".into(),
            domain_uuid: DOMAIN.into(),
            mac: MAC.into(),
            requested_address: Some("10.42.1.7".parse().unwrap()),
        })
    );
    let output: serde_json::Value = serde_json::from_str(&successful_stdout(output)).unwrap();
    assert_eq!(output["network"], "blue");
    assert_eq!(output["subnet"], "app");
    assert_eq!(output["endpoint"], "guest");
    assert_eq!(output["domain_uuid"], DOMAIN);
    assert_eq!(output["mac"], MAC);
    assert_eq!(output["tap_name"], TAP);
    assert_eq!(output["address"], "10.42.1.7");
    assert_eq!(output["prefix_length"], 24);
    assert_eq!(output["gateway"], "10.42.1.1");
    assert_eq!(output["dns_address"], "10.42.1.1");
    assert_eq!(output["dns_domain"], "blue.internal");
    assert_eq!(output["libvirt_xml"], XML);
    assert!(!fixture.0.join("state.db").exists());
}

#[test]
fn attach_defaults_to_text_with_guest_settings() {
    let fixture = Fixture::new();
    let (output, operation) = fixture.exchange(fixture.attach(), Ok(vm_receipt(TAP)));
    let Operation::VmAttach(request) = operation else {
        panic!("expected VM attach, got {operation:?}");
    };
    assert_eq!(request.requested_address, None);
    let output = successful_stdout(output);
    for line in [
        "Attached VM endpoint guest to blue/app",
        "Address: 10.42.1.7/24",
        "Gateway: 10.42.1.1",
        "DNS address: 10.42.1.1",
        "DNS domain: blue.internal",
        XML,
    ] {
        assert!(output.contains(line), "{output}");
    }
    assert!(!output.contains(DOMAIN), "{output}");
}

#[test]
fn attach_text_escapes_xml_attributes_and_omits_unconfigured_dns() {
    let fixture = Fixture::new();
    let mut command = fixture.attach();
    command.args(["--format", "text"]);
    let mut receipt = vm_receipt("vt&<>'\"");
    let vm = receipt.vm_endpoint.as_mut().unwrap();
    vm.address = "fd42::7".parse().unwrap();
    vm.prefix_length = 64;
    vm.gateway = "fd42::1".parse().unwrap();
    vm.dns_address = None;
    vm.dns_domain = None;
    let (output, _) = fixture.exchange(command, Ok(receipt));
    let output = successful_stdout(output);
    assert!(
        output.contains("<target dev='vt&amp;&lt;&gt;&apos;&quot;' managed='no'/>"),
        "{output}"
    );
    assert!(output.contains("Address: fd42::7/64"), "{output}");
    assert!(output.contains("Gateway: fd42::1"), "{output}");
    assert!(!output.contains("DNS"), "{output}");
}

#[test]
fn detach_sends_the_typed_request() {
    let fixture = Fixture::new();
    let (output, operation) = fixture.exchange(
        fixture.detach(),
        Ok(Receipt {
            revision: 8,
            status: ReconcileStatus::Applied,
            vm_endpoint: None,
        }),
    );
    assert_eq!(
        operation,
        Operation::VmDetach(VmDetach {
            network: "blue".into(),
            endpoint: "guest".into(),
            domain_uuid: DOMAIN.into(),
        })
    );
    assert!(successful_stdout(output).contains("Detached VM endpoint guest from blue"));
    assert!(!fixture.0.join("state.db").exists());
}

#[test]
fn vm_commands_surface_helper_rejections_without_local_state_changes() {
    let fixture = Fixture::new();
    let (output, _) = fixture.exchange(fixture.attach(), Err(ProtocolError::VmDomainActive));
    assert!(failed_stderr(output).contains("VmDomainActive"));
    fs::remove_file(fixture.0.join("helper.sock")).unwrap();
    let (output, _) = fixture.exchange(fixture.detach(), Err(ProtocolError::VmInterfaceInUse));
    assert!(failed_stderr(output).contains("VmInterfaceInUse"));
    assert!(!fixture.0.join("state.db").exists());
}

#[test]
fn vm_commands_require_the_helper_and_do_not_open_the_local_database() {
    let fixture = Fixture::new();
    for mut command in [fixture.attach(), fixture.detach()] {
        let error = failed_stderr(command.output().unwrap());
        assert!(error.contains("local helper is unavailable"), "{error}");
    }
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 0);
}

#[test]
fn vm_commands_validate_domain_mac_and_selectors_before_connecting() {
    let fixture = Fixture::new();
    for (domain, network, mac, expected_error) in [
        ("guest", "blue", MAC, "expected a domain UUID"),
        (DOMAIN, "blue", "random", "expected a MAC address"),
        (DOMAIN, "Blue", MAC, "invalid name"),
    ] {
        let output = fixture
            .cli()
            .args([
                "vm",
                "attach",
                "--domain",
                domain,
                "--network",
                network,
                "--subnet",
                "app",
                "--name",
                "guest",
                "--mac",
                mac,
            ])
            .output()
            .unwrap();
        let error = failed_stderr(output);
        assert!(error.contains(expected_error), "{error}");
    }
}

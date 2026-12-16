//! Strict, bounded wire protocol shared by vNET helper clients and service.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use thiserror::Error;

pub const VERSION: u16 = 1;
pub const MAX_FRAME: usize = 1024 * 1024;
pub const MAX_WORKLOAD_CHUNK: usize = 64 * 1024;
const MAX_ARGV_COUNT: usize = 256;
const MAX_ARG_BYTES: usize = 128 * 1024;
const MAX_ENV_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u16,
    pub request_id: String,
    pub operation: Operation,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Operation {
    ReconcileNetwork { network: String },
    ReconcileOverlay { network: String },
    RunWorkload(RunWorkload),
    VmAttach(VmAttach),
    VmDetach(VmDetach),
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VmAttach {
    pub network: String,
    pub subnet: String,
    pub endpoint: String,
    pub domain_uuid: String,
    pub mac: String,
    pub requested_address: Option<IpAddr>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VmDetach {
    pub network: String,
    pub endpoint: String,
    pub domain_uuid: String,
}

fn hex_groups(value: &str, separator: char, widths: &[usize]) -> bool {
    let mut groups = value.split(separator);
    widths.iter().all(|width| {
        groups
            .next()
            .is_some_and(|g| g.len() == *width && g.bytes().all(|b| b.is_ascii_hexdigit()))
    }) && groups.next().is_none()
}

pub fn valid_domain_uuid(value: &str) -> bool {
    hex_groups(value, '-', &[8, 4, 4, 4, 12])
}

pub fn valid_mac(value: &str) -> bool {
    hex_groups(value, ':', &[2; 6])
}

impl Operation {
    fn validate(&self) -> Result<(), FrameError> {
        let (network, endpoint, domain) = match self {
            Self::RunWorkload(run) => return run.validate(),
            Self::VmAttach(vm) => {
                if vnet_core::validate_name(&vm.subnet).is_err() || !valid_mac(&vm.mac) {
                    return Err(FrameError::InvalidVm);
                }
                (&vm.network, &vm.endpoint, &vm.domain_uuid)
            }
            Self::VmDetach(vm) => (&vm.network, &vm.endpoint, &vm.domain_uuid),
            _ => return Ok(()),
        };
        if vnet_core::validate_name(network).is_err()
            || vnet_core::validate_name(endpoint).is_err()
            || !valid_domain_uuid(domain)
        {
            return Err(FrameError::InvalidVm);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RunWorkload {
    pub network: String,
    pub subnet: String,
    pub endpoint: String,
    pub argv: Vec<String>,
    /// Ordered name/value pairs. Each name may appear only once.
    pub env: Vec<(String, String)>,
    pub cwd: String,
    pub interactive: bool,
}

impl RunWorkload {
    fn validate(&self) -> Result<(), FrameError> {
        let required = [&self.network, &self.subnet, &self.endpoint, &self.cwd];
        if required.iter().any(|s| s.is_empty() || contains_nul(s))
            || self.argv.is_empty()
            || self.argv.len() > MAX_ARGV_COUNT
            || self.argv[0].is_empty()
            || self
                .argv
                .iter()
                .any(|arg| arg.len() > MAX_ARG_BYTES || contains_nul(arg))
        {
            return Err(FrameError::InvalidWorkload);
        }

        let mut env_bytes = 0;
        let mut names = HashSet::new();
        for (name, value) in &self.env {
            // Account for the '=' separator and terminating NUL in NAME=VALUE.
            env_bytes += name.len() + value.len() + 2;
            if env_bytes > MAX_ENV_BYTES
                || name.is_empty()
                || name.as_bytes().contains(&b'=')
                || contains_nul(name)
                || contains_nul(value)
                || !names.insert(name)
            {
                return Err(FrameError::InvalidWorkload);
            }
        }
        Ok(())
    }
}

fn contains_nul(value: &str) -> bool {
    value.as_bytes().contains(&0)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkloadFrame {
    /// Grants an initial stdin window of MAX_WORKLOAD_CHUNK bytes. The client
    /// deducts each StdinData length and pauses stdin when credit reaches zero.
    /// StdinEof, Signal and WindowSize are independent of the stdin window.
    Started,
    StartError(WorkloadError),
    StdinData(Vec<u8>),
    StdinEof,
    Signal(WorkloadSignal),
    WindowSize {
        rows: u16,
        cols: u16,
    },
    StdoutData(Vec<u8>),
    StderrData(Vec<u8>),
    /// Process exit code, or 128 plus the terminating signal number.
    Exit(u8),
    SessionError(WorkloadError),
    /// Helper-to-client replenishment after accepting bytes into child stdin,
    /// or discarding them after the child closed its input. Add to remaining
    /// credit, rejecting totals above MAX_WORKLOAD_CHUNK. Credits already in
    /// flight may arrive after the client has sent StdinEof.
    StdinCredit(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WorkloadSignal {
    Hup = 1,
    Int = 2,
    Quit = 3,
    Term = 15,
}

impl TryFrom<u8> for WorkloadSignal {
    type Error = FrameError;

    fn try_from(code: u8) -> Result<Self, Self::Error> {
        match code {
            1 => Ok(Self::Hup),
            2 => Ok(Self::Int),
            3 => Ok(Self::Quit),
            15 => Ok(Self::Term),
            _ => Err(FrameError::InvalidWorkloadFrame),
        }
    }
}

/// Failure codes used by both `StartError` and `SessionError`.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[repr(u8)]
pub enum WorkloadError {
    #[error("unsupported helper protocol version")]
    UnsupportedVersion = 1,
    #[error("invalid workload request")]
    InvalidRequest = 2,
    #[error("workload request is unauthorized")]
    Unauthorized = 3,
    #[error("network is absent")]
    NetworkAbsent = 4,
    #[error("desired network state is invalid")]
    InvalidDesiredState = 5,
    #[error("network is remotely owned")]
    RemoteOwned = 6,
    #[error("endpoint reconciliation failed")]
    ReconcileFailed = 7,
    #[error("workload launch setup failed")]
    LaunchFailed = 8,
    #[error("workload executable could not be started")]
    ExecFailed = 9,
    #[error("workload I/O failed")]
    IoFailed = 10,
    #[error("workload cleanup failed")]
    CleanupFailed = 11,
    #[error("internal helper error")]
    Internal = 12,
}

impl TryFrom<u8> for WorkloadError {
    type Error = FrameError;

    fn try_from(code: u8) -> Result<Self, Self::Error> {
        match code {
            1 => Ok(Self::UnsupportedVersion),
            2 => Ok(Self::InvalidRequest),
            3 => Ok(Self::Unauthorized),
            4 => Ok(Self::NetworkAbsent),
            5 => Ok(Self::InvalidDesiredState),
            6 => Ok(Self::RemoteOwned),
            7 => Ok(Self::ReconcileFailed),
            8 => Ok(Self::LaunchFailed),
            9 => Ok(Self::ExecFailed),
            10 => Ok(Self::IoFailed),
            11 => Ok(Self::CleanupFailed),
            12 => Ok(Self::Internal),
            _ => Err(FrameError::InvalidWorkloadFrame),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub version: u16,
    pub request_id: String,
    pub result: Result<Receipt, ProtocolError>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub revision: i64,
    pub status: ReconcileStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_endpoint: Option<VmEndpointReceipt>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VmEndpointReceipt {
    pub tap_name: String,
    pub address: IpAddr,
    pub prefix_length: u8,
    pub gateway: IpAddr,
    pub dns_address: Option<IpAddr>,
    pub dns_domain: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReconcileStatus {
    Applied,
    Removed,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolError {
    VmInspectionFailed,
    VmDomainAbsent,
    VmDomainActive,
    VmInterfaceInUse,
    VmIdentityConflict,
    UnsupportedVersion,
    InvalidRequest,
    Unauthorized,
    NetworkAbsent,
    InvalidDesiredState,
    RemoteOwned,
    ReconcileFailed,
    OverlayNotConfigured,
    Internal,
}

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("invalid VM request")]
    InvalidVm,
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("frame length is invalid")]
    Length,
    #[error("frame JSON is invalid")]
    Json(#[from] serde_json::Error),
    #[error("workload request is invalid")]
    InvalidWorkload,
    #[error("workload frame is invalid")]
    InvalidWorkloadFrame,
}

/// Encode the initial JSON request body for `write_frame`.
pub fn encode_request(request: &Request) -> Result<Vec<u8>, FrameError> {
    request.operation.validate()?;
    encode_json(request)
}

/// Read a frame with a one-byte type and four-byte big-endian payload length.
pub fn read_workload_frame<T: Read>(reader: &mut T) -> Result<WorkloadFrame, FrameError> {
    use WorkloadFrame::*;

    let mut header = [0; 5];
    reader.read_exact(&mut header)?;
    let [kind, a, b, c, d] = header;
    let length = u32::from_be_bytes([a, b, c, d]) as usize;
    let frame = match kind {
        1 => {
            read_fixed::<0>(reader, length)?;
            Started
        }
        2 => {
            let [code] = read_fixed(reader, length)?;
            StartError(code.try_into()?)
        }
        3 => StdinData(read_workload_data(reader, length)?),
        4 => {
            read_fixed::<0>(reader, length)?;
            StdinEof
        }
        5 => {
            let [code] = read_fixed(reader, length)?;
            Signal(code.try_into()?)
        }
        6 => {
            let [row_hi, row_lo, col_hi, col_lo] = read_fixed(reader, length)?;
            let rows = u16::from_be_bytes([row_hi, row_lo]);
            let cols = u16::from_be_bytes([col_hi, col_lo]);
            validate_window_size(rows, cols)?;
            WindowSize { rows, cols }
        }
        7 => StdoutData(read_workload_data(reader, length)?),
        8 => StderrData(read_workload_data(reader, length)?),
        9 => {
            let [code] = read_fixed(reader, length)?;
            Exit(code)
        }
        10 => {
            let [code] = read_fixed(reader, length)?;
            SessionError(code.try_into()?)
        }
        11 => StdinCredit(validate_credit(u32::from_be_bytes(read_fixed(
            reader, length,
        )?))?),
        _ => return Err(FrameError::InvalidWorkloadFrame),
    };
    Ok(frame)
}

fn read_fixed<const N: usize>(
    reader: &mut impl Read,
    length: usize,
) -> Result<[u8; N], FrameError> {
    if length != N {
        return Err(FrameError::Length);
    }
    let mut payload = [0; N];
    reader.read_exact(&mut payload)?;
    Ok(payload)
}

fn read_workload_data(reader: &mut impl Read, length: usize) -> Result<Vec<u8>, FrameError> {
    if length > MAX_WORKLOAD_CHUNK {
        return Err(FrameError::Length);
    }
    let mut payload = vec![0; length];
    reader.read_exact(&mut payload)?;
    Ok(payload)
}

/// Write and flush a workload frame, validating it before writing any bytes.
pub fn write_workload_frame<T: Write>(
    writer: &mut T,
    frame: &WorkloadFrame,
) -> Result<(), FrameError> {
    use WorkloadFrame::*;

    let window;
    let credit;
    let (kind, payload): (u8, &[u8]) = match frame {
        Started => (1, &[]),
        StartError(error) => (2, &[*error as u8]),
        StdinData(data) => (3, data),
        StdinEof => (4, &[]),
        Signal(signal) => (5, &[*signal as u8]),
        WindowSize { rows, cols } => {
            validate_window_size(*rows, *cols)?;
            let [row_hi, row_lo] = rows.to_be_bytes();
            let [col_hi, col_lo] = cols.to_be_bytes();
            window = [row_hi, row_lo, col_hi, col_lo];
            (6, &window)
        }
        StdoutData(data) => (7, data),
        StderrData(data) => (8, data),
        Exit(code) => (9, std::slice::from_ref(code)),
        SessionError(error) => (10, &[*error as u8]),
        StdinCredit(n) => {
            credit = validate_credit(*n)?.to_be_bytes();
            (11, &credit)
        }
    };
    if payload.len() > MAX_WORKLOAD_CHUNK {
        return Err(FrameError::Length);
    }
    let [a, b, c, d] = (payload.len() as u32).to_be_bytes();
    writer.write_all(&[kind, a, b, c, d])?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

fn validate_window_size(rows: u16, cols: u16) -> Result<(), FrameError> {
    if rows == 0 || cols == 0 {
        return Err(FrameError::InvalidWorkloadFrame);
    }
    Ok(())
}

fn validate_credit(n: u32) -> Result<u32, FrameError> {
    if n == 0 || n > MAX_WORKLOAD_CHUNK as u32 {
        Err(FrameError::InvalidWorkloadFrame)
    } else {
        Ok(n)
    }
}

pub fn read_frame<T: Read>(reader: &mut T) -> Result<Vec<u8>, FrameError> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header)?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > MAX_FRAME {
        return Err(FrameError::Length);
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    Ok(body)
}

pub fn write_frame<T: Write>(writer: &mut T, body: &[u8]) -> Result<(), FrameError> {
    if body.is_empty() || body.len() > MAX_FRAME {
        return Err(FrameError::Length);
    }
    writer.write_all(&(body.len() as u32).to_be_bytes())?;
    writer.write_all(body)?;
    writer.flush()?;
    Ok(())
}

pub fn decode_request(body: &[u8]) -> Result<Request, FrameError> {
    if body.is_empty() || body.len() > MAX_FRAME {
        return Err(FrameError::Length);
    }
    let request: Request = serde_json::from_slice(body)?;
    request.operation.validate()?;
    Ok(request)
}

pub fn encode_response(response: &Response) -> Result<Vec<u8>, FrameError> {
    encode_json(response)
}

fn encode_json(value: &impl Serialize) -> Result<Vec<u8>, FrameError> {
    let body = serde_json::to_vec(value)?;
    if body.is_empty() || body.len() > MAX_FRAME {
        return Err(FrameError::Length);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn framing_round_trips_big_endian_payload() {
        let mut frame = Vec::new();
        write_frame(&mut frame, b"hello").unwrap();
        assert_eq!(&frame[..4], &[0, 0, 0, 5]);
        assert_eq!(read_frame(&mut Cursor::new(frame)).unwrap(), b"hello");
    }

    #[test]
    fn rejects_oversized_frame_before_allocating_body() {
        let frame = ((MAX_FRAME as u32) + 1).to_be_bytes();
        assert!(matches!(
            read_frame(&mut Cursor::new(frame)),
            Err(FrameError::Length)
        ));
    }

    #[test]
    fn rejects_unknown_fields() {
        let bytes = br#"{"version":1,"request_id":"x","operation":{"kind":"ReconcileNetwork","network":"blue","config":{}}}"#;
        assert!(decode_request(bytes).is_err());
    }

    #[test]
    fn overlay_request_contains_only_the_network_selector() {
        let request = Request {
            version: VERSION,
            request_id: "x".into(),
            operation: Operation::ReconcileOverlay {
                network: "blue".into(),
            },
        };
        let encoded = serde_json::to_value(&request).unwrap();
        assert_eq!(
            encoded,
            serde_json::json!({
                "version": 1,
                "request_id": "x",
                "operation": {"kind": "ReconcileOverlay", "network": "blue"}
            })
        );
        assert!(decode_request(
            br#"{"version":1,"request_id":"x","operation":{"kind":"ReconcileOverlay","network":"blue","private_key":"secret"}}"#
        )
        .is_err());
    }

    #[test]
    fn rejects_empty_and_partial_frames() {
        assert!(matches!(
            read_frame(&mut Cursor::new([0, 0, 0, 0])),
            Err(FrameError::Length)
        ));
        assert!(matches!(
            read_frame(&mut Cursor::new([0, 0, 0, 2, b'x'])),
            Err(FrameError::Io(_))
        ));
    }

    #[test]
    fn vm_requests_round_trip_and_validate_selectors() {
        let attach = serde_json::json!({"kind":"VmAttach","network":"blue","subnet":"app",
            "endpoint":"api","domain_uuid":"BCCD0000-1000-2000-3000-000000000001",
            "mac":"52:54:00:01:02:03","requested_address":"2001:db8::2"});
        let detach = serde_json::json!({"kind":"VmDetach","network":"blue","endpoint":"api",
            "domain_uuid":"BCCD0000-1000-2000-3000-000000000001"});
        for op in [attach, detach] {
            let request = serde_json::json!({"version":1,"request_id":"vm-1","operation":op});
            let body = serde_json::to_vec(&request).unwrap();
            let decoded = decode_request(&body).expect("valid VM operation");
            assert_eq!(serde_json::to_value(&decoded).unwrap(), request);
            assert_eq!(
                decode_request(&encode_request(&decoded).unwrap()).unwrap(),
                decoded
            );
            for (field, value) in [
                ("network", "../etc"),
                ("subnet", "UPPER"),
                ("endpoint", ""),
                ("domain_uuid", "--connect"),
                ("domain_uuid", "zzzz0000-1000-2000-3000-000000000001"),
                ("mac", "52:54:00:01:2:03"),
                ("requested_address", "2001:db8::2/64"),
            ] {
                if op.get(field).is_none() {
                    continue;
                }
                let mut bad = request.clone();
                bad["operation"][field] = value.into();
                assert!(
                    decode_request(&serde_json::to_vec(&bad).unwrap()).is_err(),
                    "{field}"
                );
                if let Ok(typed) = serde_json::from_value::<Request>(bad) {
                    assert!(encode_request(&typed).is_err(), "{field}");
                }
            }
            let mut oversized_name = request.clone();
            oversized_name["operation"]["endpoint"] = "x".repeat(64).into();
            assert!(decode_request(&serde_json::to_vec(&oversized_name).unwrap()).is_err());
            let mut body = body;
            body.resize(MAX_FRAME + 1, b' ');
            assert!(matches!(decode_request(&body), Err(FrameError::Length)));
        }
    }

    #[test]
    fn plain_receipt_keeps_its_original_wire_shape() {
        let body = r#"{"revision":21,"status":"applied"}"#;
        let receipt: Receipt = serde_json::from_str(body).unwrap();
        assert_eq!(serde_json::to_string(&receipt).unwrap(), body);
    }

    fn workload_request() -> Request {
        Request {
            version: VERSION,
            request_id: "run-1".into(),
            operation: Operation::RunWorkload(RunWorkload {
                network: "blue".into(),
                subnet: "apps".into(),
                endpoint: "task-1".into(),
                argv: vec!["/bin/tool".into(), "one argument".into(), String::new()],
                env: vec![("PATH".into(), "/usr/bin".into())],
                cwd: "/tmp".into(),
                interactive: false,
            }),
        }
    }

    fn workload_mut(request: &mut Request) -> &mut RunWorkload {
        let Operation::RunWorkload(workload) = &mut request.operation else {
            unreachable!();
        };
        workload
    }

    fn assert_invalid_workload(request: &Request) {
        assert!(matches!(
            encode_request(request),
            Err(FrameError::InvalidWorkload)
        ));
        let body = serde_json::to_vec(request).unwrap();
        assert!(matches!(
            decode_request(&body),
            Err(FrameError::InvalidWorkload)
        ));
    }

    #[test]
    fn workload_request_uses_the_existing_json_frame() {
        let request = workload_request();
        let json = br#"{"version":1,"request_id":"run-1","operation":{"kind":"RunWorkload","network":"blue","subnet":"apps","endpoint":"task-1","argv":["/bin/tool","one argument",""],"env":[["PATH","/usr/bin"]],"cwd":"/tmp","interactive":false}}"#;
        let mut wire = Vec::new();
        write_frame(&mut wire, &encode_request(&request).unwrap()).unwrap();
        let body = read_frame(&mut Cursor::new(wire)).unwrap();
        assert_eq!(body, json);
        assert_eq!(decode_request(&body).unwrap(), request);
    }

    #[test]
    fn workload_request_rejects_unknown_and_missing_fields() {
        let mut json = serde_json::to_value(workload_request()).unwrap();
        let operation = json["operation"].as_object_mut().unwrap();
        operation.insert("uid".into(), serde_json::json!(0));
        assert!(matches!(
            decode_request(&serde_json::to_vec(&json).unwrap()),
            Err(FrameError::Json(_))
        ));

        let operation = json["operation"].as_object_mut().unwrap();
        operation.remove("uid");
        operation.remove("interactive");
        assert!(matches!(
            decode_request(&serde_json::to_vec(&json).unwrap()),
            Err(FrameError::Json(_))
        ));
    }

    #[test]
    fn workload_request_requires_process_compatible_fields() {
        let request = workload_request();
        for edit in [
            |run: &mut RunWorkload| run.argv.clear(),
            |run: &mut RunWorkload| run.argv[0].clear(),
            |run: &mut RunWorkload| run.argv[1] = "argument\0".into(),
            |run: &mut RunWorkload| run.cwd.clear(),
            |run: &mut RunWorkload| run.env[0].0 = "BAD=NAME".into(),
            |run: &mut RunWorkload| run.env[0].1 = "value\0".into(),
            |run: &mut RunWorkload| run.env.push(("PATH".into(), String::new())),
            |run: &mut RunWorkload| run.subnet.clear(),
        ] {
            let mut invalid = request.clone();
            edit(workload_mut(&mut invalid));
            assert_invalid_workload(&invalid);
        }
    }

    #[test]
    fn workload_request_limits_argv_count() {
        let mut request = workload_request();
        workload_mut(&mut request).argv.resize(256, String::new());
        assert!(decode_request(&encode_request(&request).unwrap()).is_ok());
        workload_mut(&mut request).argv.push(String::new());
        assert_invalid_workload(&request);
    }

    #[test]
    fn workload_request_limits_argument_bytes() {
        let mut request = workload_request();
        workload_mut(&mut request).argv[1] = "é".repeat(64 * 1024);
        assert!(decode_request(&encode_request(&request).unwrap()).is_ok());
        workload_mut(&mut request).argv[1].push('x');
        assert_invalid_workload(&request);
    }

    #[test]
    fn workload_request_limits_process_environment_bytes() {
        let mut request = workload_request();
        workload_mut(&mut request).env = vec![
            ("A".into(), "x".repeat(128 * 1024 - b"A=\0".len())),
            ("B".into(), "x".repeat(128 * 1024 - b"B=\0".len())),
        ];
        assert!(decode_request(&encode_request(&request).unwrap()).is_ok());
        workload_mut(&mut request).env[0].1.push('x');
        assert_invalid_workload(&request);
    }

    #[test]
    fn workload_request_limits_encoded_json_bytes() {
        let mut request = workload_request();
        workload_mut(&mut request).argv = vec!["x".repeat(128 * 1024); 8];
        assert!(matches!(encode_request(&request), Err(FrameError::Length)));
        let mut body = serde_json::to_vec(&request).unwrap();
        assert!(matches!(decode_request(&body), Err(FrameError::Length)));

        body = serde_json::to_vec(&workload_request()).unwrap();
        body.resize(1024 * 1024, b' ');
        assert!(decode_request(&body).is_ok());
        body.push(b' ');
        assert!(matches!(decode_request(&body), Err(FrameError::Length)));
    }

    #[test]
    fn workload_frames_round_trip_with_stable_wire_values() {
        use WorkloadFrame::*;
        let cases: [(WorkloadFrame, &[u8]); 11] = [
            (StdinCredit(65536), &[11, 0, 0, 0, 4, 0, 1, 0, 0]),
            (Started, &[1, 0, 0, 0, 0]),
            (StartError(WorkloadError::ExecFailed), &[2, 0, 0, 0, 1, 9]),
            (StdinData(vec![0xff]), &[3, 0, 0, 0, 1, 0xff]),
            (StdinEof, &[4, 0, 0, 0, 0]),
            (Signal(WorkloadSignal::Term), &[5, 0, 0, 0, 1, 15]),
            (
                WindowSize {
                    rows: 258,
                    cols: 772,
                },
                &[6, 0, 0, 0, 4, 1, 2, 3, 4],
            ),
            (StdoutData(vec![0, 1]), &[7, 0, 0, 0, 2, 0, 1]),
            (StderrData(vec![2, 3]), &[8, 0, 0, 0, 2, 2, 3]),
            (Exit(143), &[9, 0, 0, 0, 1, 143]),
            (
                SessionError(WorkloadError::CleanupFailed),
                &[10, 0, 0, 0, 1, 11],
            ),
        ];
        let mut output = Vec::new();
        for (frame, expected) in &cases {
            let offset = output.len();
            write_workload_frame(&mut output, frame).unwrap();
            assert_eq!(&output[offset..], *expected);
        }
        let mut input = Cursor::new(output);
        for (expected, _) in cases {
            assert_eq!(read_workload_frame(&mut input).unwrap(), expected);
        }
        assert_eq!(input.position() as usize, input.get_ref().len());
    }

    #[test]
    fn workload_frames_reject_unknown_types_and_error_codes() {
        for wire in [
            [0xff, 0, 0, 0, 1, 0],
            [2, 0, 0, 0, 1, 0xff],
            [10, 0, 0, 0, 1, 0xff],
        ] {
            assert!(matches!(
                read_workload_frame(&mut Cursor::new(wire)),
                Err(FrameError::InvalidWorkloadFrame)
            ));
        }
    }

    #[test]
    fn workload_frames_reject_truncated_headers_and_payloads() {
        for wire in [
            &[1, 0, 0, 0][..],
            &[7, 0, 0, 0, 2, 0][..],
            &[6, 0, 0, 0, 4, 0, 1][..],
        ] {
            assert!(
                matches!(read_workload_frame(&mut Cursor::new(wire)), Err(FrameError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof)
            );
        }
    }

    #[test]
    fn workload_frames_check_control_lengths_before_reading_payloads() {
        for (kind, length) in [
            (1, 1),
            (2, 0),
            (4, 1),
            (5, 2),
            (6, 3),
            (9, 2),
            (10, 0),
            (11, 3),
        ] {
            assert!(matches!(
                read_workload_frame(&mut Cursor::new([kind, 0, 0, 0, length])),
                Err(FrameError::Length)
            ));
        }
    }

    #[test]
    fn stdin_credit_must_be_positive_and_fit_the_window() {
        for n in [0_u32, 65537, u32::MAX] {
            assert!(write_workload_frame(&mut Vec::new(), &WorkloadFrame::StdinCredit(n)).is_err());
            let mut bytes = vec![11, 0, 0, 0, 4];
            bytes.extend(n.to_be_bytes());
            assert!(read_workload_frame(&mut bytes.as_slice()).is_err());
        }
    }

    #[test]
    fn workload_frames_bound_all_data_chunks() {
        use WorkloadFrame::*;
        let factories: [fn(Vec<u8>) -> WorkloadFrame; 3] = [StdinData, StdoutData, StderrData];
        for (kind, make_frame) in [3, 7, 8].into_iter().zip(factories) {
            let max = 64 * 1024;
            let boundary = make_frame(vec![0xff; max]);
            let mut wire = Vec::new();
            write_workload_frame(&mut wire, &boundary).unwrap();
            assert_eq!(
                read_workload_frame(&mut Cursor::new(wire)).unwrap(),
                boundary
            );
            assert!(matches!(
                write_workload_frame(&mut Vec::new(), &make_frame(vec![0; max + 1])),
                Err(FrameError::Length)
            ));
            assert!(matches!(
                read_workload_frame(&mut Cursor::new([kind, 0, 1, 0, 1])),
                Err(FrameError::Length)
            ));
        }
    }

    #[test]
    fn workload_frames_accept_only_supported_signals() {
        for (code, signal) in [
            (1, WorkloadSignal::Hup),
            (2, WorkloadSignal::Int),
            (3, WorkloadSignal::Quit),
            (15, WorkloadSignal::Term),
        ] {
            assert_eq!(
                read_workload_frame(&mut Cursor::new([5, 0, 0, 0, 1, code])).unwrap(),
                WorkloadFrame::Signal(signal)
            );
        }
        for code in [0, 9, 255] {
            assert!(matches!(
                read_workload_frame(&mut Cursor::new([5, 0, 0, 0, 1, code])),
                Err(FrameError::InvalidWorkloadFrame)
            ));
        }
    }

    #[test]
    fn workload_frames_reject_zero_window_dimensions() {
        for (rows, cols) in [(0u8, 1u8), (1, 0)] {
            assert!(matches!(
                read_workload_frame(&mut Cursor::new([6, 0, 0, 0, 4, 0, rows, 0, cols])),
                Err(FrameError::InvalidWorkloadFrame)
            ));
            let frame = WorkloadFrame::WindowSize {
                rows: rows.into(),
                cols: cols.into(),
            };
            let mut wire = Vec::new();
            assert!(matches!(
                write_workload_frame(&mut wire, &frame),
                Err(FrameError::InvalidWorkloadFrame)
            ));
            assert!(wire.is_empty());
        }
    }
}

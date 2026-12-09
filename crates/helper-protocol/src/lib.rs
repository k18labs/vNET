//! Strict, bounded wire protocol shared by vNET helper clients and service.

use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use thiserror::Error;

pub const VERSION: u16 = 1;
pub const MAX_FRAME: usize = 1024 * 1024;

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
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("frame length is invalid")]
    Length,
    #[error("frame JSON is invalid")]
    Json(#[from] serde_json::Error),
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
    Ok(serde_json::from_slice(body)?)
}

pub fn encode_response(response: &Response) -> Result<Vec<u8>, FrameError> {
    let body = serde_json::to_vec(response)?;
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
}

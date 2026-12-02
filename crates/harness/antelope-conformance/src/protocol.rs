//! Language-neutral, length-prefixed IPC wire protocol (`ANCR` v1).
//!
//! Every frame transmitted over stdin/stdout pipes consists of a fixed 12-byte
//! header followed by `payload_len` payload bytes:
//!
//! ```text
//! Offset  Size  Field
//! 0       4     Magic bytes: b"ANCR" (0x41 0x4E 0x43 0x52)
//! 4       2     Protocol version (u16 LE): 1
//! 6       1     Codec tag (u8): 1 = canonical JSON envelope (2 reserved for Protobuf/binary)
//! 7       1     Flags (u8): 0 (reserved; must be 0 in v1)
//! 8       4     Payload length (u32 LE): N (1 <= N <= max_frame_bytes)
//! 12      N     Payload bytes
//! ```
//!
//! Workers MUST keep `stdout` strictly binary-clean for `ANCR` frames and emit
//! all human-readable diagnostics exclusively to `stderr`.

use std::io::{Read, Write};

use antelope_primitives::Checksum256;
use serde::{Deserialize, Serialize};

use crate::{ConformanceError, FixtureEnvelope, HarnessKind, OracleResponse, OracleStatus};

/// Four-byte ASCII frame magic identifying an Antelope Conformance Runner frame.
pub const PROTOCOL_MAGIC: [u8; 4] = *b"ANCR";

/// Current IPC wire protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Fixed byte length of the binary frame header (`magic + version + codec + flags + len`).
pub const FRAME_HEADER_LEN: usize = 12;

/// Payload codec tag inside the 12-byte frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum WireCodec {
    /// UTF-8 canonical JSON [`WireEnvelope`] carrying lowercase-hex raw FC/fixture bytes.
    JsonV1 = 1,
}

impl WireCodec {
    /// Parses a wire codec tag byte.
    pub fn from_byte(tag: u8) -> Result<Self, ConformanceError> {
        match tag {
            1 => Ok(Self::JsonV1),
            other => Err(ConformanceError::Transport(format!(
                "unsupported ANCR wire codec tag {other} (expected 1 = JsonV1)"
            ))),
        }
    }
}

/// Structured protocol-level error codes returned by a worker in [`WireEnvelope::Error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireErrorCode {
    /// Requested harness is not implemented by this worker.
    UnsupportedHarness,
    /// Malformed envelope, invalid hex, or protocol violation.
    InvalidRequest,
    /// Frame exceeded worker's configured frame limit.
    FrameTooLarge,
    /// Unexpected internal worker failure.
    Internal,
}

/// Language-neutral IPC message envelope serialized inside each `ANCR` frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WireEnvelope {
    /// Initial handshake sent by the host immediately after spawning the worker.
    Hello {
        /// Host/runner identifier (e.g. `"antelope-conformance"`).
        client_name: String,
        /// Host protocol version (must match [`PROTOCOL_VERSION`]).
        protocol_version: u16,
    },
    /// Handshake acknowledgement returned by the worker announcing its capabilities.
    HelloAck {
        /// Human-readable oracle identifier (e.g. `"spring-ipc-v1.3.0-dev"`).
        oracle_name: String,
        /// Worker software version or commit SHA.
        oracle_version: String,
        /// Protocol version negotiated by the worker (must match [`PROTOCOL_VERSION`]).
        protocol_version: u16,
        /// Conformance harnesses implemented by this worker.
        supported_harnesses: Vec<HarnessKind>,
    },
    /// Fixture execution request carrying raw Antelope FC / fixture bytes as lowercase hex.
    Execute {
        /// Monotonic correlation ID echoed verbatim by the worker's reply.
        request_id: u64,
        /// Target conformance harness.
        harness: HarnessKind,
        /// Stable fixture identifier.
        fixture_id: String,
        /// Lowercase hex-encoded raw fixture input bytes.
        input_hex: String,
        /// Optional lowercase hex-encoded expected SHA-256 digest (64 hex chars).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_output_digest_hex: Option<String>,
    },
    /// Fixture execution result returned by the worker.
    ExecuteResult {
        /// Matching correlation ID from [`WireEnvelope::Execute`].
        request_id: u64,
        /// Target conformance harness echoed for verification.
        harness: HarnessKind,
        /// Matching fixture identifier echoed for verification.
        fixture_id: String,
        /// Deterministic execution status (`ok`, `rejected`, or `trapped`).
        status: OracleStatus,
        /// Lowercase hex-encoded canonical output bytes.
        output_hex: String,
        /// Optional human-readable diagnostic (never compared for consensus equality).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        diagnostic: Option<String>,
    },
    /// Protocol or transport error reported by the worker.
    Error {
        /// Optional correlated request ID if the error occurred while servicing a request.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<u64>,
        /// Machine-readable error category.
        code: WireErrorCode,
        /// Human-readable diagnostic description.
        message: String,
    },
    /// Graceful shutdown signal; worker flushes pending writes and exits with code 0.
    Shutdown,
}

impl WireEnvelope {
    /// Builds an [`WireEnvelope::Execute`] frame from a high-level [`FixtureEnvelope`].
    #[must_use]
    pub fn from_fixture(request_id: u64, fixture: &FixtureEnvelope) -> Self {
        Self::Execute {
            request_id,
            harness: fixture.harness,
            fixture_id: fixture.fixture_id.clone(),
            input_hex: hex::encode(&fixture.input_bytes),
            expected_output_digest_hex: fixture
                .expected_output_digest
                .map(|digest| hex::encode(digest.0)),
        }
    }

    /// Parses a [`WireEnvelope::Execute`] into a high-level [`FixtureEnvelope`] + `request_id`.
    pub fn into_fixture(self) -> Result<(u64, FixtureEnvelope), ConformanceError> {
        match self {
            Self::Execute {
                request_id,
                harness,
                fixture_id,
                input_hex,
                expected_output_digest_hex,
            } => {
                let input_bytes = hex::decode(&input_hex).map_err(|err| {
                    ConformanceError::Transport(format!(
                        "invalid input_hex on request {request_id}: {err}"
                    ))
                })?;
                let expected_output_digest = match expected_output_digest_hex {
                    Some(hex_str) => {
                        let raw = hex::decode(&hex_str).map_err(|err| {
                            ConformanceError::Transport(format!(
                                "invalid expected_output_digest_hex on request {request_id}: {err}"
                            ))
                        })?;
                        let bytes: [u8; 32] = raw.try_into().map_err(|v: Vec<u8>| {
                            ConformanceError::Transport(format!(
                                "expected_output_digest must be 32 bytes, got {}",
                                v.len()
                            ))
                        })?;
                        Some(Checksum256(bytes))
                    }
                    None => None,
                };
                Ok((
                    request_id,
                    FixtureEnvelope {
                        harness,
                        fixture_id,
                        input_bytes,
                        expected_output_digest,
                    },
                ))
            }
            other => Err(ConformanceError::Transport(format!(
                "expected Execute envelope, got {other:?}"
            ))),
        }
    }

    /// Builds a [`WireEnvelope::ExecuteResult`] frame from a high-level [`OracleResponse`].
    #[must_use]
    pub fn from_response(request_id: u64, response: &OracleResponse) -> Self {
        Self::ExecuteResult {
            request_id,
            harness: response.harness,
            fixture_id: response.fixture_id.clone(),
            status: response.status,
            output_hex: hex::encode(&response.output_bytes),
            diagnostic: response.diagnostic.clone(),
        }
    }

    /// Parses a [`WireEnvelope::ExecuteResult`] into `(request_id, OracleResponse)`.
    pub fn into_response(self) -> Result<(u64, OracleResponse), ConformanceError> {
        match self {
            Self::ExecuteResult {
                request_id,
                harness,
                fixture_id,
                status,
                output_hex,
                diagnostic,
            } => {
                let output_bytes = hex::decode(&output_hex).map_err(|err| {
                    ConformanceError::Transport(format!(
                        "invalid output_hex on response {request_id}: {err}"
                    ))
                })?;
                Ok((
                    request_id,
                    OracleResponse {
                        harness,
                        fixture_id,
                        status,
                        output_bytes,
                        diagnostic,
                    },
                ))
            }
            other => Err(ConformanceError::Transport(format!(
                "expected ExecuteResult envelope, got {other:?}"
            ))),
        }
    }
}

/// Encodes and writes one length-prefixed `ANCR` v1 frame, then flushes `writer`.
pub fn write_frame<W: Write>(
    writer: &mut W,
    envelope: &WireEnvelope,
    max_frame_bytes: usize,
) -> Result<(), ConformanceError> {
    let payload = serde_json::to_vec(envelope).map_err(|err| {
        ConformanceError::Transport(format!("failed to serialize ANCR envelope: {err}"))
    })?;
    if payload.len() > max_frame_bytes {
        return Err(ConformanceError::FrameTooLarge {
            actual: payload.len(),
            limit: max_frame_bytes,
        });
    }
    let payload_len =
        u32::try_from(payload.len()).map_err(|_| ConformanceError::FrameTooLarge {
            actual: payload.len(),
            limit: max_frame_bytes,
        })?;

    let mut header = [0u8; FRAME_HEADER_LEN];
    header[0..4].copy_from_slice(&PROTOCOL_MAGIC);
    header[4..6].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    header[6] = WireCodec::JsonV1 as u8;
    header[7] = 0;
    header[8..12].copy_from_slice(&payload_len.to_le_bytes());

    writer
        .write_all(&header)
        .and_then(|()| writer.write_all(&payload))
        .and_then(|()| writer.flush())
        .map_err(|err| ConformanceError::Transport(format!("failed to write ANCR frame: {err}")))
}

/// Reads and decodes one length-prefixed `ANCR` v1 frame from `reader`.
///
/// Returns `Ok(None)` on a clean EOF at a frame boundary (0 bytes read).
pub fn read_frame<R: Read>(
    reader: &mut R,
    max_frame_bytes: usize,
) -> Result<Option<WireEnvelope>, ConformanceError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    let mut filled = 0usize;
    while filled < FRAME_HEADER_LEN {
        match reader.read(&mut header[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => {
                return Err(ConformanceError::Transport(format!(
                    "unexpected EOF after {filled}/{FRAME_HEADER_LEN} header bytes"
                )));
            }
            Ok(n) => filled += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(ConformanceError::Transport(format!(
                    "failed to read ANCR header: {err}"
                )));
            }
        }
    }

    if header[0..4] != PROTOCOL_MAGIC {
        let preview = String::from_utf8_lossy(&header);
        return Err(ConformanceError::Transport(format!(
            "invalid ANCR frame magic {:02x?} (text preview: {:?}; ensure worker logs go to stderr, not stdout)",
            &header[0..4],
            preview
        )));
    }

    let version = u16::from_le_bytes([header[4], header[5]]);
    if version != PROTOCOL_VERSION {
        return Err(ConformanceError::Transport(format!(
            "unsupported ANCR protocol version {version} (expected {PROTOCOL_VERSION})"
        )));
    }

    let _codec = WireCodec::from_byte(header[6])?;

    if header[7] != 0 {
        return Err(ConformanceError::Transport(format!(
            "unsupported non-zero ANCR flags byte 0x{:02x}",
            header[7]
        )));
    }

    let payload_len = u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;
    if payload_len == 0 {
        return Err(ConformanceError::Transport(
            "invalid zero-length ANCR payload".into(),
        ));
    }
    if payload_len > max_frame_bytes {
        return Err(ConformanceError::FrameTooLarge {
            actual: payload_len,
            limit: max_frame_bytes,
        });
    }

    let mut payload = vec![0u8; payload_len];
    reader.read_exact(&mut payload).map_err(|err| {
        ConformanceError::Transport(format!(
            "failed to read {payload_len}-byte ANCR payload: {err}"
        ))
    })?;

    let envelope = serde_json::from_slice::<WireEnvelope>(&payload).map_err(|err| {
        ConformanceError::Transport(format!("failed to decode ANCR JSON envelope: {err}"))
    })?;
    Ok(Some(envelope))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::DEFAULT_MAX_FRAME_BYTES;

    #[test]
    fn frame_round_trip_and_clean_eof() {
        let mut wire = Vec::new();
        let fixture = FixtureEnvelope {
            harness: HarnessKind::CodecV1,
            fixture_id: "fc_varuint_01".into(),
            input_bytes: vec![0x80, 0x01, 0xff],
            expected_output_digest: Some(Checksum256([0xab; 32])),
        };
        let req = WireEnvelope::from_fixture(7, &fixture);
        write_frame(&mut wire, &req, DEFAULT_MAX_FRAME_BYTES).unwrap();
        assert_eq!(&wire[0..4], b"ANCR");
        assert_eq!(u16::from_le_bytes([wire[4], wire[5]]), 1);
        assert_eq!(wire[6], 1);
        assert_eq!(wire[7], 0);

        let mut cursor = Cursor::new(wire);
        let decoded = read_frame(&mut cursor, DEFAULT_MAX_FRAME_BYTES)
            .unwrap()
            .expect("frame present");
        let (req_id, round_tripped) = decoded.into_fixture().unwrap();
        assert_eq!(req_id, 7);
        assert_eq!(round_tripped, fixture);
        assert_eq!(
            read_frame(&mut cursor, DEFAULT_MAX_FRAME_BYTES).unwrap(),
            None
        );
    }

    #[test]
    fn rejects_stdout_log_pollution_and_oversized_frames() {
        let mut bad = Cursor::new(b"info: nodeos starting\n".to_vec());
        let err = read_frame(&mut bad, DEFAULT_MAX_FRAME_BYTES).unwrap_err();
        assert!(matches!(err, ConformanceError::Transport(msg) if msg.contains("stderr")));

        let env = WireEnvelope::Hello {
            client_name: "oversized-client".into(),
            protocol_version: PROTOCOL_VERSION,
        };
        let mut sink = Vec::new();
        let err = write_frame(&mut sink, &env, 8).unwrap_err();
        assert!(matches!(
            err,
            ConformanceError::FrameTooLarge { limit: 8, .. }
        ));
    }
}

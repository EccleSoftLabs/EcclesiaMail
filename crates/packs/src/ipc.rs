//! Length-prefixed JSON-RPC 2.0 IPC protocol over OS pipes and local sockets.
//!
//! Security invariants:
//! - Strictly CBOR-free, deterministic UTF-8 JSON-RPC 2.0 frames prefixed by a 4-byte big-endian
//!   payload length (`<= MAX_IPC_FRAME_BYTES`).
//! - Zero localhost TCP/UDP ports: only OS anonymous pipes (attached directly to
//!   [`ecclesiamail_platform::sandbox::SandboxedChild`]), Windows local named pipes
//!   (`\\.\pipe\ecclesiamail-*`), or Unix domain sockets inside the sandbox scratch folder.
//! - Out-of-process pack helpers are spawned EXCLUSIVELY through [`SandboxedChild::spawn`].

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use ecclesiamail_platform::sandbox::{SandboxError, SandboxPolicy, SandboxStatus, SandboxedChild};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// JSON-RPC protocol version tag carried on every IPC message.
pub const JSONRPC_VERSION: &str = "2.0";

/// Maximum permitted length of a single framed IPC message (16 MiB).
pub const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Default per-call read/write timeout enforced on sandboxed pack IPC calls.
pub const DEFAULT_IPC_TIMEOUT: Duration = Duration::from_secs(30);

/// Standard JSON-RPC 2.0 parse error code.
pub const ERR_PARSE: i32 = -32700;
/// Standard JSON-RPC 2.0 invalid request code.
pub const ERR_INVALID_REQUEST: i32 = -32600;
/// Standard JSON-RPC 2.0 method not found code.
pub const ERR_METHOD_NOT_FOUND: i32 = -32601;
/// Standard JSON-RPC 2.0 invalid parameters code.
pub const ERR_INVALID_PARAMS: i32 = -32602;
/// Standard JSON-RPC 2.0 internal error code.
pub const ERR_INTERNAL: i32 = -32603;
/// Pack-specific error code when a partner-gated transport lacks authorization.
pub const ERR_PARTNER_AUTH_REQUIRED: i32 = -32010;
/// Pack-specific error code when a Tor-routed image fetch refuses clearnet downgrade.
pub const ERR_CLEARNET_BLOCKED: i32 = -32020;

/// Errors returned during framed JSON-RPC serialization, transport validation, or sandboxed calls.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum IpcError {
    /// Attempted to use a non-local, TCP, or traversal-tainted IPC endpoint.
    #[error("forbidden IPC transport endpoint: {0}")]
    ForbiddenEndpoint(String),
    /// Frame header declared zero bytes or exceeded the configured ceiling.
    #[error("IPC frame length {len} bytes outside valid bounds (1..={max})")]
    InvalidFrameLength {
        /// Declared byte length.
        len: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// Stream reached EOF while reading a frame header or body.
    #[error("unexpected EOF on IPC channel")]
    UnexpectedEof,
    /// JSON serialization or deserialization failed.
    #[error("IPC JSON codec error: {0}")]
    Json(#[from] serde_json::Error),
    /// Remote sandboxed worker returned a structured JSON-RPC error object.
    #[error("pack worker RPC error {code}: {message}")]
    Rpc {
        /// JSON-RPC numeric error code.
        code: i32,
        /// Human-readable error message.
        message: String,
        /// Optional structured error details.
        data: Option<Value>,
    },
    /// Response `id` did not match the sent request `id`.
    #[error("IPC response id mismatch: expected {expected}, got {actual}")]
    ResponseIdMismatch {
        /// Expected request ID.
        expected: u64,
        /// Received response ID.
        actual: u64,
    },
    /// IPC request write or response read exceeded the configured timeout and the child was killed.
    #[error("IPC call `{method}` timed out after {timeout_ms} ms; sandboxed helper terminated")]
    Timeout {
        /// RPC method that timed out.
        method: String,
        /// Configured timeout in milliseconds.
        timeout_ms: u64,
    },
    /// Sandbox process creation or lifecycle failure.
    #[error("sandbox error: {0}")]
    Sandbox(#[from] SandboxError),
    /// Underlying pipe or socket I/O error.
    #[error("IPC I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Permitted local OS IPC transport channels (zero TCP/UDP ports).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcTransportKind {
    /// Inherited OS anonymous stdin/stdout pipes attached to [`SandboxedChild`].
    AnonymousPipes,
    /// Windows local named pipe (`\\.\pipe\ecclesiamail-<name>`).
    WindowsNamedPipe(String),
    /// POSIX Unix domain socket path strictly inside the sandbox scratch folder.
    UnixDomainSocket(PathBuf),
}

impl IpcTransportKind {
    /// Validates that this transport configuration uses strictly local OS IPC without TCP ports
    /// or path traversal.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError::ForbiddenEndpoint`] on invalid pipe names, remote hosts, or traversal.
    pub fn validate(&self) -> Result<(), IpcError> {
        match self {
            Self::AnonymousPipes => Ok(()),
            Self::WindowsNamedPipe(name) => validate_windows_named_pipe(name),
            Self::UnixDomainSocket(path) => validate_unix_socket_path(path),
        }
    }
}

/// Validates a Windows local named pipe path (`\\.\pipe\ecclesiamail-<safe-id>`).
///
/// Rejects remote server pipes (`\\server\pipe\...`), traversal (`..`), and TCP URIs.
///
/// # Errors
///
/// Returns [`IpcError::ForbiddenEndpoint`] if the pipe name violates local containment rules.
pub fn validate_windows_named_pipe(pipe_path: &str) -> Result<(), IpcError> {
    const PREFIX: &str = r"\\.\pipe\ecclesiamail-";
    let Some(suffix) = pipe_path.strip_prefix(PREFIX) else {
        return Err(IpcError::ForbiddenEndpoint(format!(
            "Windows named pipe must start with `{PREFIX}`, got `{pipe_path}`"
        )));
    };
    if suffix.is_empty()
        || suffix.len() > 96
        || suffix.contains("..")
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(IpcError::ForbiddenEndpoint(format!(
            "invalid Windows named pipe suffix `{suffix}`"
        )));
    }
    Ok(())
}

/// Validates a POSIX Unix domain socket path against traversal and TCP-style URIs.
///
/// # Errors
///
/// Returns [`IpcError::ForbiddenEndpoint`] on traversal, relative path, or forbidden URI syntax.
pub fn validate_unix_socket_path(path: &Path) -> Result<(), IpcError> {
    let text = path.to_string_lossy();
    if text.is_empty()
        || text.contains("://")
        || text.contains("127.0.0.1")
        || text.contains("localhost")
        || text.contains("..")
        || !path.is_absolute()
    {
        return Err(IpcError::ForbiddenEndpoint(format!(
            "invalid Unix domain socket path `{text}`"
        )));
    }
    Ok(())
}

/// Framed JSON-RPC 2.0 request envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcRequest {
    /// Must equal `"2.0"`.
    pub jsonrpc: String,
    /// Monotonic request correlation identifier.
    pub id: u64,
    /// Namespaced RPC method (for example `"aster.encrypt"` or `"system.ping"`).
    pub method: String,
    /// Structured JSON parameters object.
    #[serde(default)]
    pub params: Value,
}

impl IpcRequest {
    /// Creates a new JSON-RPC 2.0 request.
    #[must_use]
    pub fn new(id: u64, method: impl Into<String>, params: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            method: method.into(),
            params,
        }
    }
}

/// Structured JSON-RPC 2.0 error object returned inside [`IpcResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcRpcError {
    /// Numeric JSON-RPC error code.
    pub code: i32,
    /// Concise error summary.
    pub message: String,
    /// Optional structured diagnostic metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl IpcRpcError {
    /// Builds a JSON-RPC error without auxiliary data.
    #[must_use]
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    /// Builds a JSON-RPC error carrying structured JSON data.
    #[must_use]
    pub fn with_data(code: i32, message: impl Into<String>, data: Value) -> Self {
        Self {
            code,
            message: message.into(),
            data: Some(data),
        }
    }
}

/// Framed JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcResponse {
    /// Must equal `"2.0"`.
    pub jsonrpc: String,
    /// Echoed request correlation identifier.
    pub id: u64,
    /// Successful JSON result value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Error object when the call failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<IpcRpcError>,
}

impl IpcResponse {
    /// Constructs a successful JSON-RPC 2.0 response.
    #[must_use]
    pub fn ok(id: u64, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Constructs an error JSON-RPC 2.0 response.
    #[must_use]
    pub fn err(id: u64, error: IpcRpcError) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            result: None,
            error: Some(error),
        }
    }
}

/// Writes a single 4-byte big-endian length-prefixed payload frame and flushes `writer`.
///
/// # Errors
///
/// Returns [`IpcError::InvalidFrameLength`] if `payload` is empty or exceeds
/// [`MAX_IPC_FRAME_BYTES`], or [`IpcError::Io`] on write failure.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), IpcError> {
    if payload.is_empty() || payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(IpcError::InvalidFrameLength {
            len: payload.len(),
            max: MAX_IPC_FRAME_BYTES,
        });
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| IpcError::InvalidFrameLength {
        len: payload.len(),
        max: MAX_IPC_FRAME_BYTES,
    })?;
    writer.write_all(&len_u32.to_be_bytes())?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

/// Reads a single 4-byte big-endian length-prefixed frame bounded by `max_len`.
///
/// # Errors
///
/// Returns [`IpcError::UnexpectedEof`] on EOF, [`IpcError::InvalidFrameLength`] when the declared
/// length is zero or above `max_len`, or [`IpcError::Io`] on stream error.
pub fn read_frame<R: Read>(reader: &mut R, max_len: usize) -> Result<Vec<u8>, IpcError> {
    let mut header = [0u8; 4];
    match reader.read_exact(&mut header) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
            return Err(IpcError::UnexpectedEof);
        }
        Err(err) => return Err(IpcError::Io(err)),
    }
    let declared = u32::from_be_bytes(header) as usize;
    let bound = max_len.min(MAX_IPC_FRAME_BYTES);
    if declared == 0 || declared > bound {
        return Err(IpcError::InvalidFrameLength {
            len: declared,
            max: bound,
        });
    }
    let mut payload = vec![0u8; declared];
    match reader.read_exact(&mut payload) {
        Ok(()) => Ok(payload),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Err(IpcError::UnexpectedEof),
        Err(err) => Err(IpcError::Io(err)),
    }
}

/// Serializes `value` as JSON and writes it as a length-prefixed IPC frame.
///
/// # Errors
///
/// Returns [`IpcError`] on serialization or I/O failure.
pub fn write_json_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<(), IpcError> {
    let bytes = serde_json::to_vec(value)?;
    write_frame(writer, &bytes)
}

/// Reads a length-prefixed IPC frame and deserializes it from UTF-8 JSON.
///
/// # Errors
///
/// Returns [`IpcError`] on EOF, frame size overflow, JSON parse failure, or I/O error.
pub fn read_json_frame<R: Read, T: DeserializeOwned>(
    reader: &mut R,
    max_len: usize,
) -> Result<T, IpcError> {
    let bytes = read_frame(reader, max_len)?;
    let parsed = serde_json::from_slice(&bytes)?;
    Ok(parsed)
}

/// Runs a framed JSON-RPC 2.0 request/response loop over `reader` and `writer`.
///
/// Built-in system methods `"system.ping"` and `"system.shutdown"` are answered automatically;
/// all other methods are forwarded to `handler`. Cleanly returns `Ok(())` on EOF or shutdown.
///
/// # Errors
///
/// Returns [`IpcError`] on unrecoverable stream or write errors.
pub fn serve_framed_loop<R, W, F>(
    reader: &mut R,
    writer: &mut W,
    mut handler: F,
) -> Result<(), IpcError>
where
    R: Read,
    W: Write,
    F: FnMut(&IpcRequest) -> Result<Value, IpcRpcError>,
{
    loop {
        let frame = match read_frame(reader, MAX_IPC_FRAME_BYTES) {
            Ok(bytes) => bytes,
            Err(IpcError::UnexpectedEof) => return Ok(()),
            Err(err) => return Err(err),
        };
        let req: IpcRequest = match serde_json::from_slice(&frame) {
            Ok(req) => req,
            Err(err) => {
                let resp = IpcResponse::err(0, IpcRpcError::new(ERR_PARSE, err.to_string()));
                write_json_frame(writer, &resp)?;
                continue;
            }
        };
        if req.jsonrpc != JSONRPC_VERSION {
            let resp = IpcResponse::err(
                req.id,
                IpcRpcError::new(ERR_INVALID_REQUEST, "unsupported jsonrpc version"),
            );
            write_json_frame(writer, &resp)?;
            continue;
        }
        if req.method == "system.ping" {
            let resp = IpcResponse::ok(req.id, serde_json::json!({ "pong": true }));
            write_json_frame(writer, &resp)?;
            continue;
        }
        if req.method == "system.shutdown" {
            let resp = IpcResponse::ok(req.id, serde_json::json!({ "shutdown": true }));
            write_json_frame(writer, &resp)?;
            return Ok(());
        }

        let resp = match handler(&req) {
            Ok(val) => IpcResponse::ok(req.id, val),
            Err(rpc_err) => IpcResponse::err(req.id, rpc_err),
        };
        write_json_frame(writer, &resp)?;
    }
}

/// Framed JSON-RPC 2.0 client driving a pack helper launched strictly via [`SandboxedChild`].
#[derive(Debug)]
pub struct SandboxedPackClient {
    child: SandboxedChild,
    stdin: Option<File>,
    stdout: Option<File>,
    next_id: u64,
    max_frame_bytes: usize,
    call_timeout: Duration,
}

impl SandboxedPackClient {
    /// Launches `helper_binary` inside [`SandboxedChild`] under `policy` and connects over its
    /// anonymous stdin/stdout pipes with [`DEFAULT_IPC_TIMEOUT`] per-call deadline enforcement.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError::Sandbox`] if the OS sandbox refuses or fails to start the helper.
    pub fn spawn(
        helper_binary: &Path,
        args: &[&str],
        policy: SandboxPolicy,
    ) -> Result<Self, IpcError> {
        let mut child = SandboxedChild::spawn(helper_binary, args, policy)?;
        let stdin = child.take_stdin();
        let stdout = child.take_stdout();
        Ok(Self {
            child,
            stdin,
            stdout,
            next_id: 1,
            max_frame_bytes: MAX_IPC_FRAME_BYTES,
            call_timeout: DEFAULT_IPC_TIMEOUT,
        })
    }

    /// Configures a custom per-call IPC read/write timeout (minimum 1 ms).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.call_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Updates the per-call IPC read/write timeout (minimum 1 ms).
    pub fn set_timeout(&mut self, timeout: Duration) {
        self.call_timeout = timeout.max(Duration::from_millis(1));
    }

    /// Returns the active per-call IPC timeout.
    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.call_timeout
    }

    /// Returns the kernel-verified sandbox status of the child helper.
    #[must_use]
    pub fn sandbox_status(&self) -> &SandboxStatus {
        self.child.status()
    }

    /// Returns the OS process identifier of the sandboxed helper.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.child.pid()
    }

    /// Returns `true` if the underlying sandboxed helper process is still running.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.child.is_alive()
    }

    /// Sends one framed JSON-RPC 2.0 request over the child's anonymous pipe and awaits its reply
    /// within the configured [`Self::timeout`].
    ///
    /// If the child hangs during either the request write or the response read, the sandboxed
    /// child Job/process is terminated immediately so the host never blocks indefinitely.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError::Timeout`] if the call exceeds `self.timeout()`, or pipe/protocol/RPC
    /// errors on failure.
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, IpcError> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let req = IpcRequest::new(id, method, params);
        let req_bytes = serde_json::to_vec(&req)?;

        let mut stdin = self.stdin.take().ok_or_else(|| {
            IpcError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "sandboxed helper stdin pipe closed",
            ))
        })?;
        let mut stdout = self.stdout.take().ok_or_else(|| {
            IpcError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "sandboxed helper stdout pipe closed",
            ))
        })?;

        let max_frame_bytes = self.max_frame_bytes;
        let (tx, rx) = mpsc::sync_channel::<(Result<IpcResponse, IpcError>, File, File)>(1);
        let spawn_res = std::thread::Builder::new()
            .name("ecclesiamail-ipc-io".to_owned())
            .spawn(move || {
                let res = write_frame(&mut stdin, &req_bytes)
                    .and_then(|()| read_json_frame::<_, IpcResponse>(&mut stdout, max_frame_bytes));
                let _ = tx.send((res, stdin, stdout));
            });
        if let Err(err) = spawn_res {
            let _ = self.child.kill();
            return Err(IpcError::Io(err));
        }

        let resp = match rx.recv_timeout(self.call_timeout) {
            Ok((res, returned_stdin, returned_stdout)) => {
                self.stdin = Some(returned_stdin);
                self.stdout = Some(returned_stdout);
                res?
            }
            Err(RecvTimeoutError::Timeout) => {
                // Terminating the sandbox Job/process closes child pipe ends in the kernel so the
                // I/O thread unblocks and exits promptly without leaking handles or hanging.
                let _ = self.child.kill();
                let _ = self.child.wait_timeout(Duration::from_secs(2));
                let timeout_ms = u64::try_from(self.call_timeout.as_millis()).unwrap_or(u64::MAX);
                return Err(IpcError::Timeout {
                    method: method.to_owned(),
                    timeout_ms,
                });
            }
            Err(RecvTimeoutError::Disconnected) => {
                let _ = self.child.kill();
                let _ = self.child.wait_timeout(Duration::from_secs(2));
                return Err(IpcError::UnexpectedEof);
            }
        };

        if resp.id != id {
            return Err(IpcError::ResponseIdMismatch {
                expected: id,
                actual: resp.id,
            });
        }
        if let Some(err) = resp.error {
            return Err(IpcError::Rpc {
                code: err.code,
                message: err.message,
                data: err.data,
            });
        }
        Ok(resp.result.unwrap_or(Value::Null))
    }

    /// Requests graceful shutdown over IPC and waits for the sandboxed helper to exit.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] if waiting fails.
    pub fn shutdown(mut self) -> Result<u32, IpcError> {
        self.call_timeout = self.call_timeout.min(Duration::from_secs(2));
        let _ = self.call("system.shutdown", Value::Null);
        drop(self.stdin.take());
        drop(self.stdout.take());
        match self.child.wait_timeout(Duration::from_secs(5))? {
            Some(code) => Ok(code),
            None => {
                self.child.kill()?;
                Ok(1)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn validates_local_ipc_endpoints_and_rejects_tcp() {
        assert!(
            IpcTransportKind::WindowsNamedPipe(r"\\.\pipe\ecclesiamail-aster-1".to_owned())
                .validate()
                .is_ok()
        );
        assert!(
            IpcTransportKind::WindowsNamedPipe(r"\\evilhost\pipe\ecclesiamail-aster".to_owned())
                .validate()
                .is_err()
        );
        assert!(
            IpcTransportKind::UnixDomainSocket(PathBuf::from("http://127.0.0.1:18443"))
                .validate()
                .is_err()
        );
    }

    #[test]
    fn frames_and_dispatches_json_rpc_in_memory() {
        let mut req_buf = Vec::new();
        write_json_frame(
            &mut req_buf,
            &IpcRequest::new(1, "system.ping", Value::Null),
        )
        .expect("write ping");
        write_json_frame(
            &mut req_buf,
            &IpcRequest::new(2, "echo", serde_json::json!({ "msg": "hello" })),
        )
        .expect("write echo");
        write_json_frame(
            &mut req_buf,
            &IpcRequest::new(3, "system.shutdown", Value::Null),
        )
        .expect("write shutdown");

        let mut reader = Cursor::new(req_buf);
        let mut resp_buf = Vec::new();
        serve_framed_loop(&mut reader, &mut resp_buf, |req| {
            match req.method.as_str() {
                "echo" => Ok(req.params.clone()),
                other => Err(IpcRpcError::new(
                    ERR_METHOD_NOT_FOUND,
                    format!("unknown method `{other}`"),
                )),
            }
        })
        .expect("serve loop");

        let mut resp_reader = Cursor::new(resp_buf);
        let r1: IpcResponse = read_json_frame(&mut resp_reader, 65536).expect("r1");
        let r2: IpcResponse = read_json_frame(&mut resp_reader, 65536).expect("r2");
        let r3: IpcResponse = read_json_frame(&mut resp_reader, 65536).expect("r3");
        assert_eq!(r1.result, Some(serde_json::json!({ "pong": true })));
        assert_eq!(r2.result, Some(serde_json::json!({ "msg": "hello" })));
        assert_eq!(r3.result, Some(serde_json::json!({ "shutdown": true })));
    }
}

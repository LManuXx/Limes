//! Pure-Rust, zero-`unsafe` RESP2 Redis backend for distributed `principal` and
//! `global` budget synchronization across multi-replica LIMES gateways (M14.2).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use serde_json::Value;

use crate::jcs::to_jcs_bytes;
use crate::wal::{BudgetBackend, BudgetSnapshot, WalError};

/// Distributed budget store backed by any Redis-compatible RESP2 server.
///
/// Uses pure-Rust `TcpStream` framing with strict read/write timeouts and zero
/// C or `unsafe` dependencies.
pub struct RedisBudgetBackend {
    addr: String,
    key_prefix: String,
    password: Option<String>,
    timeout: Duration,
}

impl RedisBudgetBackend {
    /// Creates a Redis backend targeting `addr` (e.g. `"127.0.0.1:6379"`).
    #[must_use]
    pub fn new(addr: impl Into<String>, key_prefix: impl Into<String>, timeout: Duration) -> Self {
        Self {
            addr: addr.into(),
            key_prefix: key_prefix.into(),
            password: None,
            timeout,
        }
    }

    /// Configures an optional Redis `AUTH` password.
    #[must_use]
    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    fn key_for(&self, scope_key: &str, slot: u16) -> String {
        format!("{}:{scope_key}:{slot}", self.key_prefix)
    }

    fn connect(&self) -> Result<TcpStream, WalError> {
        let mut addrs = self.addr.to_socket_addrs().map_err(WalError::Io)?;
        let Some(sock_addr) = addrs.next() else {
            return Err(WalError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "could not resolve Redis address",
            )));
        };
        let stream = TcpStream::connect_timeout(&sock_addr, self.timeout)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        Ok(stream)
    }

    fn send_command(stream: &mut TcpStream, args: &[&[u8]]) -> Result<RespValue, WalError> {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
        for arg in args {
            buf.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
            buf.extend_from_slice(arg);
            buf.extend_from_slice(b"\r\n");
        }
        stream.write_all(&buf)?;
        stream.flush()?;
        read_resp(stream)
    }

    fn authenticate_if_needed(&self, stream: &mut TcpStream) -> Result<(), WalError> {
        let Some(ref pass) = self.password else {
            return Ok(());
        };
        match Self::send_command(stream, &[b"AUTH", pass.as_bytes()])? {
            RespValue::Simple(_) => Ok(()),
            RespValue::Error(msg) => Err(WalError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("Redis AUTH failed: {msg}"),
            ))),
            _ => Err(WalError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unexpected Redis AUTH reply",
            ))),
        }
    }
}

impl BudgetBackend for RedisBudgetBackend {
    fn get(&mut self, scope_key: &str, slot: u16) -> Result<BudgetSnapshot, WalError> {
        let mut stream = self.connect()?;
        self.authenticate_if_needed(&mut stream)?;
        let key = self.key_for(scope_key, slot);
        match Self::send_command(&mut stream, &[b"GET", key.as_bytes()])? {
            RespValue::Bulk(Some(bytes)) => {
                let parsed: BudgetSnapshot =
                    serde_json::from_slice(&bytes).map_err(|_| WalError::Corrupt { line: 1 })?;
                Ok(parsed)
            }
            RespValue::Bulk(None) => Ok(BudgetSnapshot::default()),
            RespValue::Error(msg) => Err(WalError::Io(std::io::Error::other(format!(
                "Redis GET error: {msg}"
            )))),
            _ => Err(WalError::Corrupt { line: 1 }),
        }
    }

    fn put(
        &mut self,
        scope_key: &str,
        slot: u16,
        snapshot: BudgetSnapshot,
    ) -> Result<(), WalError> {
        let mut stream = self.connect()?;
        self.authenticate_if_needed(&mut stream)?;
        let key = self.key_for(scope_key, slot);
        let value = serde_json::to_value(&snapshot).unwrap_or(Value::Null);
        let payload = to_jcs_bytes(&value);
        match Self::send_command(&mut stream, &[b"SET", key.as_bytes(), &payload])? {
            RespValue::Simple(_) => Ok(()),
            RespValue::Error(msg) => Err(WalError::Io(std::io::Error::other(format!(
                "Redis SET error: {msg}"
            )))),
            _ => Err(WalError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unexpected Redis SET reply",
            ))),
        }
    }

    fn compact(&mut self) -> Result<(), WalError> {
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
enum RespValue {
    Simple(String),
    Error(String),
    Bulk(Option<Vec<u8>>),
}

fn read_resp(stream: &mut TcpStream) -> Result<RespValue, WalError> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if n == 0 {
        return Err(WalError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "Redis closed connection",
        )));
    }
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let mut chars = trimmed.chars();
    let Some(prefix) = chars.next() else {
        return Err(WalError::Corrupt { line: 1 });
    };
    let rest = chars.as_str();
    match prefix {
        '+' => Ok(RespValue::Simple(rest.to_owned())),
        '-' => Ok(RespValue::Error(rest.to_owned())),
        '$' => {
            let len: isize = rest.parse().map_err(|_| WalError::Corrupt { line: 1 })?;
            if len < 0 {
                return Ok(RespValue::Bulk(None));
            }
            let len_u = usize::try_from(len).map_err(|_| WalError::Corrupt { line: 1 })?;
            if len_u > 1_048_576 {
                return Err(WalError::Corrupt { line: 1 });
            }
            let mut data = vec![0_u8; len_u];
            reader.read_exact(&mut data)?;
            let mut crlf = [0_u8; 2];
            reader.read_exact(&mut crlf)?;
            Ok(RespValue::Bulk(Some(data)))
        }
        _ => Err(WalError::Corrupt { line: 1 }),
    }
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
mod tests {
    use std::collections::HashMap;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    use super::*;
    use crate::wal::PrincipalBudgetStore;

    fn read_resp_array(reader: &mut BufReader<&mut TcpStream>) -> Option<Vec<Vec<u8>>> {
        let mut header = String::new();
        if reader.read_line(&mut header).ok()? == 0 {
            return None;
        }
        let count: usize = header.trim().strip_prefix('*')?.parse().ok()?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let mut len_line = String::new();
            reader.read_line(&mut len_line).ok()?;
            let len: usize = len_line.trim().strip_prefix('$')?.parse().ok()?;
            let mut buf = vec![0_u8; len];
            reader.read_exact(&mut buf).ok()?;
            let mut crlf = [0_u8; 2];
            reader.read_exact(&mut crlf).ok()?;
            out.push(buf);
        }
        Some(out)
    }

    #[test]
    fn redis_backend_roundtrips_shared_budgets_across_two_stores() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let db: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let db_srv = Arc::clone(&db);

        let srv = thread::spawn(move || {
            for mut stream in listener.incoming().take(3).flatten() {
                let mut reader = BufReader::new(&mut stream);
                let Some(args) = read_resp_array(&mut reader) else {
                    continue;
                };
                drop(reader);
                let cmd = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
                let resp = match cmd.as_str() {
                    "SET" => {
                        let k = String::from_utf8_lossy(&args[1]).into_owned();
                        db_srv.lock().unwrap().insert(k, args[2].clone());
                        b"+OK\r\n".to_vec()
                    }
                    "GET" => {
                        let k = String::from_utf8_lossy(&args[1]).into_owned();
                        if let Some(v) = db_srv.lock().unwrap().get(&k) {
                            let mut r = format!("${}\r\n", v.len()).into_bytes();
                            r.extend_from_slice(v);
                            r.extend_from_slice(b"\r\n");
                            r
                        } else {
                            b"$-1\r\n".to_vec()
                        }
                    }
                    _ => b"-ERR unknown\r\n".to_vec(),
                };
                let _ = stream.write_all(&resp);
            }
        });

        let b1 = RedisBudgetBackend::new(&addr, "limes_test", Duration::from_secs(2));
        let b2 = RedisBudgetBackend::new(&addr, "limes_test", Duration::from_secs(2));
        let mut store1 = PrincipalBudgetStore::with_backend(Box::new(b1));
        let mut store2 = PrincipalBudgetStore::with_backend(Box::new(b2));

        // Replica 1 writes spend:
        store1
            .put(
                "user:ada",
                0,
                BudgetSnapshot {
                    committed: 250_0000,
                    entries: vec![(1_700_000_000_000, 250_0000)],
                },
            )
            .unwrap();
        // Replica 2 immediately observes replica 1's spend (shared cluster state!):
        let snap = store2.get("user:ada", 0);
        assert_eq!(snap.committed, 250_0000);
        assert_eq!(snap.entries, vec![(1_700_000_000_000, 250_0000)]);
        // Missing key returns zero snapshot:
        assert_eq!(store2.get("user:nobody", 0).committed, 0);

        srv.join().unwrap();
    }
}

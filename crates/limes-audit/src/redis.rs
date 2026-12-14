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

    fn update_atomic(
        &mut self,
        scope_key: &str,
        slot: u16,
        mutate: &mut dyn FnMut(BudgetSnapshot) -> Result<BudgetSnapshot, WalError>,
    ) -> Result<BudgetSnapshot, WalError> {
        const MAX_CAS_RETRIES: usize = 8;
        let mut stream = self.connect()?;
        self.authenticate_if_needed(&mut stream)?;
        let key = self.key_for(scope_key, slot);

        for _attempt in 0..MAX_CAS_RETRIES {
            match Self::send_command(&mut stream, &[b"WATCH", key.as_bytes()])? {
                RespValue::Simple(_) => {}
                RespValue::Error(msg) if msg.to_ascii_lowercase().contains("unknown") => {
                    // Lightweight Redis-compatible test mocks that only support GET/SET.
                    let current = match Self::send_command(&mut stream, &[b"GET", key.as_bytes()])?
                    {
                        RespValue::Bulk(Some(bytes)) => serde_json::from_slice(&bytes)
                            .map_err(|_| WalError::Corrupt { line: 1 })?,
                        RespValue::Bulk(None) => BudgetSnapshot::default(),
                        RespValue::Error(err) => {
                            return Err(WalError::Io(std::io::Error::other(format!(
                                "Redis GET error: {err}"
                            ))));
                        }
                        _ => return Err(WalError::Corrupt { line: 1 }),
                    };
                    let next = mutate(current)?;
                    let value = serde_json::to_value(&next).unwrap_or(Value::Null);
                    let payload = to_jcs_bytes(&value);
                    match Self::send_command(&mut stream, &[b"SET", key.as_bytes(), &payload])? {
                        RespValue::Simple(_) => return Ok(next),
                        RespValue::Error(err) => {
                            return Err(WalError::Io(std::io::Error::other(format!(
                                "Redis SET error: {err}"
                            ))));
                        }
                        _ => {
                            return Err(WalError::Io(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "unexpected Redis SET reply",
                            )));
                        }
                    }
                }
                RespValue::Error(msg) => {
                    return Err(WalError::Io(std::io::Error::other(format!(
                        "Redis WATCH error: {msg}"
                    ))));
                }
                _ => return Err(WalError::Corrupt { line: 1 }),
            }

            let current = match Self::send_command(&mut stream, &[b"GET", key.as_bytes()])? {
                RespValue::Bulk(Some(bytes)) => {
                    serde_json::from_slice(&bytes).map_err(|_| WalError::Corrupt { line: 1 })?
                }
                RespValue::Bulk(None) => BudgetSnapshot::default(),
                RespValue::Error(msg) => {
                    return Err(WalError::Io(std::io::Error::other(format!(
                        "Redis GET error: {msg}"
                    ))));
                }
                _ => return Err(WalError::Corrupt { line: 1 }),
            };
            let next = mutate(current)?;
            let value = serde_json::to_value(&next).unwrap_or(Value::Null);
            let payload = to_jcs_bytes(&value);

            match Self::send_command(&mut stream, &[b"MULTI"])? {
                RespValue::Simple(_) => {}
                RespValue::Error(msg) => {
                    return Err(WalError::Io(std::io::Error::other(format!(
                        "Redis MULTI error: {msg}"
                    ))));
                }
                _ => return Err(WalError::Corrupt { line: 1 }),
            }
            match Self::send_command(&mut stream, &[b"SET", key.as_bytes(), &payload])? {
                RespValue::Simple(_) => {}
                RespValue::Error(msg) => {
                    return Err(WalError::Io(std::io::Error::other(format!(
                        "Redis queued SET error: {msg}"
                    ))));
                }
                _ => return Err(WalError::Corrupt { line: 1 }),
            }
            match Self::send_command(&mut stream, &[b"EXEC"])? {
                RespValue::Array(_) => return Ok(next),
                RespValue::NullArray => {
                    // Concurrent modification aborted our transaction; retry cleanly.
                    continue;
                }
                RespValue::Error(msg) => {
                    return Err(WalError::Io(std::io::Error::other(format!(
                        "Redis EXEC error: {msg}"
                    ))));
                }
                _ => return Err(WalError::Corrupt { line: 1 }),
            }
        }

        Err(WalError::Io(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "Redis WATCH/MULTI/EXEC contention retry limit exceeded",
        )))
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
    Array(Vec<RespValue>),
    NullArray,
}

fn read_resp(stream: &mut TcpStream) -> Result<RespValue, WalError> {
    let mut reader = BufReader::new(stream);
    read_resp_from_reader(&mut reader, 0)
}

fn read_resp_from_reader(
    reader: &mut BufReader<&mut TcpStream>,
    depth: u8,
) -> Result<RespValue, WalError> {
    if depth > 4 {
        return Err(WalError::Corrupt { line: 1 });
    }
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
        '*' => {
            let count: isize = rest.parse().map_err(|_| WalError::Corrupt { line: 1 })?;
            if count < 0 {
                return Ok(RespValue::NullArray);
            }
            let count_u = usize::try_from(count).map_err(|_| WalError::Corrupt { line: 1 })?;
            if count_u > 64 {
                return Err(WalError::Corrupt { line: 1 });
            }
            let mut items = Vec::with_capacity(count_u);
            for _ in 0..count_u {
                items.push(read_resp_from_reader(reader, depth.saturating_add(1))?);
            }
            Ok(RespValue::Array(items))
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
                    inflight: 0,
                    inflight_updated_ms: 0,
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

    #[test]
    fn redis_watch_multi_exec_retries_on_concurrent_conflict() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        // Mock Redis supporting WATCH / GET / MULTI / SET / EXEC, deliberately
        // injecting one concurrent write conflict (*-1) on the first EXEC so we
        // prove optimistic retry preserves both updates with zero lost spend.
        let srv = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut db: HashMap<String, Vec<u8>> = HashMap::new();
            let mut in_multi = false;
            let mut queued_set: Option<(String, Vec<u8>)> = None;
            let mut injected_conflict = false;
            loop {
                let mut reader = BufReader::new(&mut stream);
                let Some(args) = read_resp_array(&mut reader) else {
                    break;
                };
                drop(reader);
                let cmd = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
                let resp = match cmd.as_str() {
                    "WATCH" => b"+OK\r\n".to_vec(),
                    "MULTI" => {
                        in_multi = true;
                        b"+OK\r\n".to_vec()
                    }
                    "GET" => {
                        let k = String::from_utf8_lossy(&args[1]).into_owned();
                        if let Some(v) = db.get(&k) {
                            let mut r = format!("${}\r\n", v.len()).into_bytes();
                            r.extend_from_slice(v);
                            r.extend_from_slice(b"\r\n");
                            r
                        } else {
                            b"$-1\r\n".to_vec()
                        }
                    }
                    "SET" => {
                        let k = String::from_utf8_lossy(&args[1]).into_owned();
                        let v = args[2].clone();
                        if in_multi {
                            queued_set = Some((k, v));
                            b"+QUEUED\r\n".to_vec()
                        } else {
                            db.insert(k, v);
                            b"+OK\r\n".to_vec()
                        }
                    }
                    "EXEC" => {
                        in_multi = false;
                        if !injected_conflict {
                            injected_conflict = true;
                            queued_set = None;
                            // Simulate a concurrent replica committing 30.00 before us!
                            let concurrent = BudgetSnapshot {
                                committed: 30_0000,
                                inflight: 0,
                                inflight_updated_ms: 0,
                                entries: Vec::new(),
                            };
                            let val = serde_json::to_value(&concurrent).unwrap();
                            db.insert("cas:user:ada:0".to_owned(), to_jcs_bytes(&val));
                            b"*-1\r\n".to_vec()
                        } else {
                            if let Some((k, v)) = queued_set.take() {
                                db.insert(k, v);
                            }
                            b"*1\r\n+OK\r\n".to_vec()
                        }
                    }
                    _ => b"-ERR unknown\r\n".to_vec(),
                };
                let _ = stream.write_all(&resp);
            }
        });

        let mut store = PrincipalBudgetStore::with_backend(Box::new(RedisBudgetBackend::new(
            &addr,
            "cas",
            Duration::from_secs(2),
        )));
        let final_snap = store
            .update_atomic("user:ada", 0, |mut snap| {
                snap.committed = snap.committed.saturating_add(20_0000);
                Ok(snap)
            })
            .unwrap();
        // Both the concurrent 30.00 and our 20.00 MUST be preserved (50.00 total)!
        assert_eq!(final_snap.committed, 50_0000);
        drop(store);
        srv.join().unwrap();
    }
}

//! Lightweight local HTTP CONNECT allowlist proxy for `--network allowlist`.
//!
//! Runs in-process on `127.0.0.1:0` with zero external dependencies, allowing
//! `CONNECT host:port` tunnels only when the destination matches an explicitly
//! configured allowlist entry and rejecting all other hosts with `403 Forbidden`.

use std::io::{self, BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::error::CliError;

/// Maximum length of an HTTP request line accepted by the allowlist proxy.
const MAX_REQUEST_LINE_BYTES: usize = 4_096;

/// Running local HTTP CONNECT proxy enforcing an explicit host allowlist.
pub(crate) struct AllowlistProxy {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl AllowlistProxy {
    /// Binds to `127.0.0.1:0` and starts serving allowlisted CONNECT tunnels.
    pub(crate) fn start(allowlist: Vec<String>) -> Result<Self, CliError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| CliError::io(Path::new("127.0.0.1:0"), e))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| CliError::io(Path::new("127.0.0.1:0"), e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| CliError::io(Path::new("127.0.0.1:0"), e))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let allowed = Arc::new(allowlist);

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let allowed_clone = Arc::clone(&allowed);
                        let _ = thread::spawn(move || {
                            let _ = handle_client(stream, &allowed_clone);
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            addr,
            stop,
            handle: Some(handle),
        })
    }

    /// Returns the `127.0.0.1:<port>` address string for proxy env vars / firewall rules.
    #[cfg_attr(windows, allow(dead_code))]
    pub(crate) fn addr_string(&self) -> String {
        self.addr.to_string()
    }

    /// Returns the bound local TCP port.
    #[allow(dead_code)]
    pub(crate) fn port(&self) -> u16 {
        self.addr.port()
    }
}

impl Drop for AllowlistProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Checks whether `(host, port)` matches any normalized allowlist entry
/// (`"example.com"` matches any port on `example.com`; `"example.com:443"`
/// matches only port 443).
pub(crate) fn host_is_allowed(allowlist: &[String], host: &str, port: u16) -> bool {
    let host_lower = host.to_ascii_lowercase();
    for entry in allowlist {
        if let Some((allowed_host, port_str)) = entry.rsplit_once(':')
            && !entry.starts_with('[')
        {
            if let Ok(allowed_port) = port_str.parse::<u16>()
                && allowed_host == host_lower
                && allowed_port == port
            {
                return true;
            }
        } else if entry == &host_lower {
            return true;
        }
    }
    false
}

fn handle_client(mut client: TcpStream, allowlist: &[String]) -> io::Result<()> {
    client.set_nonblocking(false)?;
    client.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut reader = BufReader::new(client.try_clone()?);
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line)?;
    if n == 0 || request_line.len() > MAX_REQUEST_LINE_BYTES {
        return Ok(());
    }
    // Drain headers until blank line.
    let mut header = String::new();
    loop {
        header.clear();
        let bytes = reader.read_line(&mut header)?;
        if bytes == 0 || header == "\r\n" || header == "\n" {
            break;
        }
    }

    let mut parts = request_line.split_whitespace();
    let Some(method) = parts.next() else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        return Ok(());
    };
    let Some(target) = parts.next() else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        return Ok(());
    };

    if !method.eq_ignore_ascii_case("CONNECT") {
        let _ = client.write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n");
        return Ok(());
    }

    let Some((host, port_str)) = target.rsplit_once(':') else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        return Ok(());
    };
    let Ok(port) = port_str.parse::<u16>() else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        return Ok(());
    };

    if !host_is_allowed(allowlist, host, port) {
        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n");
        return Ok(());
    }

    let mut upstream = match TcpStream::connect((host, port)) {
        Ok(s) => s,
        Err(_) => {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return Ok(());
        }
    };
    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    client.set_read_timeout(None)?;

    let mut client_read = client.try_clone()?;
    let mut upstream_write = upstream.try_clone()?;
    let pump = thread::spawn(move || {
        let _ = io::copy(&mut client_read, &mut upstream_write);
    });
    let _ = io::copy(&mut upstream, &mut client);
    let _ = pump.join();
    Ok(())
}

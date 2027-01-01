//! Lightweight local HTTP CONNECT allowlist proxy for `--network allowlist`.
//!
//! Runs in-process with zero external dependencies, allowing `CONNECT host:port`
//! tunnels only when the destination matches an explicitly configured allowlist
//! entry and rejecting all other hosts with `403 Forbidden`.
//!
//! Supports both local TCP (`127.0.0.1:0`, used on macOS/Windows) and Unix
//! domain socket listeners (`0600`, used on Linux to bridge across isolated
//! `CLONE_NEWNET` network namespaces).

#[cfg(unix)]
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::error::CliError;

/// Maximum length of an HTTP request line accepted by the allowlist proxy.
const MAX_REQUEST_LINE_BYTES: usize = 4_096;

/// Running local HTTP CONNECT proxy enforcing an explicit host allowlist.
pub(crate) struct AllowlistProxy {
    addr: Option<SocketAddr>,
    #[cfg(unix)]
    socket_path: Option<PathBuf>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl AllowlistProxy {
    /// Binds to `127.0.0.1:0` and starts serving allowlisted CONNECT tunnels.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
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
            addr: Some(addr),
            #[cfg(unix)]
            socket_path: None,
            stop,
            handle: Some(handle),
        })
    }

    /// Binds a `0600` Unix domain socket at `socket_path` and starts serving
    /// allowlisted HTTP CONNECT tunnels across an isolated Linux network
    /// namespace.
    #[cfg(unix)]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn start_unix(
        allowlist: Vec<String>,
        socket_path: PathBuf,
    ) -> Result<Self, CliError> {
        if let Err(e) = fs::remove_file(&socket_path)
            && e.kind() != io::ErrorKind::NotFound
        {
            return Err(CliError::io(socket_path.as_path(), e));
        }
        let listener =
            UnixListener::bind(&socket_path).map_err(|e| CliError::io(socket_path.as_path(), e))?;
        if let Err(e) = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)) {
            drop(listener);
            let _ = fs::remove_file(&socket_path);
            return Err(CliError::io(socket_path.as_path(), e));
        }
        if let Err(e) = listener.set_nonblocking(true) {
            drop(listener);
            let _ = fs::remove_file(&socket_path);
            return Err(CliError::io(socket_path.as_path(), e));
        }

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
            addr: None,
            socket_path: Some(socket_path),
            stop,
            handle: Some(handle),
        })
    }

    /// Returns the `127.0.0.1:<port>` address string for proxy env vars / firewall rules.
    #[cfg_attr(any(windows, target_os = "linux"), allow(dead_code))]
    pub(crate) fn addr_string(&self) -> String {
        self.addr.map(|a| a.to_string()).unwrap_or_default()
    }

    /// Returns the bound local TCP port.
    #[allow(dead_code)]
    pub(crate) fn port(&self) -> u16 {
        self.addr.map_or(0, |a| a.port())
    }

    /// Returns the bound Unix socket path when started in Unix-socket mode.
    #[cfg(unix)]
    #[allow(dead_code)]
    pub(crate) fn socket_path(&self) -> Option<&Path> {
        self.socket_path.as_deref()
    }
}

impl Drop for AllowlistProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        #[cfg(unix)]
        if let Some(path) = self.socket_path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

trait ProxyClientStream: Read + Write + Send + Sized + 'static {
    fn set_blocking_mode(&self) -> io::Result<()>;
    fn set_client_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    fn clone_stream(&self) -> io::Result<Self>;
}

impl ProxyClientStream for TcpStream {
    fn set_blocking_mode(&self) -> io::Result<()> {
        self.set_nonblocking(false)
    }

    fn set_client_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(timeout)
    }

    fn clone_stream(&self) -> io::Result<Self> {
        self.try_clone()
    }
}

#[cfg(unix)]
impl ProxyClientStream for UnixStream {
    fn set_blocking_mode(&self) -> io::Result<()> {
        self.set_nonblocking(false)
    }

    fn set_client_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(timeout)
    }

    fn clone_stream(&self) -> io::Result<Self> {
        self.try_clone()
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

fn handle_client<S: ProxyClientStream>(mut client: S, allowlist: &[String]) -> io::Result<()> {
    client.set_blocking_mode()?;
    client.set_client_read_timeout(Some(Duration::from_secs(10)))?;
    let mut reader = BufReader::new(client.clone_stream()?);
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
    client.set_client_read_timeout(None)?;

    let mut client_read = client.clone_stream()?;
    let mut upstream_write = upstream.try_clone()?;
    let pump = thread::spawn(move || {
        let _ = io::copy(&mut client_read, &mut upstream_write);
        let _ = upstream_write.shutdown(std::net::Shutdown::Write);
    });
    let _ = io::copy(&mut upstream, &mut client);
    let _ = pump.join();
    Ok(())
}

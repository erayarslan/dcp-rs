use crate::config::Config;
use crate::error::{DcpError, Result};
use std::io::{self, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

#[cfg(feature = "tls")]
use crate::config::TlsConfig;
#[cfg(feature = "tls")]
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
#[cfg(feature = "tls")]
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

/// Thread-safe handle capable of interrupting a blocked synchronous transport read immediately.
#[derive(Debug, Clone)]
pub struct ShutdownHandle {
    inner: Arc<ShutdownState>,
}

#[derive(Debug)]
pub(crate) struct ShutdownState {
    tcp: TcpStream,
    closed: AtomicBool,
}

impl ShutdownHandle {
    fn new(tcp: &TcpStream) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(ShutdownState {
                tcp: tcp.try_clone()?,
                closed: AtomicBool::new(false),
            }),
        })
    }

    pub(crate) fn downgrade(&self) -> Weak<ShutdownState> {
        Arc::downgrade(&self.inner)
    }

    pub fn shutdown(&self) {
        self.inner.shutdown();
    }

    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }
}

impl ShutdownState {
    pub(crate) fn shutdown(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = self.tcp.shutdown(Shutdown::Both);
        }
    }
}

/// Underlying synchronous stream (plain TCP or optional rustls TLS).
pub enum StreamKind {
    Plain(TcpStream),
    #[cfg(feature = "tls")]
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl std::fmt::Debug for StreamKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Plain(_) => f.write_str("StreamKind::Plain"),
            #[cfg(feature = "tls")]
            Self::Tls(_) => f.write_str("StreamKind::Tls"),
        }
    }
}

impl StreamKind {
    fn tcp_stream(&self) -> &TcpStream {
        match self {
            Self::Plain(s) => s,
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.get_ref(),
        }
    }
}

impl Read for StreamKind {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for StreamKind {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.flush(),
        }
    }
}

/// Buffered synchronous transport wrapping a single Couchbase KV/DCP connection.
#[derive(Debug)]
pub struct Transport {
    reader: BufReader<StreamKind>,
    shutdown: ShutdownHandle,
    connected_host: String,
}

impl Transport {
    /// Connects to the first reachable seed host in `config.hosts`.
    pub fn connect(config: &Config) -> Result<Self> {
        let mut last_err: Option<DcpError> = None;

        for raw_host in &config.hosts {
            let host = raw_host.trim();
            if host.is_empty() {
                continue;
            }
            let endpoint = normalize_endpoint(host, config.tls_enabled());
            match Self::connect_host(&endpoint, config) {
                Ok(transport) => return Ok(transport),
                Err(err) => {
                    log::warn!("failed to connect to host {host}: {err}");
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            DcpError::Config("no reachable hosts provided in configuration".to_owned())
        }))
    }

    fn connect_host(host: &str, config: &Config) -> Result<Self> {
        let tcp = connect_tcp(host, config.connect_timeout)?;
        let _ = tcp.set_nodelay(true);
        // Bound TLS and command handshakes as well as the TCP connect.
        // The streaming loop installs its own idle/poll timeout.
        tcp.set_read_timeout(Some(config.connect_timeout))?;
        tcp.set_write_timeout(Some(config.connect_timeout))?;
        let shutdown = ShutdownHandle::new(&tcp)?;
        let stream = wrap_stream(tcp, host, config)?;
        Ok(Self {
            reader: BufReader::with_capacity(config.read_buffer_size, stream),
            shutdown,
            connected_host: host.to_owned(),
        })
    }

    /// Wraps any existing `TcpStream` (useful in unit tests with loopback listeners).
    pub fn from_tcp_stream(tcp: TcpStream, read_buffer_size: usize) -> Result<Self> {
        let _ = tcp.set_nodelay(true);
        let shutdown = ShutdownHandle::new(&tcp)?;
        let connected_host = tcp
            .peer_addr()
            .map_or_else(|_| "unknown".to_owned(), |a| a.to_string());
        Ok(Self {
            reader: BufReader::with_capacity(read_buffer_size, StreamKind::Plain(tcp)),
            shutdown,
            connected_host,
        })
    }

    pub fn shutdown_handle(&self) -> ShutdownHandle {
        self.shutdown.clone()
    }

    pub fn connected_host(&self) -> &str {
        &self.connected_host
    }

    /// Configures the underlying TCP socket read timeout (used for dead-connection detection).
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> Result<()> {
        self.reader
            .get_ref()
            .tcp_stream()
            .set_read_timeout(timeout)?;
        Ok(())
    }

    pub fn write_all(&mut self, data: &[u8]) -> Result<()> {
        self.reader.get_mut().write_all(data)?;
        Ok(())
    }

    pub fn flush(&mut self) -> Result<()> {
        self.reader.get_mut().flush()?;
        Ok(())
    }
}

impl Read for Transport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reader.read(buf)
    }
}

fn normalize_endpoint(host: &str, tls: bool) -> String {
    let port = if tls { 11207 } else { 11210 };
    if let Ok(addr) = host.parse::<std::net::Ipv6Addr>() {
        format!("[{addr}]:{port}")
    } else if !host.contains(':') || host.ends_with(']') {
        format!("{host}:{port}")
    } else {
        host.to_owned()
    }
}

fn connect_tcp(host: &str, timeout: Duration) -> Result<TcpStream> {
    let addrs: Vec<SocketAddr> = host
        .to_socket_addrs()
        .map_err(|e| DcpError::Io(io::Error::new(e.kind(), format!("resolve {host}: {e}"))))?
        .collect();

    if addrs.is_empty() {
        return Err(DcpError::Config(format!(
            "host {host} resolved to no socket addresses"
        )));
    }

    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }

    Err(DcpError::Io(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotConnected,
            format!("failed connecting to {host}"),
        )
    })))
}

#[cfg(not(feature = "tls"))]
#[allow(clippy::unnecessary_wraps)]
fn wrap_stream(tcp: TcpStream, _host: &str, _config: &Config) -> Result<StreamKind> {
    Ok(StreamKind::Plain(tcp))
}

#[cfg(feature = "tls")]
fn wrap_stream(tcp: TcpStream, host: &str, config: &Config) -> Result<StreamKind> {
    let Some(tls) = config.tls.as_ref().filter(|t| t.enabled) else {
        return Ok(StreamKind::Plain(tcp));
    };

    let client_config = build_rustls_config(tls)?;
    let hostname = tls
        .server_name
        .as_deref()
        .unwrap_or_else(|| crate::cluster::extract_host_part(host));
    let server_name = ServerName::try_from(hostname.to_owned())
        .map_err(|e| DcpError::Tls(format!("invalid TLS server name {hostname:?}: {e}")))?;

    let conn = ClientConnection::new(Arc::new(client_config), server_name)
        .map_err(|e| DcpError::Tls(format!("TLS client initialization failed: {e}")))?;
    let mut tls_stream = StreamOwned::new(conn, tcp);
    tls_stream
        .conn
        .complete_io(&mut tls_stream.sock)
        .map_err(|e| DcpError::Tls(format!("TLS handshake failed: {e}")))?;

    Ok(StreamKind::Tls(Box::new(tls_stream)))
}

#[cfg(feature = "tls")]
fn build_rustls_config(tls: &TlsConfig) -> Result<ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let base = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| DcpError::Tls(format!("configure TLS protocol versions: {e}")))?;

    let builder = if tls.danger_accept_invalid_certs {
        base.dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
    } else {
        let mut root_store = RootCertStore::empty();
        if let Some(pem) = &tls.ca_cert_pem {
            add_pem_certs(&mut root_store, pem)?;
        } else if let Some(path) = &tls.ca_cert_path {
            let pem = std::fs::read(path)
                .map_err(|e| DcpError::Tls(format!("read CA cert {}: {e}", path.display())))?;
            add_pem_certs(&mut root_store, &pem)?;
        } else {
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        base.with_root_certificates(root_store)
    };

    if let (Some(cert_path), Some(key_path)) = (&tls.client_cert_path, &tls.client_key_path) {
        let cert_pem = std::fs::read(cert_path)
            .map_err(|e| DcpError::Tls(format!("read client cert {}: {e}", cert_path.display())))?;
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| DcpError::Tls(format!("parse client cert PEM: {e}")))?;

        let key_pem = std::fs::read(key_path)
            .map_err(|e| DcpError::Tls(format!("read client key {}: {e}", key_path.display())))?;
        let key = PrivateKeyDer::from_pem_slice(&key_pem)
            .map_err(|e| DcpError::Tls(format!("parse client key PEM: {e}")))?;

        builder
            .with_client_auth_cert(certs, key)
            .map_err(|e| DcpError::Tls(format!("configure mTLS client auth: {e}")))
    } else {
        Ok(builder.with_no_client_auth())
    }
}

#[cfg(feature = "tls")]
fn add_pem_certs(store: &mut RootCertStore, pem: &[u8]) -> Result<()> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| DcpError::Tls(format!("parse CA PEM: {e}")))?;
    if certs.is_empty() {
        return Err(DcpError::Tls("CA PEM contained no certificates".to_owned()));
    }
    let (added, _) = store.add_parsable_certificates(certs);
    if added == 0 {
        return Err(DcpError::Tls(
            "failed to add any valid certificates from CA PEM".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(feature = "tls")]
#[derive(Debug)]
struct NoCertificateVerification;

#[cfg(feature = "tls")]
impl rustls::client::danger::ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_endpoints_use_the_transport_default_port() {
        assert_eq!(normalize_endpoint("db", false), "db:11210");
        assert_eq!(normalize_endpoint("db", true), "db:11207");
        assert_eq!(normalize_endpoint("::1", false), "[::1]:11210");
        assert_eq!(normalize_endpoint("[::1]", true), "[::1]:11207");
        assert_eq!(normalize_endpoint("[::1]:32000", true), "[::1]:32000");
    }
}

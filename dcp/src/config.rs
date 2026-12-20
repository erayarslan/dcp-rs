use crate::error::{DcpError, Result};
use std::collections::HashMap;
use std::fmt;
#[cfg(feature = "tls")]
use std::path::PathBuf;
use std::time::Duration;

/// Default DCP flow-control connection buffer size (20 MiB).
pub const DEFAULT_CONNECTION_BUFFER_SIZE: u32 = 20 * 1024 * 1024;
/// Default fraction of `connection_buffer_size` consumed before sending `DCP_BUFFER_ACK`.
pub const DEFAULT_BUFFER_ACK_THRESHOLD: f32 = 0.2;
/// Default DCP server NOOP heartbeat interval.
pub const DEFAULT_NOOP_INTERVAL: Duration = Duration::from_secs(20);
/// Default TCP connect timeout per seed host.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default buffered TCP reader capacity (64 KiB).
pub const DEFAULT_READ_BUFFER_SIZE: usize = 64 * 1024;

/// SASL authentication mechanism preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthMechanism {
    /// Automatically choose the strongest mechanism advertised by the server
    /// (`SCRAM-SHA512` > `SCRAM-SHA256` > `SCRAM-SHA1` > `PLAIN`).
    #[default]
    Auto,
    ScramSha512,
    ScramSha256,
    ScramSha1,
    Plain,
}

/// Per-vBucket starting/ending sequence and failover state for `DCP_STREAM_REQUEST`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamOffset {
    pub start_seqno: u64,
    pub end_seqno: u64,
    pub vb_uuid: u64,
    pub snap_start_seqno: u64,
    pub snap_end_seqno: u64,
}

impl Default for StreamOffset {
    fn default() -> Self {
        Self::from_beginning()
    }
}

impl StreamOffset {
    /// Stream from sequence 0 indefinitely (`end_seqno = u64::MAX`).
    pub const fn from_beginning() -> Self {
        Self {
            start_seqno: 0,
            end_seqno: u64::MAX,
            vb_uuid: 0,
            snap_start_seqno: 0,
            snap_end_seqno: 0,
        }
    }

    /// Stream from sequence 0 up to `end_seqno` (inclusive), then receive `StreamEnd`.
    pub const fn up_to(end_seqno: u64) -> Self {
        Self {
            start_seqno: 0,
            end_seqno,
            vb_uuid: 0,
            snap_start_seqno: 0,
            snap_end_seqno: 0,
        }
    }
}

/// Optional TLS / mTLS settings (enabled with the `tls` crate feature).
#[cfg(feature = "tls")]
#[derive(Clone, Default)]
pub struct TlsConfig {
    pub enabled: bool,
    pub ca_cert_path: Option<PathBuf>,
    pub ca_cert_pem: Option<Vec<u8>>,
    pub client_cert_path: Option<PathBuf>,
    pub client_key_path: Option<PathBuf>,
    pub server_name: Option<String>,
    pub danger_accept_invalid_certs: bool,
}

#[cfg(feature = "tls")]
impl fmt::Debug for TlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConfig")
            .field("enabled", &self.enabled)
            .field("ca_cert_path", &self.ca_cert_path)
            .field(
                "ca_cert_pem",
                &self.ca_cert_pem.as_ref().map(|_| "<redacted>"),
            )
            .field("client_cert_path", &self.client_cert_path)
            .field("client_key_path", &self.client_key_path)
            .field("server_name", &self.server_name)
            .field(
                "danger_accept_invalid_certs",
                &self.danger_accept_invalid_certs,
            )
            .finish()
    }
}

/// Consumer group identification for DCP connection naming.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupConfig {
    pub name: String,
}

impl Default for GroupConfig {
    fn default() -> Self {
        Self {
            name: "dcp-rs".to_owned(),
        }
    }
}

/// Couchbase DCP connection backfill priority (`DCP_CONTROL` `set_priority`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DcpPriority {
    Low,
    Medium,
    #[default]
    High,
}

impl DcpPriority {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// DCP protocol control and stream behavior configuration.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq)]
pub struct DcpConfig {
    pub group: GroupConfig,
    /// DCP producer backfill priority (`low`, `medium`, or `high`).
    pub priority: DcpPriority,
    /// Flow-control connection buffer size in bytes (`0` disables flow control).
    pub connection_buffer_size: u32,
    /// Fraction of `connection_buffer_size` consumed before sending `DCP_BUFFER_ACK` (`(0.0, 1.0]`).
    pub buffer_ack_threshold: f32,
    /// Server NOOP heartbeat interval (`Duration::ZERO` disables NOOP).
    pub noop_interval: Duration,
    /// Request dedicated `DCP_EXPIRATION` opcodes (`0x59`) instead of `DCP_DELETION`.
    pub enable_expiry_opcode: bool,
    /// Request extended attributes (xattrs) in DCP events.
    pub include_xattrs: bool,
    /// Request delete timestamps on deletion/expiration events.
    pub include_delete_times: bool,
    /// Stream keys and metadata without document bodies.
    pub no_value: bool,
    /// Negotiate Snappy compression when the `snappy` feature is enabled.
    pub snappy: bool,
}

impl Default for DcpConfig {
    fn default() -> Self {
        Self {
            group: GroupConfig::default(),
            priority: DcpPriority::High,
            connection_buffer_size: DEFAULT_CONNECTION_BUFFER_SIZE,
            buffer_ack_threshold: DEFAULT_BUFFER_ACK_THRESHOLD,
            noop_interval: DEFAULT_NOOP_INTERVAL,
            enable_expiry_opcode: true,
            include_xattrs: false,
            include_delete_times: false,
            no_value: false,
            snappy: cfg!(feature = "snappy"),
        }
    }
}

/// Client configuration for connecting to Couchbase Server over DCP.
#[derive(Clone)]
pub struct Config {
    pub hosts: Vec<String>,
    pub username: String,
    pub password: String,
    pub bucket: String,
    pub scope_name: String,
    pub collection_names: Vec<String>,
    pub dcp: DcpConfig,
    pub auth_mechanism: AuthMechanism,
    pub connect_timeout: Duration,
    pub read_buffer_size: usize,
    /// Specific vBuckets to stream. When `None`, discovers and streams all vBuckets for the bucket.
    pub vbuckets: Option<Vec<u16>>,
    /// Optional per-vBucket starting/ending stream offsets.
    pub stream_offsets: HashMap<u16, StreamOffset>,
    #[cfg(feature = "tls")]
    pub tls: Option<TlsConfig>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("Config");
        s.field("hosts", &self.hosts)
            .field("username", &self.username)
            .field("password", &"***")
            .field("bucket", &self.bucket)
            .field("scope_name", &self.scope_name)
            .field("collection_names", &self.collection_names)
            .field("dcp", &self.dcp)
            .field("auth_mechanism", &self.auth_mechanism)
            .field("connect_timeout", &self.connect_timeout)
            .field("read_buffer_size", &self.read_buffer_size)
            .field("vbuckets", &self.vbuckets)
            .field("stream_offsets_len", &self.stream_offsets.len());
        #[cfg(feature = "tls")]
        s.field("tls", &self.tls);
        s.finish()
    }
}

impl Config {
    /// Creates a fluent [`ConfigBuilder`] with sensible defaults.
    pub fn builder(
        hosts: impl IntoIterator<Item = impl Into<String>>,
        username: impl Into<String>,
        password: impl Into<String>,
        bucket: impl Into<String>,
    ) -> ConfigBuilder {
        ConfigBuilder {
            config: Self {
                hosts: hosts.into_iter().map(Into::into).collect(),
                username: username.into(),
                password: password.into(),
                bucket: bucket.into(),
                scope_name: "_default".to_owned(),
                collection_names: vec!["_default".to_owned()],
                dcp: DcpConfig::default(),
                auth_mechanism: AuthMechanism::Auto,
                connect_timeout: DEFAULT_CONNECT_TIMEOUT,
                read_buffer_size: DEFAULT_READ_BUFFER_SIZE,
                vbuckets: None,
                stream_offsets: HashMap::new(),
                #[cfg(feature = "tls")]
                tls: None,
            },
        }
    }

    /// Validates configuration invariants before establishing a network connection.
    pub fn validate(&self) -> Result<()> {
        if self.hosts.is_empty() || self.hosts.iter().all(|h| h.trim().is_empty()) {
            return Err(DcpError::Config(
                "at least one non-empty host is required".to_owned(),
            ));
        }
        if self.bucket.trim().is_empty() {
            return Err(DcpError::Config("bucket name must not be empty".to_owned()));
        }
        if self.dcp.group.name.trim().is_empty() {
            return Err(DcpError::Config(
                "dcp.group.name must not be empty".to_owned(),
            ));
        }
        if self.dcp.connection_buffer_size > 0
            && (!self.dcp.buffer_ack_threshold.is_finite()
                || self.dcp.buffer_ack_threshold <= 0.0
                || self.dcp.buffer_ack_threshold > 1.0)
        {
            return Err(DcpError::Config(
                "dcp.buffer_ack_threshold must be in (0.0, 1.0]".to_owned(),
            ));
        }
        if self.read_buffer_size == 0 {
            return Err(DcpError::Config(
                "read_buffer_size must be greater than 0".to_owned(),
            ));
        }
        if !self.collection_names.is_empty() && self.scope_name.trim().is_empty() {
            return Err(DcpError::Config(
                "scope_name must not be empty when collection_names are specified".to_owned(),
            ));
        }
        #[cfg(feature = "tls")]
        if let Some(tls) = &self.tls
            && tls.enabled
            && tls.client_cert_path.is_some() != tls.client_key_path.is_some()
        {
            return Err(DcpError::Config(
                "tls.client_cert_path and tls.client_key_path must both be set for mTLS".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Fluent builder for [`Config`].
#[derive(Debug, Clone)]
pub struct ConfigBuilder {
    config: Config,
}

impl ConfigBuilder {
    pub fn scope(mut self, scope_name: impl Into<String>) -> Self {
        self.config.scope_name = scope_name.into();
        self
    }

    pub fn collections(
        mut self,
        collection_names: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.config.collection_names = collection_names.into_iter().map(Into::into).collect();
        self
    }

    pub fn group_name(mut self, name: impl Into<String>) -> Self {
        self.config.dcp.group.name = name.into();
        self
    }

    pub fn priority(mut self, priority: DcpPriority) -> Self {
        self.config.dcp.priority = priority;
        self
    }

    pub fn auth_mechanism(mut self, mechanism: AuthMechanism) -> Self {
        self.config.auth_mechanism = mechanism;
        self
    }

    pub fn connection_buffer_size(mut self, bytes: u32) -> Self {
        self.config.dcp.connection_buffer_size = bytes;
        self
    }

    pub fn buffer_ack_threshold(mut self, ratio: f32) -> Self {
        self.config.dcp.buffer_ack_threshold = ratio;
        self
    }

    pub fn noop_interval(mut self, interval: Duration) -> Self {
        self.config.dcp.noop_interval = interval;
        self
    }

    pub fn enable_expiry_opcode(mut self, enabled: bool) -> Self {
        self.config.dcp.enable_expiry_opcode = enabled;
        self
    }

    pub fn include_xattrs(mut self, enabled: bool) -> Self {
        self.config.dcp.include_xattrs = enabled;
        self
    }

    pub fn include_delete_times(mut self, enabled: bool) -> Self {
        self.config.dcp.include_delete_times = enabled;
        self
    }

    pub fn no_value(mut self, enabled: bool) -> Self {
        self.config.dcp.no_value = enabled;
        self
    }

    pub fn snappy(mut self, enabled: bool) -> Self {
        self.config.dcp.snappy = enabled;
        self
    }

    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.config.connect_timeout = timeout;
        self
    }

    pub fn read_buffer_size(mut self, bytes: usize) -> Self {
        self.config.read_buffer_size = bytes;
        self
    }

    pub fn vbuckets(mut self, vbuckets: impl IntoIterator<Item = u16>) -> Self {
        self.config.vbuckets = Some(vbuckets.into_iter().collect());
        self
    }

    pub fn stream_offset(mut self, vbucket: u16, offset: StreamOffset) -> Self {
        self.config.stream_offsets.insert(vbucket, offset);
        self
    }

    pub fn stream_offsets(mut self, offsets: HashMap<u16, StreamOffset>) -> Self {
        self.config.stream_offsets = offsets;
        self
    }

    #[cfg(feature = "tls")]
    pub fn tls(mut self, tls: TlsConfig) -> Self {
        self.config.tls = Some(tls);
        self
    }

    /// Validates and returns the completed [`Config`].
    pub fn build(self) -> Result<Config> {
        self.config.validate()?;
        Ok(self.config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_password() {
        let cfg = Config::builder(["localhost:11210"], "admin", "super-secret-pw", "bucket")
            .build()
            .unwrap();
        let formatted = format!("{cfg:?}");
        assert!(formatted.contains("password: \"***\""));
        assert!(!formatted.contains("super-secret-pw"));
    }

    #[test]
    fn validate_rejects_invalid_configs() {
        assert!(
            Config::builder(Vec::<String>::new(), "u", "p", "b")
                .build()
                .is_err()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "")
                .build()
                .is_err()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .group_name("   ")
                .build()
                .is_err()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .buffer_ack_threshold(0.0)
                .build()
                .is_err()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .buffer_ack_threshold(1.5)
                .build()
                .is_err()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .read_buffer_size(0)
                .build()
                .is_err()
        );
        assert!(
            Config::builder(["localhost:11210"], "u", "p", "b")
                .scope("")
                .collections(["_default"])
                .build()
                .is_err()
        );
    }
}

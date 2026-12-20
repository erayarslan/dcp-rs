//! Low-level synchronous Rust client for the Couchbase Database Change Protocol (DCP).
//!
//! `dcp-rs` speaks the Couchbase Memcached/DCP binary protocol directly over buffered synchronous
//! TCP (with optional pure-Rust TLS via the `tls` feature and Snappy decompression via the
//! default `snappy` feature), with zero async runtime dependencies and zero global mutable state.
//!
//! # Example
//!
//! ```no_run
//! use dcp_rs::{Config, Dcp, DcpEvent};
//!
//! fn main() -> dcp_rs::Result<()> {
//!     let config = Config::builder(["localhost:11210"], "Administrator", "password", "travel-sample")
//!         .scope("_default")
//!         .collections(["_default"])
//!         .group_name("my-dcp-group")
//!         .build()?;
//!
//!     let dcp = Dcp::new(config)?;
//!     dcp.run(|event| {
//!         if let DcpEvent::Mutation(m) = event {
//!             println!("vb={} seqno={} key={:?}", m.vbucket, m.by_seqno, m.key_str());
//!         }
//!         Ok(())
//!     })
//! }
//! ```

pub mod client;
pub mod cluster;
pub mod config;
pub mod connection;
pub mod error;
pub mod event;
pub mod protocol;
pub mod transport;

pub use crate::client::{Dcp, DcpHandle, EventCallback};
pub use crate::cluster::{
    AlternateAddress, ClusterConfig, CollectionInfo, ManifestTracker, NodeExt, NodeServices,
    VBucketCheckpoint, VBucketServerMap, is_wildcard_pattern, wildcard_matches,
};
#[cfg(feature = "tls")]
pub use crate::config::TlsConfig;
pub use crate::config::{
    AuthMechanism, BackfillOrder, CacheTransferOptions, Config, ConfigBuilder, DcpConfig,
    DcpConnectionRole, DcpPriority, GroupConfig, OutOfOrderSnapshots, SnapshotMarkerVersion,
    StreamOffset,
};
pub use crate::connection::{Connection, ResolvedStreamFilter, StreamContext};
pub use crate::error::{DcpError, Result, Status};
pub use crate::event::{
    AbortEvent, CacheTransferEndEvent, CacheTransferEvent, CacheTransferItem,
    ClusterMapChangedEvent, CollectionManifest, CollectionSpec, CommitEvent, DcpEvent,
    DeletionEvent, ExpirationEvent, FailoverEntry, FlushEvent, ManifestChangedEvent, MutationEvent,
    OsoSnapshotEvent, PrepareEvent, RollbackEvent, ScopeManifest, SeqnoAdvancedEvent,
    SetVBucketStateEvent, SnapshotFlags, SnapshotMarkerEvent, StreamEndEvent, StreamOpenedEvent,
    SystemEvent, SystemEventMetadata, VBucketSeqno,
};
pub use crate::protocol::opcodes::{
    DataType, DurabilityLevel, HelloFeature, Magic, NegotiatedFeatures, OsoSnapshotFlags,
    StreamEndReason, StreamFlags, SystemEventType, VBucketState,
};
pub use crate::protocol::packet::{DurabilityFrame, FramingExtras, Packet, UnsupportedFrame};
pub use crate::protocol::xattr::{Xattr, parse_xattrs};

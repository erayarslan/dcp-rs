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
pub mod config;
pub mod connection;
pub mod error;
pub mod event;
pub mod protocol;
pub mod transport;

pub use crate::client::{Dcp, DcpHandle, EventCallback};
#[cfg(feature = "tls")]
pub use crate::config::TlsConfig;
pub use crate::config::{
    AuthMechanism, Config, ConfigBuilder, DcpConfig, DcpPriority, GroupConfig, StreamOffset,
};
pub use crate::error::{DcpError, Result, Status};
pub use crate::event::{
    DcpEvent, DeletionEvent, ExpirationEvent, FailoverEntry, MutationEvent, SeqnoAdvancedEvent,
    SnapshotFlags, SnapshotMarkerEvent, StreamEndEvent, SystemEvent,
};
pub use crate::protocol::opcodes::{
    DataType, HelloFeature, Magic, NegotiatedFeatures, StreamEndReason, SystemEventType,
};
pub use crate::protocol::packet::{DurabilityFrame, FramingExtras, Packet, UnsupportedFrame};

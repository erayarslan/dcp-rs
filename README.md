# dcp-rs

[![Build](https://github.com/erayarslan/dcp-rs/actions/workflows/build.yml/badge.svg)](https://github.com/erayarslan/dcp-rs/actions/workflows/build.yml)
[![DCP Integration](https://github.com/erayarslan/dcp-rs/actions/workflows/dcp.yml/badge.svg)](https://github.com/erayarslan/dcp-rs/actions/workflows/dcp.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Low-level synchronous Rust client for the Couchbase Database Change Protocol (DCP), built directly on `std::net::TcpStream` with buffered I/O, zero async runtime dependencies, and `#![forbid(unsafe_code)]`.

## Features

- **Pure synchronous stdlib runtime** — Buffered TCP I/O (`BufReader`), zero async runtime overhead, zero global mutable state (safe to run multiple independent clients in the same process).
- **Complete DCP binary protocol coverage (`0x50`–`0x67`)** — Full typed `DcpEvent` coverage:
  - Document & lifecycle events: `StreamOpened` (with failover log), `Mutation`, `Deletion` (V1 & V2 with delete times), `Expiration`, `SnapshotMarker` (V1, V2.0, and V2.2 with `purge_seqno`/`high_prepared_seqno` + `HISTORY`/`MAY_CONTAIN_DUPLICATES` flags + automatic `ACK`), `StreamEnd`, `SeqnoAdvanced`, `SystemEvent` (V0/V1 decoded metadata + raw V2 FlatBuffers + `ModifyCollection`), `OsoSnapshot`, `Flush`, `SetVBucketState`, `ClusterMapChanged`, `ManifestChanged`, and `Rollback`.
  - Synchronous Replication (SyncWrites): `Prepare`, `Commit`, `Abort`, and `DCP_SEQNO_ACKNOWLEDGED` (`StreamContext::seqno_ack`) with Couchbase MB-46634 flow-control byte accounting.
  - Cache Transfer: `CacheTransfer` multi-record decoding (`0x66`), `CacheTransferEnd` (`0x67`), and `cts` (`free_memory`/`all_keys`) stream-request options.
  - Dynamic stream control: `run_with_control` (`StreamContext::open_stream`, `close_stream`, `seqno_ack`, `ack_snapshot`, `flush_buffer_ack`, `request_cluster_config`, `request_collections_manifest`, `stop`), `enable_stream_id` multi-stream framing (`DcpStreamId`), and Consumer-mode `DCP_ADD_STREAM` (`0x51`).
- **Multi-node cluster topology, wildcard filters & live manifest handling** — Full `ClusterConfig` routing across multi-node KV clusters (`vBucketServerMap`, `nodesExt` KV/KV-SSL ports, `alternateAddresses.external`), duplex server-pushed `ClustermapChangeNotification` (`0x82`/`0x01`), automatic rebalance/failover stream migration from tracked per-vBucket `VBucketCheckpoint`s (zero-overhead single-node fast path that promotes seamlessly on cluster scale-out), optional `auto_rollback`, glob-style wildcard (`*` / `?`) scope and collection filters (excluding internal `_system` unless explicitly named), and live `ManifestTracker` refreshes on `DCP_SYSTEM_EVENT` / `collectionsManifestUid` / `StreamEndReason::FilterEmpty` / `UnknownCollection` with automatic stream reopen when watched or wildcard-matched scopes/collections change.
- **Cluster & metadata queries** — `get_cluster_config` (`0xb5`, supports both 1,024-vBucket and Couchbase 8.0 128-vBucket buckets), `get_vbucket_seqnos` (`0x48`), `get_collections_manifest` (`0xba`), `get_collection_id` (`0xbb`), `get_scope_id` (`0xbc`), `get_failover_logs` (`0x54`), `get_stats` (`0x10`), `persist_seqno` (`0xb7`), and `get_random_key` (`0xb6`).
- **Payload decoding & compression** — Transparent Snappy decompression (including Snappy-compressed XATTR+body blobs), zero-copy XATTR parser (`parse_xattrs` / `.xattrs()`), and ULEB128 collection-ID key decoding.
- **Flow control & dead-connection detection** — `DCP_CONTROL` flow control (`connection_buffer_size` + automatic `DCP_BUFFER_ACK`), `DCP_NOOP` keep-alive responder, automatic `2 * noop_interval` idle dead-connection detection (`DcpError::DeadConnection`), and all `DCP_CONTROL` parameters (`set_priority`, `backfill_order`, `supports_cursor_dropping`, `supports_hifi_MFU`, `force_value_compression`, `enable_out_of_order_snapshots`, `v7_dcp_status_codes`, `flatbuffers_system_events`, `change_streams`, `max_marker_version`, `cache_transfer`, `enable_stream_id`, `enable_sync_writes`, `consumer_name`).
- **Modern authentication & optional TLS** — Automatic SASL negotiation preferring `SCRAM-SHA512` > `SCRAM-SHA256` > `SCRAM-SHA1` > `PLAIN` with constant-time server verification; optional pure-Rust TLS 1.2+/1.3 & mTLS via `rustls` (`tls` feature).
- **Instant graceful shutdown & credential safety** — Thread-safe `DcpHandle::stop()` / `stop_and_wait()` wakes blocked socket reads immediately via TCP shutdown, and `Config`'s `Debug` implementation redacts passwords (`***`).

## Installation

Add `dcp-rs` to your `Cargo.toml` (MSRV: Rust `1.88`, Edition `2024`):

```toml
[dependencies]
dcp-rs = { git = "https://github.com/erayarslan/dcp-rs" }
```

### Cargo Features

| Feature | Default | Description |
|:---|:---:|:---|
| `snappy` | yes | Enables Snappy decompression (`snap`) for compressed Couchbase documents and XATTR payloads. |
| `tls` | no | Enables pure-Rust TLS 1.2+/1.3 and mTLS via `rustls` (`aws_lc_rs` provider). |

## Quick Start

```rust
use dcp_rs::{Config, Dcp, DcpEvent};

fn main() -> dcp_rs::Result<()> {
    let config = Config::builder(["localhost:11210"], "user", "123456", "dcp-test")
        .scope("_default")
        .collections(["_default"])
        .group_name("my-dcp-group")
        .build()?;

    let dcp = Dcp::new(config)?;
    let handle = dcp.handle();

    // Stop from another thread / signal handler when needed:
    // handle.stop();

    dcp.run(|event| {
        match event {
            DcpEvent::Mutation(m) => {
                println!(
                    "mutation vb={} cid={} seqno={} key={:?} len={}",
                    m.vbucket,
                    m.collection_id,
                    m.by_seqno,
                    m.key_str(),
                    m.value.len()
                );
            }
            DcpEvent::Deletion(d) => {
                println!("deletion vb={} seqno={} key={:?}", d.vbucket, d.by_seqno, d.key_str());
            }
            DcpEvent::Expiration(e) => {
                println!("expiration vb={} seqno={} key={:?}", e.vbucket, e.by_seqno, e.key_str());
            }
            DcpEvent::StreamEnd(se) => {
                println!("stream end vb={} reason={:?}", se.vbucket, se.reason);
            }
            _ => {}
        }
        Ok(())
    })?;

    drop(handle);
    Ok(())
}
```

For mid-stream control (dynamic `open_stream`, `close_stream`, `seqno_ack`, `ack_snapshot`, `flush_buffer_ack`, or graceful `stop`), use `dcp.run_with_control(|event, ctx| { ... })`. Calling `stop_and_wait()` inside the listener signals shutdown and returns immediately. The client can run again once the previous run exits.

With `auto_ack_snapshots(false)`, save `ctx.snapshot_opaque()` when a snapshot marker requests an acknowledgement. Call `ctx.ack_snapshot(opaque)` after processing the last item for that stream, including when the start and end sequence numbers are equal. In a cluster, the acknowledgement goes to the node that sent the current event.

With `enable_stream_id(true)`, provide a nonzero stream ID for every selected vBucket. Recovery tracks each vBucket and stream ID independently. An interrupted out-of-order snapshot resumes from the last position before the snapshot, so listeners may receive some events again.

See [dcp/examples/dcp.rs](dcp/examples/dcp.rs) for a complete runnable example.

## Configuration

Use `Config::builder(hosts, username, password, bucket)` to configure options:

| Option | Default | Description |
|:---|:---|:---|
| `.connect_timeout(...)` | `10s` | Per-attempt TCP connection timeout, socket write timeout and read timeout during the handshake and metadata queries. Streaming reads use the DCP idle timeout. Hosts without a port use `11210` for TCP or `11207` for TLS. |
| `.scope(...)` / `.collections([...])` | `"_default"` / `["_default"]` | Filter by scope/collection names or `*` / `?` wildcard patterns (exact names resolve via `COLLECTIONS_GET_ID`; exact scope + `["*"]` optimizes to a native scope filter; `"*"` + `["*"]` streams all; partial wildcards resolve live via `COLLECTIONS_GET_MANIFEST` and auto-reopen on manifest changes). |
| `.filter_by_scope(...)` / `.all_collections()` | — | Stream all collections in scopes matching a name or `*` / `?` wildcard pattern, or stream every scope and collection in the bucket. |
| `.group_name(...)` / `.role(...)` | `"dcp-rs"` / `Producer` | DCP connection name (max 200 bytes) and role (`Producer` or `Consumer`). |
| `.priority(...)` / `.backfill_order(...)` | `High` / server default | Backfill priority (`Low`, `Medium`, `High`) and scheduling (`RoundRobin`, `Sequential`). |
| `.auth_mechanism(...)` | `AuthMechanism::Auto` | SASL preference (`Auto`, `ScramSha512`, `ScramSha256`, `ScramSha1`, `Plain`). |
| `.connection_buffer_size(...)` / `.buffer_ack_threshold(...)` | `20 MiB` / `0.2` | DCP flow-control buffer size (`0` disables) and `DCP_BUFFER_ACK` ratio. |
| `.noop_interval(...)` / `.dead_connection_timeout(...)` | `20s` / `2 * noop_interval` | Server NOOP heartbeat interval and client idle dead-connection timeout. |
| `.enable_expiry_opcode(...)` / `.include_delete_times(...)` | `true` / `false` | Dedicated `DCP_EXPIRATION` events and deletion timestamps. |
| `.include_xattrs(...)` / `.include_deleted_user_xattrs(...)` | `false` / `false` | Request XATTRs on mutations and user XATTRs on deletions. |
| `.no_value(...)` / `.no_value_with_underlying_datatype(...)` | `false` / `false` | Stream metadata without document bodies (optionally preserving original datatype). |
| `.skip_deletes_in_initial_backfill(...)` | `false` | Skip deletions during the initial backfill phase. |
| `.snappy(...)` / `.force_value_compression(...)` | `true` (feature) / `false` | Negotiate Snappy compression and optionally force compression of uncompressed values. |
| `.supports_cursor_dropping(...)` / `.supports_hifi_mfu(...)` | `true` / `false` | Allow server cursor dropping under memory pressure / advertise HiFi MFU support. |
| `.enable_stream_id(...)` | `false` | Enable multiple concurrent streams per vBucket via `DcpStreamId` framing extras. |
| `.enable_sync_writes(...)` / `.consumer_name(...)` | `false` / `None` | Opt into Synchronous Replication (`Prepare`/`Commit`/`Abort`/`SeqnoAcknowledged`). |
| `.out_of_order_snapshots(...)` | `Disabled` | Enable OSO backfill snapshots (`Enabled` or `EnabledWithSeqnoAdvanced`). |
| `.max_marker_version(...)` / `.auto_ack_snapshots(...)` | `Default` / `true` | Opt into Snapshot Marker V2.2 (`purge_seqno`, `high_prepared_seqno`) and auto-ACK `SnapshotFlags::ACK`. |
| `.v7_dcp_status_codes(...)` / `.flatbuffers_system_events(...)` | `true` / `false` | Enable V7 DCP status codes and V2 FlatBuffers system events. |
| `.change_streams(...)` / `.enable_cache_transfer(...)` | `false` / `false` | Opt into Magma history change streams or CacheTransfer support. |
| `.enable_clustermap_change_notification(...)` | `true` | Negotiate server-pushed `ClustermapChangeNotification` and deduped `NotMyVBucket` maps. |
| `.auto_handle_topology_changes(...)` / `.topology_retry_interval(...)` | `true` / `500ms` | Multi-node KV routing and automatic rebalance/failover stream migration from checkpoints. |
| `.auto_handle_manifest_changes(...)` / `.manifest_refresh_interval(...)` | `true` / `5s` | Auto-refresh manifest on `SystemEvent` / `FilterEmpty` / `collectionsManifestUid` (plus periodic refresh for dynamic wildcard filters) and reopen streams on ID changes. |
| `.auto_rollback(...)` | `false` | Automatically fetch failover log, emit `DcpEvent::Rollback`, and resume on `Status::Rollback`. |
| `.vbuckets([...])` / `.default_stream_flags(...)` / `.stream_offset(vb, offset)` | Auto-discovered / `NONE` | Select vBuckets, `StreamFlags` (`TO_LATEST`, `FROM_LATEST`, `DISK_ONLY`, `ACTIVE_VB_ONLY`, `STRICT_VB_UUID`, `IGNORE_PURGED_TOMBSTONES`, `TAKEOVER`, `CACHE_TRANSFER`), resume offsets, `sid`, `uid`, `purge_seqno`, and `cts`. |
| `.tls(TlsConfig { ... })` | `None` | Optional TLS/mTLS settings (requires `tls` feature). |

## Development & Testing

```bash
make all               # Check formatting, run clippy across all feature sets, run unit/mock/doc tests
make bench             # Run Criterion wire protocol microbenchmarks
make test-integration  # Start Couchbase 8.0.4 in Docker, run live integration tests, and clean up
CB_IMAGE=couchbase:community-7.6.2 make test-integration
```

## Security & License

See [SECURITY.md](SECURITY.md). Released under the [Apache License 2.0](LICENSE).

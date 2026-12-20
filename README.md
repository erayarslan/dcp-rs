# dcp-rs

[![Build](https://github.com/erayarslan/dcp-rs/actions/workflows/build.yml/badge.svg)](https://github.com/erayarslan/dcp-rs/actions/workflows/build.yml)
[![DCP Integration](https://github.com/erayarslan/dcp-rs/actions/workflows/dcp.yml/badge.svg)](https://github.com/erayarslan/dcp-rs/actions/workflows/dcp.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Low-level synchronous Rust client for the Couchbase Database Change Protocol (DCP), built directly on `std::net::TcpStream` with buffered I/O, zero async runtime dependencies, and `#![forbid(unsafe_code)]`.

## Features

- **Pure synchronous stdlib runtime** — Buffered TCP I/O (`BufReader`), zero async runtime overhead, zero global mutable state (safe to run multiple independent clients in the same process).
- **Typed DCP events & errors** — Strongly typed `DcpEvent` (`Mutation`, `Deletion`, `Expiration`, `SnapshotMarker` v1 & v2, `StreamEnd`, `SeqnoAdvanced`, `SystemEvent`) and `DcpError` (including structured `Rollback { vbucket, rollback_seqno }`).
- **Modern authentication & optional TLS** — Automatic SASL negotiation preferring `SCRAM-SHA512` > `SCRAM-SHA256` > `SCRAM-SHA1` > `PLAIN` with constant-time server verification; optional pure-Rust TLS 1.2+/1.3 & mTLS via `rustls` (`tls` feature).
- **Full DCP protocol support** — Automatic vBucket count discovery via `GET_CLUSTER_CONFIG` (supports both 1,024-vBucket and Couchbase 8.0 128-vBucket buckets), real `COLLECTIONS_GET_ID` resolution & ULEB128 collection-ID decoding, `DCP_CONTROL` flow control (`connection_buffer_size` + automatic `DCP_BUFFER_ACK`), `DCP_NOOP` keep-alive responder, configurable backfill priority (`low` / `medium` / `high`), `DCP_GET_FAILOVER_LOG`, per-vBucket `StreamOffset` resume/finite streams, and transparent Snappy decompression (including mixed XATTR + Snappy payloads).
- **Instant graceful shutdown** — Thread-safe `DcpHandle::stop()` / `stop_and_wait()` wakes blocked socket reads immediately via TCP shutdown.
- **Credential safety** — `Config`'s `Debug` implementation redacts passwords (`***`).

## Benchmarks

**31,591** `travel-sample` JSON documents (`1,145 B` avg, `34.5 MiB` total), Ryzen 9 7945HX 16 vCPU, `Rust 1.100.1` (`--release`), 5-run medians.

### Couchbase `8.0.3` (`128` vBuckets)

| Configuration (`priority` / `snappy` / `flow control`) | Wall Time | Active Stream | Throughput | Peak RSS |
|:---|:---:|:---:|:---:|:---:|
| Unmodified `master` (`42b18a7`) | — | — | fails (hardcoded 1,024 vBuckets) | — |
| `v0.1.0` (`low` / `snappy=false` / `20 MiB`) | 696.7 ms | 669.3 ms | 45,342 /s | 2.7 MiB |
| `v0.1.0` (`high` / `snappy=false` / `20 MiB`) | 247.4 ms | 229.0 ms | 127,713 /s | 2.7 MiB |
| **`v0.1.0` Default (`high` / `snappy=true` / `20 MiB`)** | **165.5 ms** | **149.1 ms** | **190,834 /s** | **2.8 MiB** |
| `v0.1.0` Metadata-only (`high` / `no_value=true` / `20 MiB`) | 157.5 ms | 140.1 ms | 200,562 /s | 2.5 MiB |

### Couchbase `7.6.2` CE (`1,024` vBuckets — head-to-head vs. `42b18a7`)

| Configuration | Wall Time | Active Stream | Throughput | Peak RSS |
|:---|:---:|:---:|:---:|:---:|
| Unmodified `master` (`42b18a7`, `PLAIN`, no flow control, raw `Packet`) | 216.9 ms | 213.5 ms | 145,671 /s | 2.8 MiB |
| `v0.1.0` (`low` / `snappy=false` / `20 MiB`, `SCRAM-SHA512`) | 236.0 ms | 212.0 ms | 133,867 /s | 2.7 MiB |
| **`v0.1.0` Default (`high` / `snappy=true` / `20 MiB`, `SCRAM-SHA512`)** | **240.5 ms** | **217.4 ms** | **131,353 /s** | **2.7 MiB** |
| `v0.1.0` Metadata-only (`high` / `no_value=true` / `20 MiB`, `SCRAM-SHA512`) | 230.3 ms | 206.1 ms | 137,151 /s | 2.6 MiB |

> On Couchbase `8.0.3`, automatic vBucket discovery fixes `master`'s crash on 128-vBucket Magma buckets, while `high` backfill priority + Snappy decompression + buffered I/O reach **190,834 docs/s** (**208 MiB/s**, **4.21×** faster than `low` priority) at **2.8 MiB** Peak RSS. On Couchbase `7.6.2` CE (server-bound at ~215 ms for 1,024 vBuckets), `v0.1.0` matches `master`'s active streaming speed while adding `SCRAM-SHA512` (4,096 PBKDF2 iterations, ~15 ms handshake), Snappy decompression, flow control, NOOP keep-alive, typed event decoding, and instant graceful shutdown.

<details>
<summary>In-process wire protocol Criterion microbenchmarks (<code>make bench</code>)</summary>

| Benchmark | Median Time | Throughput |
|:---|---:|---:|
| `packet/decode_mutation_1k_with_event` | 179.2 ns | 5.67 GiB/s |
| `packet/encode_mutation_1k_reuse_buf` | 91.2 ns | 11.14 GiB/s |
| `uleb128_roundtrip` | 43.4 ns | — |

</details>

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

See [dcp/examples/dcp.rs](dcp/examples/dcp.rs) for a complete runnable example.

## Configuration

Use `Config::builder(hosts, username, password, bucket)` to configure options:

| Option | Default | Description |
|:---|:---|:---|
| `.scope(...)` | `"_default"` | Scope name for collection filtering. |
| `.collections([...])` | `["_default"]` | Collection names resolved via `COLLECTIONS_GET_ID` (pass empty list to stream all collections). |
| `.group_name(...)` | `"dcp-rs"` | DCP producer connection name. |
| `.priority(...)` | `DcpPriority::High` | Server backfill priority (`Low`, `Medium`, `High`). |
| `.auth_mechanism(...)` | `AuthMechanism::Auto` | SASL preference (`Auto`, `ScramSha512`, `ScramSha256`, `ScramSha1`, `Plain`). |
| `.connection_buffer_size(...)` | `20 MiB` | DCP flow-control buffer size in bytes (`0` disables flow control). |
| `.buffer_ack_threshold(...)` | `0.2` | Fraction of buffer consumed before emitting `DCP_BUFFER_ACK`. |
| `.noop_interval(...)` | `20s` | Server NOOP keep-alive interval (`Duration::ZERO` disables). |
| `.enable_expiry_opcode(...)` | `true` | Emit dedicated `DcpEvent::Expiration` events instead of `Deletion`. |
| `.include_xattrs(...)` | `false` | Request extended attributes in mutation/deletion payloads. |
| `.include_delete_times(...)` | `false` | Request delete timestamps on deletion/expiration events. |
| `.no_value(...)` | `false` | Stream document keys and metadata without document bodies. |
| `.snappy(...)` | `true` (with `snappy` feature) | Negotiate and transparently decompress Snappy payloads. |
| `.vbuckets([...])` | Auto-discovered | Explicit vBucket list; when unset, discovered via `GET_CLUSTER_CONFIG`. |
| `.stream_offset(vb, offset)` | From seqno `0` to `u64::MAX` | Resume from a saved `(start_seqno, vb_uuid, snap_start, snap_end)` or cap `end_seqno`. |
| `.tls(TlsConfig { ... })` | `None` | Optional TLS/mTLS settings (requires `tls` feature). |

## Development & Testing

```bash
make all               # Check formatting, run clippy across all feature sets, run unit/mock/doc tests
make bench             # Run Criterion wire protocol microbenchmarks
make test-integration  # Start Couchbase 8.0.3 in Docker, run live integration tests, and clean up
CB_IMAGE=couchbase:community-7.6.2 make test-integration
```

## Security & License

See [SECURITY.md](SECURITY.md). Released under the [Apache License 2.0](LICENSE).

use dcp_rs::{Config, Dcp, DcpEvent, SnapshotMarkerVersion};

fn main() -> dcp_rs::Result<()> {
    env_logger::init();

    let host = std::env::var("CB_HOST").unwrap_or_else(|_| "localhost:11210".to_owned());
    let username = std::env::var("CB_USERNAME").unwrap_or_else(|_| "user".to_owned());
    let password = std::env::var("CB_PASSWORD").unwrap_or_else(|_| "123456".to_owned());
    let bucket = std::env::var("CB_BUCKET").unwrap_or_else(|_| "dcp-test".to_owned());

    let config = Config::builder([host], username, password, bucket)
        .scope("_default")
        .collections(["_default"])
        .group_name("dcp-rs-example")
        .max_marker_version(SnapshotMarkerVersion::V2_2)
        .build()?;

    let dcp = Dcp::new(config)?;
    dcp.run(|event| {
        match event {
            DcpEvent::StreamOpened(so) => {
                log::debug!(
                    "stream opened vb={} sid={:?} failover_entries={}",
                    so.vbucket,
                    so.stream_id,
                    so.failover_log.len()
                );
            }
            DcpEvent::Mutation(m) => {
                println!(
                    "mutation vb={} cid={} seqno={} key={:?} bytes={}",
                    m.vbucket,
                    m.collection_id,
                    m.by_seqno,
                    m.key_str(),
                    m.value.len()
                );
            }
            DcpEvent::Deletion(d) => {
                println!(
                    "deletion vb={} cid={} seqno={} key={:?} delete_time={}",
                    d.vbucket,
                    d.collection_id,
                    d.by_seqno,
                    d.key_str(),
                    d.delete_time
                );
            }
            DcpEvent::Expiration(e) => {
                println!(
                    "expiration vb={} cid={} seqno={} key={:?} delete_time={}",
                    e.vbucket,
                    e.collection_id,
                    e.by_seqno,
                    e.key_str(),
                    e.delete_time
                );
            }
            other => {
                log::debug!("stream event: {other}");
            }
        }
        Ok(())
    })
}

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use dcp_rs::protocol::opcodes::{DataType, HelloFeature, Magic, NegotiatedFeatures, cmd};
use dcp_rs::protocol::packet::Packet;
use dcp_rs::protocol::uleb128::{decode_uleb128_u32, encode_uleb128_u32};
use std::hint::black_box;
use std::io::Cursor;

fn build_sample_mutation_wire(features: NegotiatedFeatures, value_size: usize) -> Vec<u8> {
    let mut extras = vec![0u8; 31];
    extras[0..8].copy_from_slice(&42u64.to_be_bytes());
    extras[8..16].copy_from_slice(&7u64.to_be_bytes());
    extras[16..20].copy_from_slice(&0x0200_0000u32.to_be_bytes());

    let pkt = Packet {
        magic: Magic::ClientRequest,
        command: cmd::DCP_MUTATION,
        datatype: DataType(DataType::JSON),
        vbucket: 512,
        opaque: 99,
        cas: 1_700_000_000_000,
        collection_id: 256,
        key: b"airline_10".to_vec(),
        extras,
        value: vec![b'a'; value_size],
        ..Packet::default()
    };
    pkt.to_bytes(features).expect("encode mutation packet")
}

fn bench_protocol(c: &mut Criterion) {
    let mut features = NegotiatedFeatures::empty();
    features.insert(HelloFeature::Collections);

    let wire = build_sample_mutation_wire(features, 1024);

    let mut group = c.benchmark_group("packet");
    group.throughput(Throughput::Bytes(wire.len() as u64));

    group.bench_function("decode_mutation_1k_with_event", |b| {
        let mut scratch = Vec::with_capacity(4096);
        b.iter(|| {
            let mut cursor = Cursor::new(black_box(wire.as_slice()));
            let pkt = Packet::read_from(&mut cursor, features, &mut scratch).expect("decode");
            let ev = pkt.into_dcp_event(true).expect("event");
            black_box(ev)
        });
    });

    group.bench_function("encode_mutation_1k_reuse_buf", |b| {
        let mut cursor = Cursor::new(wire.as_slice());
        let mut scratch = Vec::new();
        let pkt = Packet::read_from(&mut cursor, features, &mut scratch).expect("decode");
        let mut out = Vec::with_capacity(wire.len());
        b.iter(|| {
            pkt.encode_into(&mut out, features).expect("encode");
            black_box(out.len())
        });
    });

    group.finish();

    c.bench_function("uleb128_roundtrip", |b| {
        b.iter_batched(
            || Vec::with_capacity(5),
            |mut buf| {
                encode_uleb128_u32(&mut buf, black_box(0x1234_5678));
                black_box(decode_uleb128_u32(&buf).expect("decode"))
            },
            BatchSize::SmallInput,
        );
    });
}

criterion_group!(benches, bench_protocol);
criterion_main!(benches);

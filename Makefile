CB_IMAGE ?= couchbase/server:8.0.4
CB_CONTAINER ?= dcp-rs-couchbase

.PHONY: all fmt fmt-check clippy test bench doc start-couchbase stop-couchbase test-integration clean

all: fmt-check clippy test

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

clippy:
	cargo clippy --workspace --all-targets -- -D warnings
	cargo clippy --workspace --all-targets --all-features -- -D warnings
	cargo clippy --workspace --all-targets --no-default-features -- -D warnings

test:
	cargo test --workspace --all-features
	cargo test --workspace --no-default-features
	cargo test --workspace --doc --all-features

bench:
	cargo bench --workspace --bench protocol

doc:
	cargo doc --workspace --all-features --no-deps

start-couchbase:
	CB_IMAGE=$(CB_IMAGE) CB_CONTAINER=$(CB_CONTAINER) ./scripts/start_couchbase.sh

stop-couchbase:
	CB_CONTAINER=$(CB_CONTAINER) ./scripts/stop_couchbase.sh

test-integration:
	@cleanup() { CB_CONTAINER=$(CB_CONTAINER) ./scripts/stop_couchbase.sh; }; \
	trap cleanup EXIT; \
	trap 'cleanup; exit 130' INT; \
	trap 'cleanup; exit 143' TERM; \
	CB_IMAGE=$(CB_IMAGE) CB_CONTAINER=$(CB_CONTAINER) ./scripts/start_couchbase.sh && \
	RUST_LOG=info cargo test --release --workspace --test integration_test -- --ignored --nocapture --test-threads=1

clean:
	cargo clean

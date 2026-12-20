use crate::cluster::{ClusterConfig, ManifestTracker, VBucketCheckpoint};
use crate::config::{Config, DcpConfig, GroupConfig, StreamOffset};
use crate::connection::{
    Connection, NodeCommand, NodeStreamOutcome, ResolvedStreamFilter, StreamContext,
    TopologySignal, is_tls_enabled,
};
use crate::error::{DcpError, Result};
use crate::event::{CollectionManifest, DcpEvent, FailoverEntry, VBucketSeqno};
use crate::protocol::opcodes::{NegotiatedFeatures, StreamEndReason, VBucketState};
use crate::transport::ShutdownHandle;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const CLUSTER_CHANNEL_CAPACITY: usize = 4096;

/// Boxed user callback invoked for every received [`DcpEvent`].
pub type EventCallback = Box<dyn FnMut(DcpEvent) -> Result<()> + Send + 'static>;

#[derive(Debug, Default)]
struct LifecycleState {
    running: bool,
    stop_requested: bool,
    shutdowns: Vec<ShutdownHandle>,
}

/// Cloneable, thread-safe control handle for stopping an active [`Dcp`] client from any thread.
#[derive(Debug, Clone)]
pub struct DcpHandle {
    state: Arc<(Mutex<LifecycleState>, Condvar)>,
}

impl DcpHandle {
    /// Signals the DCP stream (across all active KV node connections) to stop immediately.
    pub fn stop(&self) {
        let (lock, cvar) = &*self.state;
        let shutdowns = {
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.stop_requested = true;
            guard.shutdowns.clone()
        };
        for handle in shutdowns {
            handle.shutdown();
        }
        cvar.notify_all();
    }

    /// Signals stop and blocks until the active [`Dcp::start`] / [`Dcp::run`] call exits.
    pub fn stop_and_wait(&self) {
        self.stop();
        let (lock, cvar) = &*self.state;
        let mut guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while guard.running {
            guard = cvar
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    fn is_stop_requested(&self) -> bool {
        let (lock, _) = &*self.state;
        lock.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stop_requested
    }

    fn register_shutdown(&self, handle: ShutdownHandle) -> bool {
        let (lock, _) = &*self.state;
        let mut guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.stop_requested {
            handle.shutdown();
            return false;
        }
        guard.shutdowns.push(handle);
        true
    }
}

/// Synchronous Couchbase Database Change Protocol (DCP) client with automatic multi-node
/// cluster topology routing, rebalance/failover recovery, and collections manifest tracking.
pub struct Dcp {
    config: Config,
    listener: Mutex<Option<EventCallback>>,
    state: Arc<(Mutex<LifecycleState>, Condvar)>,
    started: AtomicBool,
}

impl std::fmt::Debug for Dcp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dcp")
            .field("config", &self.config)
            .field("started", &self.started.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Dcp {
    /// Validates `config` and constructs a new [`Dcp`] client without opening network sockets yet.
    pub fn new(config: Config) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            listener: Mutex::new(None),
            state: Arc::new((Mutex::new(LifecycleState::default()), Condvar::new())),
            started: AtomicBool::new(false),
        })
    }

    /// Returns a cloneable [`DcpHandle`] that can stop this client from another thread or signal handler.
    pub fn handle(&self) -> DcpHandle {
        DcpHandle {
            state: Arc::clone(&self.state),
        }
    }

    /// Registers an event listener to be invoked when [`Dcp::start`] is called.
    pub fn set_listener<F>(&self, callback: F)
    where
        F: FnMut(DcpEvent) -> Result<()> + Send + 'static,
    {
        let mut guard = self
            .listener
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(Box::new(callback));
    }

    /// Convenience method that registers `callback` and immediately starts streaming.
    pub fn run<F>(&self, mut callback: F) -> Result<()>
    where
        F: FnMut(DcpEvent) -> Result<()>,
    {
        self.start_with_control(&mut |event, _ctx| callback(event))
    }

    /// Starts streaming and passes a [`StreamContext`] alongside each [`DcpEvent`], allowing
    /// dynamic stream opening/closing (`DCP_STREAM_REQUEST`, `DCP_CLOSE_STREAM`), `SyncWrite`
    /// `DCP_SEQNO_ACKNOWLEDGED`, cluster/manifest refreshes, explicit snapshot ACKs, and graceful stop.
    pub fn run_with_control<F>(&self, mut callback: F) -> Result<()>
    where
        F: FnMut(DcpEvent, &mut StreamContext<'_>) -> Result<()>,
    {
        self.start_with_control(&mut callback)
    }

    /// Connects to Couchbase, completes the DCP handshake, and streams events into the registered listener.
    ///
    /// Blocks until [`Dcp::stop`] (or [`DcpHandle::stop`]) is called, the listener returns an error,
    /// or an unrecoverable protocol/network error occurs.
    pub fn start(&self) -> Result<()> {
        let mut callback = self
            .listener
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .ok_or_else(|| {
                DcpError::Config("no event listener registered before calling start()".to_owned())
            })?;

        let result = self.start_with_control(&mut |event, _ctx| callback(event));

        // Restore listener so callers inspecting or restarting don't lose it unexpectedly.
        let mut guard = self
            .listener
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_none() {
            *guard = Some(callback);
        }
        result
    }

    #[allow(clippy::too_many_lines)]
    fn start_with_control<F>(&self, listener: &mut F) -> Result<()>
    where
        F: FnMut(DcpEvent, &mut StreamContext<'_>) -> Result<()>,
    {
        if self.started.swap(true, Ordering::AcqRel) {
            return Err(DcpError::Config("DCP client is already running".to_owned()));
        }

        let _run_guard = RunGuard {
            started: &self.started,
            state: &self.state,
        };

        let handle = self.handle();
        {
            let (lock, _) = &*self.state;
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.stop_requested {
                return Ok(());
            }
            guard.running = true;
            guard.shutdowns.clear();
        }

        let mut conn = Connection::connect(&self.config)?;
        if !handle.register_shutdown(conn.shutdown_handle()) {
            return Ok(());
        }

        conn.authenticate_and_select_bucket(&self.config)?;

        let should_fetch_cluster_config = self.config.vbuckets.is_none()
            || (self.config.dcp.auto_handle_topology_changes && self.config.hosts.len() > 1);
        let cluster_config = if should_fetch_cluster_config {
            match conn.get_cluster_config() {
                Ok(cfg) => Some(cfg),
                Err(e) => {
                    log::debug!("GET_CLUSTER_CONFIG unavailable ({e}); using single-node fallback");
                    None
                }
            }
        } else {
            None
        };

        let vbuckets: Vec<u16> = if let Some(list) = &self.config.vbuckets {
            list.clone()
        } else if let Some(cfg) = &cluster_config
            && cfg.num_vbuckets() > 0
        {
            (0..cfg.num_vbuckets()).collect()
        } else {
            (0..1024u16).collect()
        };

        let checkpoints: HashMap<u16, VBucketCheckpoint> = vbuckets
            .iter()
            .map(|&vb| {
                let offset = self
                    .config
                    .stream_offsets
                    .get(&vb)
                    .copied()
                    .unwrap_or_else(|| {
                        StreamOffset::from_beginning()
                            .with_flags(self.config.dcp.default_stream_flags)
                    });
                (vb, VBucketCheckpoint::new(offset))
            })
            .collect();

        let (filter, filter_uid, initial_manifest) =
            conn.resolve_stream_filter_with_manifest(&self.config)?;
        let initial_manifest_uid = cluster_config
            .as_ref()
            .and_then(ClusterConfig::collections_manifest_uid_u64)
            .unwrap_or(0)
            .max(filter_uid);

        let use_tls = is_tls_enabled(&self.config);
        let seed_host = conn.connected_host().to_owned();

        // Check whether all target vBuckets reside on the already-connected seed node.
        let needs_multi_node = if self.config.dcp.auto_handle_topology_changes
            && let Some(cc) = &cluster_config
            && cc.num_vbuckets() > 0
        {
            let (by_node, unassigned) = cc.group_vbuckets_by_node(&vbuckets, use_tls, &seed_host);
            !unassigned.is_empty()
                || by_node.len() > 1
                || (by_node.len() == 1
                    && by_node
                        .keys()
                        .next()
                        .is_some_and(|owner| owner != &seed_host))
        } else {
            false
        };

        if needs_multi_node && let Some(cc) = cluster_config {
            log::info!(
                "DCP multi-node cluster stream started for bucket {:?} ({} vBuckets)",
                self.config.bucket,
                vbuckets.len()
            );
            return run_cluster_orchestrator(
                &self.config,
                &handle,
                &seed_host,
                Some(conn),
                cc,
                initial_manifest_uid,
                initial_manifest,
                filter,
                checkpoints,
                listener,
            );
        }

        // Single-node zero-overhead fast path on the caller's thread.
        conn.open_dcp_connection(&self.config)?;
        log::info!(
            "DCP stream started for bucket {:?} ({} vBuckets)",
            self.config.bucket,
            vbuckets.len()
        );

        let outcome = conn.run_stream_loop(
            &self.config,
            &vbuckets,
            checkpoints,
            filter,
            initial_manifest_uid,
            cluster_config,
            initial_manifest,
            None,
            listener,
            &mut |_| Ok(false),
        )?;

        match outcome {
            NodeStreamOutcome::Stopped => Ok(()),
            NodeStreamOutcome::PromoteToCluster(promotion) => {
                let crate::connection::ClusterPromotion {
                    cluster_config,
                    manifest_uid,
                    manifest,
                    filter,
                    checkpoints,
                } = *promotion;
                // Close single-node socket and seamlessly continue via multi-node coordinator.
                conn.shutdown_handle().shutdown();
                drop(conn);
                log::info!(
                    "promoting DCP session for bucket {:?} to multi-node topology mode (rev {}:{})",
                    self.config.bucket,
                    cluster_config.rev_epoch,
                    cluster_config.rev
                );
                run_cluster_orchestrator(
                    &self.config,
                    &handle,
                    &seed_host,
                    None,
                    cluster_config,
                    manifest_uid,
                    manifest,
                    filter,
                    checkpoints,
                    listener,
                )
            }
        }
    }

    /// Stops an active stream immediately and waits for [`Dcp::start`] / [`Dcp::run`] to finish.
    pub fn stop(&self) {
        self.handle().stop_and_wait();
    }

    fn connect_authenticated(&self) -> Result<Connection> {
        let mut conn = Connection::connect(&self.config)?;
        conn.authenticate_and_select_bucket(&self.config)?;
        Ok(conn)
    }

    /// Fetches the bucket's current [`ClusterConfig`] (`GET_CLUSTER_CONFIG`, `0xb5`).
    pub fn get_cluster_config(&self) -> Result<ClusterConfig> {
        let mut conn = self.connect_authenticated()?;
        conn.get_cluster_config()
    }

    /// Connects briefly to fetch current failover logs for the specified vBuckets (`0x54`).
    pub fn get_failover_logs(&self, vbuckets: &[u16]) -> Result<HashMap<u16, Vec<FailoverEntry>>> {
        let mut conn = self.connect_authenticated()?;
        let mut failover_cfg = self.config.clone();
        failover_cfg.dcp = DcpConfig {
            group: GroupConfig {
                name: format!(
                    "{}-failover",
                    truncate_utf8(&self.config.dcp.group.name, 190)
                ),
            },
            connection_buffer_size: 0,
            noop_interval: Duration::ZERO,
            ..DcpConfig::default()
        };
        conn.open_dcp_connection(&failover_cfg)?;

        let mut logs = HashMap::with_capacity(vbuckets.len());
        for &vb in vbuckets {
            logs.insert(vb, conn.get_failover_log(vb)?);
        }
        Ok(logs)
    }

    /// Queries high sequence numbers for all vBuckets (`GET_ALL_VB_SEQNOS`, `0x48`).
    pub fn get_vbucket_seqnos(
        &self,
        state: Option<VBucketState>,
        collection_id: Option<u32>,
    ) -> Result<Vec<VBucketSeqno>> {
        let mut conn = self.connect_authenticated()?;
        conn.get_vbucket_seqnos(state, collection_id)
    }

    /// Fetches the bucket's current collections manifest (`COLLECTIONS_GET_MANIFEST`, `0xba`).
    pub fn get_collections_manifest(&self) -> Result<CollectionManifest> {
        let mut conn = self.connect_authenticated()?;
        conn.get_collections_manifest()
    }

    /// Resolves `scope_name` to `(manifest_uid, scope_id)` (`COLLECTIONS_GET_SCOPE_ID`, `0xbc`).
    pub fn get_scope_id(&self, scope_name: &str) -> Result<(u64, u32)> {
        let mut conn = self.connect_authenticated()?;
        conn.get_scope_id(scope_name)
    }

    /// Resolves `(scope_name, collection_name)` to `(manifest_uid, collection_id)` (`COLLECTIONS_GET_ID`, `0xbb`).
    pub fn get_collection_id(&self, scope_name: &str, collection_name: &str) -> Result<(u64, u32)> {
        let mut conn = self.connect_authenticated()?;
        conn.get_collection_id(scope_name, collection_name)
    }

    /// Queries memcached/DCP stats (`STAT`, `0x10`), e.g. `Some("vbucket-seqno")` or `Some("dcp")`.
    pub fn get_stats(&self, key: Option<&str>) -> Result<Vec<(String, String)>> {
        let mut conn = self.connect_authenticated()?;
        conn.get_stats(key)
    }

    /// Waits until `seqno` is persisted to disk on `vbucket` (`SEQNO_PERSISTENCE`, `0xb7`).
    pub fn persist_seqno(&self, vbucket: u16, seqno: u64) -> Result<()> {
        let mut conn = self.connect_authenticated()?;
        conn.persist_seqno(vbucket, seqno)
    }

    /// Fetches a random document key and value from the bucket (`GET_RANDOM`, `0xb6`).
    pub fn get_random_key(&self, collection_id: Option<u32>) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut conn = self.connect_authenticated()?;
        conn.get_random_key(collection_id)
    }
}

enum WorkerMessage {
    Event {
        event: DcpEvent,
    },
    Topology {
        node: String,
        signal: TopologySignal,
    },
    Disconnected {
        node: String,
        err: Option<DcpError>,
    },
}

struct NodeWorker {
    cmd_tx: Sender<NodeCommand>,
    shutdown: ShutdownHandle,
    features: NegotiatedFeatures,
    owned_vbuckets: HashSet<u16>,
    thread: Option<JoinHandle<()>>,
}

impl NodeWorker {
    fn stop_and_join(mut self) {
        self.shutdown.shutdown();
        drop(self.cmd_tx);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct WorkerCleanupGuard(HashMap<String, NodeWorker>);

impl Drop for WorkerCleanupGuard {
    fn drop(&mut self) {
        for (_, worker) in self.0.drain() {
            worker.stop_and_join();
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn run_cluster_orchestrator<F>(
    config: &Config,
    handle: &DcpHandle,
    seed_host: &str,
    mut reusable_seed_conn: Option<Connection>,
    mut cluster_config: ClusterConfig,
    mut manifest_uid: u64,
    mut manifest_tracker: Option<ManifestTracker>,
    mut filter: ResolvedStreamFilter,
    mut checkpoints: HashMap<u16, VBucketCheckpoint>,
    listener: &mut F,
) -> Result<()>
where
    F: FnMut(DcpEvent, &mut StreamContext<'_>) -> Result<()>,
{
    let use_tls = is_tls_enabled(config);
    let (event_tx, event_rx) = mpsc::sync_channel::<WorkerMessage>(CLUSTER_CHANNEL_CAPACITY);
    let mut workers_guard = WorkerCleanupGuard(HashMap::new());
    let mut vbucket_owner: HashMap<u16, String> = HashMap::new();
    let mut unassigned: HashSet<u16> = HashSet::new();
    let mut last_emitted_cluster_rev = cluster_config.revision();
    let mut last_emitted_manifest_uid = manifest_uid;

    // Initial partition assignment across all active KV nodes.
    let target_vbs: Vec<u16> = checkpoints
        .iter()
        .filter(|(_, cp)| !cp.completed)
        .map(|(&vb, _)| vb)
        .collect();
    let (by_node, init_unassigned) =
        cluster_config.group_vbuckets_by_node(&target_vbs, use_tls, seed_host);
    unassigned.extend(init_unassigned);

    for (node_addr, node_vbs) in by_node {
        let seed_conn = if reusable_seed_conn
            .as_ref()
            .is_some_and(|c| c.connected_host() == node_addr)
        {
            reusable_seed_conn.take()
        } else {
            None
        };
        let worker = spawn_node_worker(
            config,
            handle,
            &node_addr,
            seed_conn,
            &node_vbs,
            &checkpoints,
            &filter,
            manifest_uid,
            Some(cluster_config.clone()),
            manifest_tracker.clone(),
            event_tx.clone(),
        )?;
        for &vb in &node_vbs {
            vbucket_owner.insert(vb, node_addr.clone());
        }
        workers_guard.0.insert(node_addr, worker);
    }
    drop(reusable_seed_conn);

    while !handle.is_stop_requested() {
        let msg = if !unassigned.is_empty() || workers_guard.0.is_empty() {
            match event_rx.recv_timeout(config.dcp.topology_retry_interval) {
                Ok(m) => Some(m),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => break,
            }
        } else {
            match event_rx.recv() {
                Ok(m) => Some(m),
                Err(_) => break,
            }
        };

        if handle.is_stop_requested() {
            break;
        }

        if let Some(msg) = msg {
            match msg {
                WorkerMessage::Event { event } => {
                    // Deduplicate cluster-wide / bucket-wide notifications across workers.
                    match &event {
                        DcpEvent::ClusterMapChanged(cm) => {
                            let rev = (cm.rev_epoch, cm.rev);
                            if rev <= last_emitted_cluster_rev && cm.config.is_some() {
                                continue;
                            }
                            if rev > last_emitted_cluster_rev {
                                last_emitted_cluster_rev = rev;
                            }
                        }
                        DcpEvent::ManifestChanged(mc) => {
                            if mc.manifest_uid <= last_emitted_manifest_uid {
                                continue;
                            }
                            last_emitted_manifest_uid = mc.manifest_uid;
                        }
                        _ => {}
                    }

                    // Keep coordinator checkpoints in sync for seamless future migrations.
                    let vb = event.vbucket();
                    if let Some(cp) = checkpoints.get_mut(&vb) {
                        match &event {
                            DcpEvent::StreamOpened(so) => {
                                cp.completed = false;
                                cp.record_failover_log(&so.failover_log);
                            }
                            DcpEvent::SnapshotMarker(sm) => {
                                cp.record_snapshot(sm.start_seqno, sm.end_seqno);
                            }
                            DcpEvent::StreamEnd(se)
                                if matches!(
                                    se.reason,
                                    StreamEndReason::Ok | StreamEndReason::Closed
                                ) =>
                            {
                                cp.completed = true;
                            }
                            _ => {
                                if let Some(seqno) = event.seqno() {
                                    cp.record_seqno(seqno);
                                }
                            }
                        }
                    }

                    let features = workers_guard
                        .0
                        .values()
                        .next()
                        .map_or_else(NegotiatedFeatures::empty, |w| w.features);

                    let mut dispatch = |target_vb: Option<u16>,
                                        cmd_msg: NodeCommand|
                     -> Result<()> {
                        if let Some(vb_id) = target_vb {
                            if let NodeCommand::OpenStream { offset, .. } = &cmd_msg {
                                checkpoints.insert(vb_id, VBucketCheckpoint::new(*offset));
                            }
                            if let Some(owner) = vbucket_owner.get(&vb_id)
                                && let Some(worker) = workers_guard.0.get(owner)
                            {
                                worker.cmd_tx.send(cmd_msg).map_err(|_| DcpError::Closed)?;
                                return Ok(());
                            }
                            return Err(DcpError::Protocol(format!(
                                "no active worker owning vbucket {vb_id}"
                            )));
                        }
                        match cmd_msg {
                            NodeCommand::RequestClusterConfig => {
                                if let Some(worker) = workers_guard.0.values().next() {
                                    let _ = worker.cmd_tx.send(NodeCommand::RequestClusterConfig);
                                }
                            }
                            NodeCommand::RequestCollectionsManifest => {
                                if let Some(worker) = workers_guard.0.values().next() {
                                    let _ =
                                        worker.cmd_tx.send(NodeCommand::RequestCollectionsManifest);
                                }
                            }
                            NodeCommand::FlushBufferAck => {
                                for worker in workers_guard.0.values() {
                                    let _ = worker.cmd_tx.send(NodeCommand::FlushBufferAck);
                                }
                            }
                            NodeCommand::AckSnapshot { opaque } => {
                                for worker in workers_guard.0.values() {
                                    let _ = worker.cmd_tx.send(NodeCommand::AckSnapshot { opaque });
                                }
                            }
                            other => {
                                if let Some(worker) = workers_guard.0.values().next() {
                                    let _ = worker.cmd_tx.send(other);
                                }
                            }
                        }
                        Ok(())
                    };

                    let mut ctx = StreamContext::from_cluster(
                        features,
                        Some(&cluster_config),
                        manifest_tracker.as_ref(),
                        &mut dispatch,
                    );
                    listener(event, &mut ctx)?;
                    if ctx.is_stop_requested() {
                        break;
                    }
                }
                WorkerMessage::Topology { node, signal } => match signal {
                    TopologySignal::ClusterConfigUpdated(new_cfg) => {
                        if new_cfg.is_newer_than(&cluster_config) {
                            cluster_config = new_cfg;
                            reconcile_topology(
                                config,
                                handle,
                                seed_host,
                                use_tls,
                                &cluster_config,
                                &mut workers_guard.0,
                                &mut vbucket_owner,
                                &mut unassigned,
                                &checkpoints,
                                &filter,
                                manifest_uid,
                                manifest_tracker.as_ref(),
                                &event_tx,
                            );
                        }
                    }
                    TopologySignal::ManifestUpdated {
                        manifest_uid: new_uid,
                        manifest,
                    } => {
                        manifest_uid = manifest_uid.max(new_uid);
                        let tracker = manifest_tracker.get_or_insert_with(|| {
                            ManifestTracker::from_manifest(manifest.clone())
                        });
                        tracker.update_manifest(manifest);
                        if config.dcp.auto_handle_manifest_changes
                            && let Some(new_filter) = tracker.resolve_filter(config)
                            && new_filter != filter
                        {
                            filter = new_filter;
                            for worker in workers_guard.0.values() {
                                let _ = worker
                                    .cmd_tx
                                    .send(NodeCommand::UpdateFilter(filter.clone()));
                            }
                        }
                    }
                    TopologySignal::VBucketNeedsReroute {
                        vbucket,
                        checkpoint,
                    } => {
                        checkpoints.insert(vbucket, checkpoint);
                        if let Some(new_owner) =
                            cluster_config.active_node_for_vbucket(vbucket, use_tls, seed_host)
                            && new_owner != node
                        {
                            if let Some(old_worker) = workers_guard.0.get_mut(&node) {
                                old_worker.owned_vbuckets.remove(&vbucket);
                            }
                            ensure_worker_and_open_vbucket(
                                config,
                                handle,
                                &new_owner,
                                vbucket,
                                checkpoint,
                                &mut workers_guard.0,
                                &mut vbucket_owner,
                                &checkpoints,
                                &filter,
                                manifest_uid,
                                &cluster_config,
                                manifest_tracker.as_ref(),
                                &event_tx,
                            )?;
                            unassigned.remove(&vbucket);
                        } else {
                            unassigned.insert(vbucket);
                            if let Some(worker) = workers_guard.0.values().next() {
                                let _ = worker.cmd_tx.send(NodeCommand::RequestClusterConfig);
                            }
                        }
                    }
                },
                WorkerMessage::Disconnected { node, err } => {
                    if let Some(worker) = workers_guard.0.remove(&node) {
                        let lost_vbs: Vec<u16> = worker
                            .owned_vbuckets
                            .iter()
                            .copied()
                            .filter(|vb| checkpoints.get(vb).is_some_and(|cp| !cp.completed))
                            .collect();
                        worker.stop_and_join();

                        if handle.is_stop_requested() {
                            break;
                        }

                        if let Some(e) = err {
                            if !config.dcp.auto_handle_topology_changes
                                || matches!(
                                    e,
                                    DcpError::Rollback { .. }
                                        | DcpError::Authentication(_)
                                        | DcpError::Listener(_)
                                )
                            {
                                return Err(e);
                            }
                            log::warn!(
                                "KV node {node} disconnected ({e}); scheduling {} vBuckets for topology recovery",
                                lost_vbs.len()
                            );
                        }

                        for vb in lost_vbs {
                            vbucket_owner.remove(&vb);
                            unassigned.insert(vb);
                        }
                    }
                }
            }
        }

        // Periodically refresh ClusterConfig when any vBuckets are unassigned or awaiting failover.
        if !unassigned.is_empty()
            && !handle.is_stop_requested()
            && let Some(refreshed) = fetch_fresh_cluster_config(config, &workers_guard.0)
        {
            if refreshed.is_newer_than(&cluster_config) {
                cluster_config = refreshed;
            }
            reconcile_topology(
                config,
                handle,
                seed_host,
                use_tls,
                &cluster_config,
                &mut workers_guard.0,
                &mut vbucket_owner,
                &mut unassigned,
                &checkpoints,
                &filter,
                manifest_uid,
                manifest_tracker.as_ref(),
                &event_tx,
            );
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn spawn_node_worker(
    config: &Config,
    handle: &DcpHandle,
    node_addr: &str,
    reusable_conn: Option<Connection>,
    initial_vbs: &[u16],
    checkpoints: &HashMap<u16, VBucketCheckpoint>,
    filter: &ResolvedStreamFilter,
    manifest_uid: u64,
    cluster_config: Option<ClusterConfig>,
    manifest_tracker: Option<ManifestTracker>,
    event_tx: SyncSender<WorkerMessage>,
) -> Result<NodeWorker> {
    let mut conn = if let Some(c) = reusable_conn {
        c
    } else {
        let mut c = Connection::connect_host(node_addr, config)?;
        c.authenticate_and_select_bucket(config)?;
        c
    };
    let shutdown = conn.shutdown_handle();
    if !handle.register_shutdown(shutdown.clone()) {
        return Err(DcpError::Closed);
    }
    conn.open_dcp_connection(config)?;
    let features = conn.features();

    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>();
    let owned_vbuckets: HashSet<u16> = initial_vbs.iter().copied().collect();
    let worker_vbs = initial_vbs.to_vec();
    let worker_checkpoints: HashMap<u16, VBucketCheckpoint> = initial_vbs
        .iter()
        .filter_map(|vb| checkpoints.get(vb).map(|cp| (*vb, *cp)))
        .collect();
    let worker_cfg = config.clone();
    let worker_filter = filter.clone();
    let worker_node = node_addr.to_owned();

    let thread = thread::Builder::new()
        .name(format!("dcp-node-{node_addr}"))
        .spawn(move || {
            let mut on_event = |event: DcpEvent, ctx: &mut StreamContext<'_>| -> Result<()> {
                if event_tx.send(WorkerMessage::Event { event }).is_err() {
                    ctx.stop();
                }
                Ok(())
            };
            let mut on_topology = |signal: TopologySignal| -> Result<bool> {
                let _ = event_tx.send(WorkerMessage::Topology {
                    node: worker_node.clone(),
                    signal,
                });
                Ok(false)
            };

            let res = conn.run_stream_loop(
                &worker_cfg,
                &worker_vbs,
                worker_checkpoints,
                worker_filter,
                manifest_uid,
                cluster_config,
                manifest_tracker,
                Some(&cmd_rx),
                &mut on_event,
                &mut on_topology,
            );
            let _ = event_tx.send(WorkerMessage::Disconnected {
                node: worker_node,
                err: res.err(),
            });
        })
        .map_err(DcpError::Io)?;

    Ok(NodeWorker {
        cmd_tx,
        shutdown,
        features,
        owned_vbuckets,
        thread: Some(thread),
    })
}

#[allow(clippy::too_many_arguments)]
fn ensure_worker_and_open_vbucket(
    config: &Config,
    handle: &DcpHandle,
    owner_addr: &str,
    vbucket: u16,
    checkpoint: VBucketCheckpoint,
    workers: &mut HashMap<String, NodeWorker>,
    vbucket_owner: &mut HashMap<u16, String>,
    checkpoints: &HashMap<u16, VBucketCheckpoint>,
    filter: &ResolvedStreamFilter,
    manifest_uid: u64,
    cluster_config: &ClusterConfig,
    manifest_tracker: Option<&ManifestTracker>,
    event_tx: &SyncSender<WorkerMessage>,
) -> Result<()> {
    if let Some(worker) = workers.get_mut(owner_addr) {
        let _ = worker.cmd_tx.send(NodeCommand::OpenStream {
            vbucket,
            offset: checkpoint.resume_offset(),
        });
        worker.owned_vbuckets.insert(vbucket);
    } else {
        let worker = spawn_node_worker(
            config,
            handle,
            owner_addr,
            None,
            &[vbucket],
            checkpoints,
            filter,
            manifest_uid,
            Some(cluster_config.clone()),
            manifest_tracker.cloned(),
            event_tx.clone(),
        )?;
        workers.insert(owner_addr.to_owned(), worker);
    }
    vbucket_owner.insert(vbucket, owner_addr.to_owned());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn reconcile_topology(
    config: &Config,
    handle: &DcpHandle,
    seed_host: &str,
    use_tls: bool,
    cluster_config: &ClusterConfig,
    workers: &mut HashMap<String, NodeWorker>,
    vbucket_owner: &mut HashMap<u16, String>,
    unassigned: &mut HashSet<u16>,
    checkpoints: &HashMap<u16, VBucketCheckpoint>,
    filter: &ResolvedStreamFilter,
    manifest_uid: u64,
    manifest_tracker: Option<&ManifestTracker>,
    event_tx: &SyncSender<WorkerMessage>,
) {
    let active_vbs: Vec<u16> = checkpoints
        .iter()
        .filter(|(_, cp)| !cp.completed)
        .map(|(&vb, _)| vb)
        .collect();
    let (desired_by_node, still_unassigned) =
        cluster_config.group_vbuckets_by_node(&active_vbs, use_tls, seed_host);

    unassigned.clear();
    unassigned.extend(still_unassigned);

    for (new_owner, vbs) in &desired_by_node {
        let mut to_open = Vec::new();
        for &vb in vbs {
            let currently_here = vbucket_owner
                .get(&vb)
                .is_some_and(|cur| cur == new_owner && workers.contains_key(cur));
            if currently_here {
                continue;
            }
            if let Some(old_owner) = vbucket_owner.remove(&vb)
                && let Some(old_worker) = workers.get_mut(&old_owner)
            {
                let sid = checkpoints.get(&vb).and_then(|cp| cp.offset.stream_id);
                let _ = old_worker.cmd_tx.send(NodeCommand::CloseStream {
                    vbucket: vb,
                    stream_id: sid,
                });
                old_worker.owned_vbuckets.remove(&vb);
            }
            to_open.push(vb);
        }

        if to_open.is_empty() {
            continue;
        }

        if let Some(worker) = workers.get_mut(new_owner) {
            for &vb in &to_open {
                let offset = checkpoints.get(&vb).map_or_else(
                    StreamOffset::from_beginning,
                    VBucketCheckpoint::resume_offset,
                );
                let _ = worker.cmd_tx.send(NodeCommand::OpenStream {
                    vbucket: vb,
                    offset,
                });
                worker.owned_vbuckets.insert(vb);
                vbucket_owner.insert(vb, new_owner.clone());
            }
        } else {
            match spawn_node_worker(
                config,
                handle,
                new_owner,
                None,
                &to_open,
                checkpoints,
                filter,
                manifest_uid,
                Some(cluster_config.clone()),
                manifest_tracker.cloned(),
                event_tx.clone(),
            ) {
                Ok(worker) => {
                    for &vb in &to_open {
                        vbucket_owner.insert(vb, new_owner.clone());
                    }
                    workers.insert(new_owner.clone(), worker);
                }
                Err(e) => {
                    log::warn!("failed connecting to KV node {new_owner} during rebalance: {e}");
                    unassigned.extend(to_open);
                }
            }
        }
    }

    // Tear down workers that no longer own any vBuckets.
    let empty_nodes: Vec<String> = workers
        .iter()
        .filter(|(_, w)| w.owned_vbuckets.is_empty())
        .map(|(k, _)| k.clone())
        .collect();
    for node in empty_nodes {
        if let Some(worker) = workers.remove(&node) {
            worker.stop_and_join();
        }
    }
}

fn fetch_fresh_cluster_config(
    config: &Config,
    workers: &HashMap<String, NodeWorker>,
) -> Option<ClusterConfig> {
    let mut candidates: Vec<String> = workers.keys().cloned().collect();
    for host in &config.hosts {
        if !candidates.contains(host) {
            candidates.push(host.clone());
        }
    }
    for host in candidates {
        if let Ok(mut conn) = Connection::connect_host(&host, config)
            && conn.authenticate_and_select_bucket(config).is_ok()
            && let Ok(cc) = conn.get_cluster_config()
        {
            return Some(cc);
        }
    }
    None
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

struct RunGuard<'a> {
    started: &'a AtomicBool,
    state: &'a Arc<(Mutex<LifecycleState>, Condvar)>,
}

impl Drop for RunGuard<'_> {
    fn drop(&mut self) {
        let (lock, cvar) = &**self.state;
        {
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.running = false;
            guard.shutdowns.clear();
        }
        self.started.store(false, Ordering::Release);
        cvar.notify_all();
    }
}

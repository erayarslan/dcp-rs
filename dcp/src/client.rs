use crate::config::Config;
use crate::connection::Connection;
use crate::error::{DcpError, Result};
use crate::event::{DcpEvent, FailoverEntry};
use crate::transport::ShutdownHandle;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

/// Boxed user callback invoked for every received [`DcpEvent`].
pub type EventCallback = Box<dyn FnMut(DcpEvent) -> Result<()> + Send + 'static>;

#[derive(Debug, Default)]
struct LifecycleState {
    running: bool,
    stop_requested: bool,
    shutdown: Option<ShutdownHandle>,
}

/// Cloneable, thread-safe control handle for stopping an active [`Dcp`] client from any thread.
#[derive(Debug, Clone)]
pub struct DcpHandle {
    state: Arc<(Mutex<LifecycleState>, Condvar)>,
}

impl DcpHandle {
    /// Signals the DCP stream to stop immediately by closing the underlying socket.
    pub fn stop(&self) {
        let (lock, cvar) = &*self.state;
        let shutdown = {
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.stop_requested = true;
            guard.shutdown.clone()
        };
        if let Some(handle) = shutdown {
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
}

/// Synchronous Couchbase Database Change Protocol (DCP) client.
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
        self.start_with_listener(&mut callback)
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

        let result = self.start_with_listener(&mut callback);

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

    fn start_with_listener<F>(&self, listener: &mut F) -> Result<()>
    where
        F: FnMut(DcpEvent) -> Result<()>,
    {
        if self.started.swap(true, Ordering::AcqRel) {
            return Err(DcpError::Config("DCP client is already running".to_owned()));
        }

        let _run_guard = RunGuard {
            started: &self.started,
            state: &self.state,
        };

        let (lock, _) = &*self.state;
        {
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.stop_requested {
                return Ok(());
            }
            guard.running = true;
        }

        let mut conn = Connection::connect(&self.config)?;
        let shutdown = conn.shutdown_handle();
        {
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.stop_requested {
                shutdown.shutdown();
                return Ok(());
            }
            guard.shutdown = Some(shutdown);
        }

        conn.authenticate_and_select_bucket(&self.config)?;

        let vbuckets = if let Some(list) = &self.config.vbuckets {
            list.clone()
        } else {
            let count = conn.discover_vbucket_count();
            (0..count).collect()
        };

        let collection_filter = conn.build_collection_filter(&self.config)?;
        conn.open_dcp_connection(&self.config)?;
        log::info!(
            "DCP stream started for bucket {:?} ({} vBuckets)",
            self.config.bucket,
            vbuckets.len()
        );

        conn.stream_vbuckets(&self.config, &vbuckets, &collection_filter, listener)
    }

    /// Stops an active stream immediately and waits for [`Dcp::start`] / [`Dcp::run`] to finish.
    pub fn stop(&self) {
        self.handle().stop_and_wait();
    }

    /// Connects briefly to fetch current failover logs for the specified vBuckets.
    pub fn get_failover_logs(&self, vbuckets: &[u16]) -> Result<HashMap<u16, Vec<FailoverEntry>>> {
        let mut conn = Connection::connect(&self.config)?;
        conn.authenticate_and_select_bucket(&self.config)?;
        // Couchbase requires an open DCP producer connection before DCP_GET_FAILOVER_LOG.
        let mut failover_cfg = self.config.clone();
        failover_cfg.dcp.group.name = format!("{}-failover", self.config.dcp.group.name);
        failover_cfg.dcp.connection_buffer_size = 0;
        failover_cfg.dcp.noop_interval = std::time::Duration::ZERO;
        conn.open_dcp_connection(&failover_cfg)?;

        let mut logs = HashMap::with_capacity(vbuckets.len());
        for &vb in vbuckets {
            logs.insert(vb, conn.get_failover_log(vb)?);
        }
        Ok(logs)
    }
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
            guard.shutdown = None;
        }
        self.started.store(false, Ordering::Release);
        cvar.notify_all();
    }
}

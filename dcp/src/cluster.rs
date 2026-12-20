use crate::config::{Config, StreamOffset};
use crate::connection::ResolvedStreamFilter;
use crate::error::{DcpError, Result};
use crate::event::{CollectionManifest, FailoverEntry, SystemEvent};
use crate::protocol::opcodes::SystemEventType;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};

/// Parsed Couchbase bucket cluster map (`GET_CLUSTER_CONFIG`, `NotMyVBucket`, or
/// `ClustermapChangeNotification`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ClusterConfig {
    #[serde(default)]
    pub rev: i64,
    #[serde(rename = "revEpoch", default)]
    pub rev_epoch: i64,
    #[serde(default)]
    pub name: String,
    #[serde(rename = "collectionsManifestUid", default)]
    pub collections_manifest_uid: Option<String>,
    #[serde(rename = "vBucketServerMap", default)]
    pub vbucket_server_map: Option<VBucketServerMap>,
    #[serde(rename = "nodesExt", default)]
    pub nodes_ext: Vec<NodeExt>,
}

/// Partition-to-node ownership table inside [`ClusterConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct VBucketServerMap {
    #[serde(rename = "serverList", default)]
    pub server_list: Vec<String>,
    #[serde(rename = "vBucketMap", default)]
    pub vbucket_map: Vec<Vec<i32>>,
}

/// Extended per-node service port descriptor (`nodesExt`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct NodeExt {
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(rename = "thisNode", default)]
    pub this_node: bool,
    #[serde(default)]
    pub services: NodeServices,
    #[serde(rename = "alternateAddresses", default)]
    pub alternate_addresses: HashMap<String, AlternateAddress>,
}

/// Service ports advertised for a node in `nodesExt`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct NodeServices {
    #[serde(default)]
    pub kv: Option<u16>,
    #[serde(rename = "kvSSL", default)]
    pub kv_ssl: Option<u16>,
    #[serde(default)]
    pub mgmt: Option<u16>,
    #[serde(rename = "mgmtSSL", default)]
    pub mgmt_ssl: Option<u16>,
}

/// Alternate network address entry (`alternateAddresses.external`, used in Docker/K8s/NAT clusters).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AlternateAddress {
    pub hostname: String,
    #[serde(default)]
    pub ports: NodeServices,
}

impl ClusterConfig {
    /// Parses a Couchbase cluster map JSON payload.
    pub fn from_json_slice(bytes: &[u8]) -> Result<Self> {
        serde_json::from_slice(bytes)
            .map_err(|e| DcpError::Protocol(format!("parse cluster config JSON: {e}")))
    }

    /// Returns `(rev_epoch, rev)` for monotonic revision comparison.
    pub const fn revision(&self) -> (i64, i64) {
        (self.rev_epoch, self.rev)
    }

    /// Returns true if `self` is strictly newer than `other` according to `(rev_epoch, rev)`.
    pub const fn is_newer_than(&self, other: &Self) -> bool {
        self.rev_epoch > other.rev_epoch
            || (self.rev_epoch == other.rev_epoch && self.rev > other.rev)
    }

    /// Returns the number of vBuckets in `vBucketMap` (`0` if absent).
    pub fn num_vbuckets(&self) -> u16 {
        self.vbucket_server_map
            .as_ref()
            .and_then(|m| u16::try_from(m.vbucket_map.len()).ok())
            .unwrap_or(0)
    }

    /// Parses `collectionsManifestUid` (hex string) into a `u64` if present.
    pub fn collections_manifest_uid_u64(&self) -> Option<u64> {
        self.collections_manifest_uid
            .as_deref()
            .and_then(|s| u64::from_str_radix(s, 16).ok())
    }

    /// Resolves the active KV `host:port` owning `vbucket`, or `None` if unassigned (`-1`) or out of range.
    pub fn active_node_for_vbucket(
        &self,
        vbucket: u16,
        use_tls: bool,
        seed_host: &str,
    ) -> Option<String> {
        let map = self.vbucket_server_map.as_ref()?;
        let chain = map.vbucket_map.get(usize::from(vbucket))?;
        let active_idx = *chain.first()?;
        if active_idx < 0 {
            return None;
        }
        let idx = usize::try_from(active_idx).ok()?;
        let seed_hostname = extract_host_part(seed_host);
        let use_external = self.should_use_external_addresses(seed_hostname);

        // Prefer nodesExt when its index aligns with serverList and advertises KV ports.
        let kv_nodes: Vec<&NodeExt> = self
            .nodes_ext
            .iter()
            .filter(|n| n.services.kv.is_some() || n.services.kv_ssl.is_some())
            .collect();
        if let Some(node) = kv_nodes.get(idx) {
            if use_external
                && let Some(ext) = node.alternate_addresses.get("external")
                && let Some(port) = select_kv_port(&ext.ports, use_tls)
            {
                return Some(format_host_port(&ext.hostname, port));
            }
            if let Some(port) = select_kv_port(&node.services, use_tls) {
                let host = node
                    .hostname
                    .as_deref()
                    .filter(|h| !h.is_empty() && *h != "$HOST")
                    .unwrap_or(seed_hostname);
                return Some(format_host_port(host, port));
            }
        }

        // Fallback to serverList ("host:port" or "$HOST:11210").
        if let Some(raw) = map.server_list.get(idx) {
            return Some(normalize_server_entry(raw, seed_hostname));
        }

        // Minimal single-node configs omitting serverList/nodesExt map index 0 to the seed host.
        if idx == 0 && kv_nodes.is_empty() && map.server_list.is_empty() {
            return Some(seed_host.to_owned());
        }

        None
    }

    /// Groups `vbuckets` by their active KV `host:port`.
    ///
    /// Returns `(node_addr -> sorted vbuckets, unassigned_vbuckets)`.
    pub fn group_vbuckets_by_node(
        &self,
        vbuckets: &[u16],
        use_tls: bool,
        seed_host: &str,
    ) -> (BTreeMap<String, Vec<u16>>, Vec<u16>) {
        let mut by_node: BTreeMap<String, Vec<u16>> = BTreeMap::new();
        let mut unassigned = Vec::new();
        for &vb in vbuckets {
            if let Some(addr) = self.active_node_for_vbucket(vb, use_tls, seed_host) {
                by_node.entry(addr).or_default().push(vb);
            } else {
                unassigned.push(vb);
            }
        }
        (by_node, unassigned)
    }

    fn should_use_external_addresses(&self, seed_hostname: &str) -> bool {
        if self.nodes_ext.is_empty() {
            return false;
        }
        let matches_internal = self
            .nodes_ext
            .iter()
            .filter_map(|n| n.hostname.as_deref())
            .any(|h| h.eq_ignore_ascii_case(seed_hostname));
        if matches_internal {
            return false;
        }
        self.nodes_ext.iter().any(|n| {
            n.alternate_addresses
                .get("external")
                .is_some_and(|e| e.hostname.eq_ignore_ascii_case(seed_hostname))
        })
    }
}

fn select_kv_port(services: &NodeServices, use_tls: bool) -> Option<u16> {
    if use_tls {
        services.kv_ssl.or(services.kv)
    } else {
        services.kv
    }
}

fn normalize_server_entry(entry: &str, seed_hostname: &str) -> String {
    if let Some(rest) = entry.strip_prefix("$HOST:") {
        return format_host_port_str(seed_hostname, rest);
    }
    if entry == "$HOST" {
        return format_host_port(seed_hostname, 11210);
    }
    entry.to_owned()
}

pub(crate) fn extract_host_part(addr: &str) -> &str {
    let trimmed = addr.trim();
    if let Some(stripped) = trimmed.strip_prefix('[')
        && let Some(end) = stripped.find(']')
    {
        return &stripped[..end];
    }
    trimmed
        .rsplit_once(':')
        .map_or(trimmed, |(host, _port)| host)
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn format_host_port_str(host: &str, port: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Returns `true` if `pattern` contains wildcard metacharacters (`*` or `?`).
pub fn is_wildcard_pattern(pattern: &str) -> bool {
    pattern.contains('*') || pattern.contains('?')
}

/// Returns `true` if `pattern` consists solely of one or more `*` wildcards (matches everything).
pub fn is_match_all_wildcard(pattern: &str) -> bool {
    !pattern.is_empty() && pattern.bytes().all(|b| b == b'*')
}

/// Matches `text` against a glob-style `pattern` supporting `*` (zero or more characters)
/// and `?` (any single Unicode scalar value).
///
/// Runs iteratively with zero heap allocations.
pub fn wildcard_matches(pattern: &str, text: &str) -> bool {
    let mut p = pattern;
    let mut t = text;
    let mut star_p: Option<&str> = None;
    let mut star_t: Option<&str> = None;

    while let Some(tc) = t.chars().next() {
        match p.chars().next() {
            Some('*') => {
                p = &p[1..];
                star_p = Some(p);
                star_t = Some(t);
            }
            Some('?') => {
                p = &p[1..];
                t = &t[tc.len_utf8()..];
            }
            Some(pc) if pc == tc => {
                p = &p[pc.len_utf8()..];
                t = &t[tc.len_utf8()..];
            }
            _ => {
                if let (Some(sp), Some(st)) = (star_p, star_t) {
                    let next_st = &st[st.chars().next().map_or(0, char::len_utf8)..];
                    star_t = Some(next_st);
                    t = next_st;
                    p = sp;
                } else {
                    return false;
                }
            }
        }
    }

    p.bytes().all(|b| b == b'*')
}

/// Resolved scope/collection metadata entry held inside [`ManifestTracker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionInfo {
    pub scope_id: u32,
    pub scope_name: String,
    pub collection_id: u32,
    pub collection_name: String,
    pub max_ttl: Option<u32>,
}

/// Live in-memory Couchbase Collections Manifest registry updated from
/// `COLLECTIONS_GET_MANIFEST` (`0xba`) and `DCP_SYSTEM_EVENT` (`0x5f`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestTracker {
    manifest_uid: u64,
    manifest: CollectionManifest,
    scopes_by_id: HashMap<u32, String>,
    collections_by_id: HashMap<u32, CollectionInfo>,
}

impl ManifestTracker {
    /// Builds a tracker from a fetched [`CollectionManifest`].
    pub fn from_manifest(manifest: CollectionManifest) -> Self {
        let mut tracker = Self {
            manifest_uid: manifest.uid_u64().unwrap_or(0),
            manifest: CollectionManifest {
                uid: String::new(),
                scopes: Vec::new(),
            },
            scopes_by_id: HashMap::new(),
            collections_by_id: HashMap::new(),
        };
        tracker.update_manifest(manifest);
        tracker
    }

    /// Replaces the tracked manifest if `manifest` has a higher or equal UID.
    ///
    /// Returns `true` if the manifest UID strictly increased.
    pub fn update_manifest(&mut self, manifest: CollectionManifest) -> bool {
        let new_uid = manifest.uid_u64().unwrap_or(0);
        if new_uid < self.manifest_uid && !self.manifest.uid.is_empty() {
            return false;
        }
        let advanced = new_uid > self.manifest_uid || self.manifest.uid.is_empty();
        self.manifest_uid = new_uid;
        self.scopes_by_id.clear();
        self.collections_by_id.clear();

        for scope in &manifest.scopes {
            if let Some(sid) = scope.uid_u32() {
                self.scopes_by_id.insert(sid, scope.name.clone());
                for coll in &scope.collections {
                    if let Some(cid) = coll.uid_u32() {
                        self.collections_by_id.insert(
                            cid,
                            CollectionInfo {
                                scope_id: sid,
                                scope_name: scope.name.clone(),
                                collection_id: cid,
                                collection_name: coll.name.clone(),
                                max_ttl: coll.max_ttl,
                            },
                        );
                    }
                }
            }
        }
        self.manifest = manifest;
        advanced
    }

    /// Returns the highest observed manifest UID.
    pub const fn manifest_uid(&self) -> u64 {
        self.manifest_uid
    }

    /// Returns the last full [`CollectionManifest`].
    pub const fn manifest(&self) -> &CollectionManifest {
        &self.manifest
    }

    /// Looks up collection metadata by numeric collection ID.
    pub fn collection(&self, collection_id: u32) -> Option<&CollectionInfo> {
        self.collections_by_id.get(&collection_id)
    }

    /// Looks up scope name by numeric scope ID.
    pub fn scope_name(&self, scope_id: u32) -> Option<&str> {
        self.scopes_by_id.get(&scope_id).map(String::as_str)
    }

    /// Resolves `(scope_name, collection_name)` to a numeric collection ID.
    pub fn resolve_collection_id(&self, scope_name: &str, collection_name: &str) -> Option<u32> {
        self.collections_by_id
            .values()
            .find(|c| c.scope_name == scope_name && c.collection_name == collection_name)
            .map(|c| c.collection_id)
    }

    /// Resolves `scope_name` to a numeric scope ID.
    pub fn resolve_scope_id(&self, scope_name: &str) -> Option<u32> {
        self.scopes_by_id
            .iter()
            .find(|(_, name)| name.as_str() == scope_name)
            .map(|(&id, _)| id)
    }

    /// Applies a `DCP_SYSTEM_EVENT` (`0x5f`) to the in-memory index.
    ///
    /// Returns `true` if the event reflects a manifest UID newer than currently tracked
    /// (or is a V2 `FlatBuffers` / `ModifyCollection` event that requires fetching the full manifest).
    pub fn apply_system_event(&mut self, event: &SystemEvent) -> bool {
        let Some(meta) = event.metadata else {
            // V2 FlatBuffers or ModifyCollection: signal caller to refresh manifest.
            return matches!(
                event.event_type,
                SystemEventType::CreateCollection
                    | SystemEventType::DropCollection
                    | SystemEventType::CreateScope
                    | SystemEventType::DropScope
                    | SystemEventType::ModifyCollection
            );
        };

        let newer = meta.manifest_uid > self.manifest_uid;
        if meta.manifest_uid >= self.manifest_uid {
            match event.event_type {
                SystemEventType::CreateScope => {
                    if let Some(name) = event.key_str() {
                        self.scopes_by_id.insert(meta.scope_id, name.to_owned());
                    }
                }
                SystemEventType::DropScope => {
                    self.scopes_by_id.remove(&meta.scope_id);
                    self.collections_by_id
                        .retain(|_, info| info.scope_id != meta.scope_id);
                }
                SystemEventType::CreateCollection => {
                    if let (Some(cid), Some(name)) = (meta.collection_id, event.key_str()) {
                        let scope_name = self
                            .scopes_by_id
                            .get(&meta.scope_id)
                            .cloned()
                            .unwrap_or_default();
                        self.collections_by_id.insert(
                            cid,
                            CollectionInfo {
                                scope_id: meta.scope_id,
                                scope_name,
                                collection_id: cid,
                                collection_name: name.to_owned(),
                                max_ttl: meta.max_ttl,
                            },
                        );
                    }
                }
                SystemEventType::DropCollection => {
                    if let Some(cid) = meta.collection_id {
                        self.collections_by_id.remove(&cid);
                    }
                }
                SystemEventType::ModifyCollection | SystemEventType::Unknown(_) => {}
            }
        }
        newer
    }

    /// Resolves `config`'s scope/collection filter (including `*` and `?` wildcards) against
    /// the current manifest.
    ///
    /// - Wildcard scope patterns automatically exclude Couchbase's internal `_system` scope unless
    ///   `"_system"` is specified explicitly without wildcards.
    /// - Exact scope + `"*"` collection (or a wildcard scope matching a single scope with `"*"`
    ///   collections) optimizes to [`ResolvedStreamFilter::Scope`], which lets Couchbase Server
    ///   automatically stream future collections added to that scope.
    /// - Returns `None` if a configured scope/collection does not currently exist in the manifest
    ///   (or if a wildcard pattern matches zero scopes/collections).
    pub fn resolve_filter(&self, config: &Config) -> Option<ResolvedStreamFilter> {
        if !config.scope_only && config.collection_names.is_empty() {
            return Some(ResolvedStreamFilter::All);
        }

        let scope_is_wildcard = is_wildcard_pattern(&config.scope_name);
        let scope_match_all = is_match_all_wildcard(&config.scope_name);
        let coll_match_all = config.scope_only
            || config
                .collection_names
                .iter()
                .any(|c| is_match_all_wildcard(c));

        if scope_match_all && coll_match_all {
            return Some(ResolvedStreamFilter::All);
        }

        if !scope_is_wildcard && coll_match_all {
            let sid = self.resolve_scope_id(&config.scope_name)?;
            return Some(ResolvedStreamFilter::Scope(format!("{sid:x}")));
        }

        if !scope_is_wildcard
            && !config
                .collection_names
                .iter()
                .any(|c| is_wildcard_pattern(c))
        {
            let mut cids = Vec::with_capacity(config.collection_names.len());
            for coll in &config.collection_names {
                cids.push(self.resolve_collection_id(&config.scope_name, coll)?);
            }
            cids.sort_unstable();
            cids.dedup();
            return Some(ResolvedStreamFilter::Collections(
                cids.into_iter().map(|cid| format!("{cid:x}")).collect(),
            ));
        }

        let matching_scopes: Vec<u32> = self
            .scopes_by_id
            .iter()
            .filter(|(_, name)| {
                if scope_is_wildcard && name.as_str() == "_system" {
                    return false;
                }
                wildcard_matches(&config.scope_name, name)
            })
            .map(|(&sid, _)| sid)
            .collect();

        if matching_scopes.is_empty() {
            return None;
        }

        if coll_match_all && matching_scopes.len() == 1 {
            return Some(ResolvedStreamFilter::Scope(format!(
                "{:x}",
                matching_scopes[0]
            )));
        }

        let mut matched_cids: Vec<u32> = self
            .collections_by_id
            .values()
            .filter(|info| {
                matching_scopes.contains(&info.scope_id)
                    && (coll_match_all
                        || config
                            .collection_names
                            .iter()
                            .any(|pat| wildcard_matches(pat, &info.collection_name)))
            })
            .map(|info| info.collection_id)
            .collect();

        if matched_cids.is_empty() {
            return None;
        }

        matched_cids.sort_unstable();
        matched_cids.dedup();
        Some(ResolvedStreamFilter::Collections(
            matched_cids
                .into_iter()
                .map(|cid| format!("{cid:x}"))
                .collect(),
        ))
    }
}

/// Per-vBucket streaming progress used to seamlessly resume streams across rebalance, failover,
/// rollback, or collection manifest changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VBucketCheckpoint {
    pub offset: StreamOffset,
    pub completed: bool,
}

impl VBucketCheckpoint {
    pub const fn new(offset: StreamOffset) -> Self {
        Self {
            offset,
            completed: false,
        }
    }

    /// Updates `vb_uuid` from the latest entry of a failover log returned by `DCP_STREAM_REQUEST`.
    pub fn record_failover_log(&mut self, log: &[FailoverEntry]) {
        if let Some(latest) = log.first() {
            self.offset.vb_uuid = latest.vb_uuid;
        }
    }

    /// Updates snapshot bounds when a `DCP_SNAPSHOT_MARKER` arrives.
    pub fn record_snapshot(&mut self, start_seqno: u64, end_seqno: u64) {
        self.offset.snap_start_seqno = start_seqno;
        self.offset.snap_end_seqno = end_seqno;
    }

    /// Advances `start_seqno` after a seqno-bearing event has been delivered.
    pub fn record_seqno(&mut self, seqno: u64) {
        if seqno > self.offset.start_seqno {
            self.offset.start_seqno = seqno;
        }
        // Clear FROM_LATEST once we have observed a concrete seqno so resumes do not skip items.
        if self
            .offset
            .flags
            .contains(crate::protocol::opcodes::StreamFlags::FROM_LATEST)
        {
            self.offset.flags = crate::protocol::opcodes::StreamFlags(
                self.offset.flags.bits()
                    & !crate::protocol::opcodes::StreamFlags::FROM_LATEST.bits(),
            );
        }
    }

    /// Produces a valid `StreamOffset` satisfying `snap_start_seqno <= start_seqno <= snap_end_seqno`
    /// for resuming this vBucket after rebalance, failover, or manifest reopen.
    pub fn resume_offset(&self) -> StreamOffset {
        let mut out = self.offset;
        if out.start_seqno == 0 {
            out.snap_start_seqno = 0;
            out.snap_end_seqno = 0;
        } else if out.snap_start_seqno > out.start_seqno || out.snap_end_seqno < out.start_seqno {
            out.snap_start_seqno = out.start_seqno;
            out.snap_end_seqno = out.start_seqno;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::SystemEventMetadata;

    #[test]
    fn parses_multi_node_cluster_config_and_routes_vbuckets() {
        let raw = br#"{
            "rev": 42,
            "revEpoch": 2,
            "name": "shop",
            "collectionsManifestUid": "1f",
            "vBucketServerMap": {
                "serverList": ["10.0.0.1:11210", "10.0.0.2:11210"],
                "vBucketMap": [[0, 1], [1, 0], [0, -1], [-1, -1]]
            },
            "nodesExt": [
                {"hostname": "10.0.0.1", "services": {"kv": 11210, "kvSSL": 11207}},
                {"hostname": "10.0.0.2", "services": {"kv": 11210, "kvSSL": 11207}}
            ]
        }"#;
        let cfg = ClusterConfig::from_json_slice(raw).unwrap();
        assert_eq!(cfg.revision(), (2, 42));
        assert_eq!(cfg.num_vbuckets(), 4);
        assert_eq!(cfg.collections_manifest_uid_u64(), Some(0x1f));

        let (plain, unassigned) =
            cfg.group_vbuckets_by_node(&[0, 1, 2, 3], false, "10.0.0.1:11210");
        assert_eq!(plain["10.0.0.1:11210"], vec![0, 2]);
        assert_eq!(plain["10.0.0.2:11210"], vec![1]);
        assert_eq!(unassigned, vec![3]);

        let (tls, _) = cfg.group_vbuckets_by_node(&[0, 1], true, "10.0.0.1:11207");
        assert_eq!(tls["10.0.0.1:11207"], vec![0]);
        assert_eq!(tls["10.0.0.2:11207"], vec![1]);
    }

    #[test]
    fn substitutes_dollar_host_and_external_alternate_addresses() {
        let single = br#"{
            "rev": 5,
            "name": "dcp-test",
            "vBucketServerMap": {
                "serverList": ["$HOST:11210"],
                "vBucketMap": [[0], [0]]
            },
            "nodesExt": [{"services": {"kv": 11210}, "thisNode": true}]
        }"#;
        let cfg = ClusterConfig::from_json_slice(single).unwrap();
        assert_eq!(
            cfg.active_node_for_vbucket(0, false, "127.0.0.1:11210")
                .as_deref(),
            Some("127.0.0.1:11210")
        );

        let nat = br#"{
            "rev": 9,
            "name": "nat-bucket",
            "vBucketServerMap": {
                "serverList": ["cb-0.internal:11210"],
                "vBucketMap": [[0]]
            },
            "nodesExt": [{
                "hostname": "cb-0.internal",
                "services": {"kv": 11210, "kvSSL": 11207},
                "alternateAddresses": {
                    "external": {
                        "hostname": "public.example.com",
                        "ports": {"kv": 31210, "kvSSL": 31207}
                    }
                }
            }]
        }"#;
        let nat_cfg = ClusterConfig::from_json_slice(nat).unwrap();
        assert_eq!(
            nat_cfg
                .active_node_for_vbucket(0, false, "public.example.com:31210")
                .as_deref(),
            Some("public.example.com:31210")
        );
        assert_eq!(
            nat_cfg
                .active_node_for_vbucket(0, true, "public.example.com:31207")
                .as_deref(),
            Some("public.example.com:31207")
        );
    }

    #[test]
    fn manifest_tracker_updates_and_detects_recreated_collection() {
        let initial: CollectionManifest = serde_json::from_str(
            r#"{
                "uid": "1",
                "scopes": [{
                    "name": "inventory",
                    "uid": "8",
                    "collections": [{"name": "orders", "uid": "1a"}]
                }]
            }"#,
        )
        .unwrap();
        let mut tracker = ManifestTracker::from_manifest(initial);
        assert_eq!(tracker.manifest_uid(), 1);
        assert_eq!(
            tracker.resolve_collection_id("inventory", "orders"),
            Some(0x1a)
        );

        let drop_ev = SystemEvent {
            vbucket: 0,
            stream_id: None,
            by_seqno: 10,
            event_type: SystemEventType::DropCollection,
            version: 0,
            key: Vec::new(),
            value: Vec::new(),
            metadata: Some(SystemEventMetadata {
                manifest_uid: 2,
                scope_id: 8,
                collection_id: Some(0x1a),
                max_ttl: None,
            }),
        };
        assert!(tracker.apply_system_event(&drop_ev));
        assert_eq!(tracker.resolve_collection_id("inventory", "orders"), None);

        let recreated: CollectionManifest = serde_json::from_str(
            r#"{
                "uid": "3",
                "scopes": [{
                    "name": "inventory",
                    "uid": "8",
                    "collections": [{"name": "orders", "uid": "1b"}]
                }]
            }"#,
        )
        .unwrap();
        assert!(tracker.update_manifest(recreated));
        let cfg = Config::builder(["localhost:11210"], "u", "p", "b")
            .scope("inventory")
            .collections(["orders"])
            .build()
            .unwrap();
        assert_eq!(
            tracker.resolve_filter(&cfg),
            Some(ResolvedStreamFilter::Collections(vec!["1b".to_owned()]))
        );
    }

    #[test]
    fn wildcard_matcher_handles_stars_question_marks_and_utf8() {
        assert!(is_wildcard_pattern("prod_*"));
        assert!(is_wildcard_pattern("item_?"));
        assert!(!is_wildcard_pattern("_default"));
        assert!(is_match_all_wildcard("*"));
        assert!(is_match_all_wildcard("**"));
        assert!(!is_match_all_wildcard("*a"));
        assert!(!is_match_all_wildcard("?"));
        assert!(!is_match_all_wildcard(""));

        assert!(wildcard_matches("*", ""));
        assert!(wildcard_matches("*", "anything"));
        assert!(wildcard_matches("**", "anything"));
        assert!(wildcard_matches("orders_*", "orders_"));
        assert!(wildcard_matches("orders_*", "orders_eu_2026"));
        assert!(!wildcard_matches("orders_*", "orders"));
        assert!(wildcard_matches("*_prod", "app_prod"));
        assert!(!wildcard_matches("*_prod", "app_prod_2"));
        assert!(wildcard_matches("a*b*c", "axbybzc"));
        assert!(!wildcard_matches("a*b*c", "axbybz"));
        assert!(wildcard_matches("order_?", "order_1"));
        assert!(!wildcard_matches("order_?", "order_"));
        assert!(!wildcard_matches("order_?", "order_12"));
        assert!(wildcard_matches("caf?", "café"));
        assert!(wildcard_matches("", ""));
        assert!(!wildcard_matches("", "a"));
        assert!(!wildcard_matches("?", ""));
        assert!(!wildcard_matches("a*a*a*a*a*a*b", "aaaaaaaaaaaaaaaaaaaa"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn manifest_tracker_resolves_wildcard_scope_and_collection_filters() {
        let manifest: CollectionManifest = serde_json::from_str(
            r#"{
                "uid": "a",
                "scopes": [
                    {
                        "name": "_default",
                        "uid": "0",
                        "collections": [{"name": "_default", "uid": "0"}]
                    },
                    {
                        "name": "_system",
                        "uid": "1",
                        "collections": [{"name": "_eventing", "uid": "2"}]
                    },
                    {
                        "name": "tenant_a",
                        "uid": "8",
                        "collections": [
                            {"name": "orders_us", "uid": "10"},
                            {"name": "orders_eu", "uid": "11"},
                            {"name": "audit_1", "uid": "12"}
                        ]
                    },
                    {
                        "name": "tenant_b",
                        "uid": "9",
                        "collections": [
                            {"name": "orders_ap", "uid": "20"},
                            {"name": "metrics", "uid": "21"}
                        ]
                    },
                    {
                        "name": "empty_scope",
                        "uid": "a",
                        "collections": []
                    }
                ]
            }"#,
        )
        .unwrap();
        let tracker = ManifestTracker::from_manifest(manifest);

        let all_wc = Config::builder(["localhost:11210"], "u", "p", "b")
            .scope("*")
            .collections(["*"])
            .build()
            .unwrap();
        assert_eq!(
            tracker.resolve_filter(&all_wc),
            Some(ResolvedStreamFilter::All)
        );

        let scope_all_wc = Config::builder(["localhost:11210"], "u", "p", "b")
            .filter_by_scope("*")
            .build()
            .unwrap();
        assert_eq!(
            tracker.resolve_filter(&scope_all_wc),
            Some(ResolvedStreamFilter::All)
        );

        // Exact scope + "*" optimizes to native Scope filter.
        let exact_scope_star = Config::builder(["localhost:11210"], "u", "p", "b")
            .scope("tenant_a")
            .collections(["*"])
            .build()
            .unwrap();
        assert_eq!(
            tracker.resolve_filter(&exact_scope_star),
            Some(ResolvedStreamFilter::Scope("8".to_owned()))
        );

        // Wildcard matching a single (even empty) scope with "*" collections uses Scope filter.
        let single_empty_scope = Config::builder(["localhost:11210"], "u", "p", "b")
            .filter_by_scope("empty_*")
            .build()
            .unwrap();
        assert_eq!(
            tracker.resolve_filter(&single_empty_scope),
            Some(ResolvedStreamFilter::Scope("a".to_owned()))
        );

        // Wildcard matching multiple scopes resolves all their collections sorted ascending.
        let multi_scope = Config::builder(["localhost:11210"], "u", "p", "b")
            .filter_by_scope("tenant_*")
            .build()
            .unwrap();
        assert_eq!(
            tracker.resolve_filter(&multi_scope),
            Some(ResolvedStreamFilter::Collections(vec![
                "10".to_owned(),
                "11".to_owned(),
                "12".to_owned(),
                "20".to_owned(),
                "21".to_owned(),
            ]))
        );

        // Exact scope + multiple wildcard collection patterns (sorted & deduplicated).
        let exact_scope_glob = Config::builder(["localhost:11210"], "u", "p", "b")
            .scope("tenant_a")
            .collections(["audit_?", "orders_*", "orders_us"])
            .build()
            .unwrap();
        assert_eq!(
            tracker.resolve_filter(&exact_scope_glob),
            Some(ResolvedStreamFilter::Collections(vec![
                "10".to_owned(),
                "11".to_owned(),
                "12".to_owned(),
            ]))
        );

        // Wildcard scope + wildcard collection across multiple scopes.
        let cross_scope_glob = Config::builder(["localhost:11210"], "u", "p", "b")
            .scope("*")
            .collections(["orders_*"])
            .build()
            .unwrap();
        assert_eq!(
            tracker.resolve_filter(&cross_scope_glob),
            Some(ResolvedStreamFilter::Collections(vec![
                "10".to_owned(),
                "11".to_owned(),
                "20".to_owned(),
            ]))
        );

        // Wildcard scope excludes internal _system scope, while explicit "_system" still works.
        let underscore_wc = Config::builder(["localhost:11210"], "u", "p", "b")
            .scope("*")
            .collections(["_*"])
            .build()
            .unwrap();
        assert_eq!(
            tracker.resolve_filter(&underscore_wc),
            Some(ResolvedStreamFilter::Collections(vec!["0".to_owned()]))
        );

        let explicit_system = Config::builder(["localhost:11210"], "u", "p", "b")
            .scope("_system")
            .collections(["*"])
            .build()
            .unwrap();
        assert_eq!(
            tracker.resolve_filter(&explicit_system),
            Some(ResolvedStreamFilter::Scope("1".to_owned()))
        );

        // Unmatched wildcards return None.
        let no_scope = Config::builder(["localhost:11210"], "u", "p", "b")
            .filter_by_scope("missing_*")
            .build()
            .unwrap();
        assert_eq!(tracker.resolve_filter(&no_scope), None);

        let no_coll = Config::builder(["localhost:11210"], "u", "p", "b")
            .scope("tenant_*")
            .collections(["nope_*"])
            .build()
            .unwrap();
        assert_eq!(tracker.resolve_filter(&no_coll), None);
    }
}

//! Bounded, host-local storage for opt-in policy decision events.
//!
//! Decision records deliberately contain no packet tuple, address, port, DNS
//! name, or payload fields. This store is independent from controller and
//! lifecycle audit databases.
#[cfg(target_os = "linux")]
pub mod collector;
#[cfg(target_os = "linux")]
pub use collector::DecisionCollector;
#[cfg(target_os = "linux")]
mod lifecycle;
#[cfg(target_os = "linux")]
pub use lifecycle::{AsyncDecisionCollector, CollectorStatus};
pub mod nflog;
#[cfg(target_os = "linux")]
mod shared_rate_limit;
#[cfg(target_os = "linux")]
pub use shared_rate_limit::SharedRateLimit;

use rusqlite::{Connection, OptionalExtension, params, types::Type};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

pub const DEFAULT_MAX_EVENTS: u64 = 100_000;
pub const DEFAULT_RETENTION_SECONDS: i64 = 90 * 24 * 60 * 60;
pub const MAX_PAGE_SIZE: usize = 1_000;
pub const DEFAULT_RATE_LIMIT_STATE_FILE: &str = "/run/vnet/decision-audit-rate-limit";
const MAX_TEXT: usize = 256;

#[derive(Clone, Debug)]
pub struct CollectorConfig {
    pub group: u16,
    pub host_id: String,
    pub network_id: String,
    /// Exact policy generation installed in the router when collection starts.
    pub applied_revision: u64,
    /// Fingerprint read back from that installed policy generation.
    pub enforcement_fingerprint: String,
    pub queue_capacity: usize,
    /// Maximum persisted events per second for this network. Excess records are suppressed.
    pub rate_per_second: u32,
    /// Initial token bucket allowance and maximum accumulated allowance.
    pub burst: u32,
    /// Aggregate persisted-event limit shared by all local collectors/processes.
    pub host_rate_per_second: u32,
    /// Initial token bucket allowance and maximum accumulated host allowance.
    pub host_burst: u32,
    /// Root-owned runtime state used to coordinate host-wide rate limits.
    pub rate_limit_state_file: PathBuf,
}

impl Default for CollectorConfig {
    fn default() -> Self {
        Self {
            group: 16,
            host_id: "local".into(),
            network_id: String::new(),
            applied_revision: 1,
            enforcement_fingerprint: "0".repeat(64),
            queue_capacity: 4096,
            rate_per_second: 100,
            burst: 200,
            host_rate_per_second: 100,
            host_burst: 200,
            rate_limit_state_file: PathBuf::from(DEFAULT_RATE_LIMIT_STATE_FILE),
        }
    }
}

#[derive(Debug, Error)]
pub enum DecisionStoreError {
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
    #[error("invalid policy decision event: {0}")]
    InvalidEvent(&'static str),
    #[error("invalid decision store limits")]
    InvalidLimits,
    #[error("decision database path is unsafe: {0}")]
    UnsafePath(String),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Direction {
    Ingress,
    Egress,
    Forward,
}
impl Direction {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Ingress => "ingress",
            Self::Egress => "egress",
            Self::Forward => "forward",
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Other,
}
impl Protocol {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
            Self::Icmpv6 => "icmpv6",
            Self::Other => "other",
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Verdict {
    Allow,
    Deny,
}
impl Verdict {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DecisionReason {
    Policy,
    DefaultDeny,
    AntiSpoof,
    ReplyDenied,
}
impl DecisionReason {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Policy => "policy",
            Self::DefaultDeny => "default_deny",
            Self::AntiSpoof => "anti_spoof",
            Self::ReplyDenied => "reply_denied",
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Attribution {
    Known,
    Unknown,
}
impl Attribution {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Known => "known",
            Self::Unknown => "unknown",
        }
    }
}

/// A versioned opaque policy identifier. IDs are 128-bit lowercase hex strings.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PolicyId(String);
impl PolicyId {
    pub fn new(value: impl Into<String>) -> Result<Self, DecisionStoreError> {
        let value = value.into();
        if value.len() != 32
            || !value
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(DecisionStoreError::InvalidEvent(
                "policy id must be 32 lowercase hexadecimal characters",
            ));
        }
        Ok(Self(value))
    }
    /// Derive a stable opaque identifier from a network-scoped policy key.
    /// Neither input is retained in the ID or event record.
    pub fn derive(network_id: &str, policy_key: &str) -> Result<Self, DecisionStoreError> {
        if network_id.is_empty()
            || policy_key.is_empty()
            || network_id.len() > MAX_TEXT
            || policy_key.len() > MAX_TEXT
        {
            return Err(DecisionStoreError::InvalidEvent(
                "invalid policy identity input",
            ));
        }
        let mut hash = Sha256::new();
        hash.update(b"vnet-policy-id-v1\0");
        hash.update((network_id.len() as u32).to_be_bytes());
        hash.update(network_id.as_bytes());
        hash.update((policy_key.len() as u32).to_be_bytes());
        hash.update(policy_key.as_bytes());
        let digest = hash.finalize();
        let mut id = String::with_capacity(32);
        for byte in &digest[..16] {
            use std::fmt::Write;
            let _ = write!(&mut id, "{byte:02x}");
        }
        Self::new(id)
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Privacy-limited metadata for a single first-flow decision.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PolicyDecisionEvent {
    pub schema_version: u8,
    /// Unix epoch microseconds.
    pub timestamp_micros: i64,
    pub host_id: String,
    pub network_id: String,
    /// Present only when address-to-endpoint attribution is current and unambiguous.
    pub endpoint_id: Option<String>,
    pub direction: Direction,
    pub protocol: Protocol,
    pub verdict: Verdict,
    pub reason: DecisionReason,
    pub policy_id: PolicyId,
    pub applied_revision: Option<u64>,
    /// SHA-256 hex fingerprint of the locally installed enforcement generation.
    pub enforcement_fingerprint: Option<String>,
    pub attribution: Attribution,
}
impl PolicyDecisionEvent {
    pub fn validate(&self) -> Result<(), DecisionStoreError> {
        if self.schema_version != 1 {
            return Err(DecisionStoreError::InvalidEvent(
                "unsupported schema version",
            ));
        }
        if self.timestamp_micros < 0 {
            return Err(DecisionStoreError::InvalidEvent("negative timestamp"));
        }
        for text in [self.host_id.as_str(), self.network_id.as_str()]
            .into_iter()
            .chain(self.endpoint_id.as_deref())
        {
            if text.is_empty() || text.len() > MAX_TEXT || text.chars().any(char::is_control) {
                return Err(DecisionStoreError::InvalidEvent("invalid identity field"));
            }
        }
        if (self.attribution == Attribution::Unknown) != self.endpoint_id.is_none() {
            return Err(DecisionStoreError::InvalidEvent(
                "endpoint id must be present exactly when attribution is known",
            ));
        }
        if self.endpoint_id.as_ref().is_some_and(|id| {
            id.len() != 32
                || !id
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        }) {
            return Err(DecisionStoreError::InvalidEvent(
                "endpoint id must be 32 lowercase hexadecimal characters",
            ));
        }
        if self.applied_revision.is_some_and(|revision| revision == 0) {
            return Err(DecisionStoreError::InvalidEvent(
                "revision must be positive",
            ));
        }
        if self
            .applied_revision
            .is_some_and(|revision| revision > i64::MAX as u64)
        {
            return Err(DecisionStoreError::InvalidEvent(
                "revision exceeds SQLite integer range",
            ));
        }
        if let Some(fingerprint) = &self.enforcement_fingerprint
            && (fingerprint.len() != 64
                || !fingerprint
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
        {
            return Err(DecisionStoreError::InvalidEvent(
                "invalid enforcement fingerprint",
            ));
        }
        if self.applied_revision.is_some() != self.enforcement_fingerprint.is_some() {
            return Err(DecisionStoreError::InvalidEvent(
                "applied revision and fingerprint must be present together",
            ));
        }
        if self.endpoint_id.is_some() {
            let valid_decision = match self.reason {
                DecisionReason::AntiSpoof => {
                    self.direction == Direction::Ingress
                        && self.verdict == Verdict::Deny
                        && self.policy_id.as_str() == "00000000000000000000000000000000"
                }
                DecisionReason::Policy | DecisionReason::ReplyDenied => {
                    self.direction == Direction::Forward
                        && self.policy_id.as_str() != "00000000000000000000000000000000"
                        && (self.reason != DecisionReason::ReplyDenied
                            || self.verdict == Verdict::Deny)
                }
                DecisionReason::DefaultDeny => false,
            };
            if !valid_decision || self.applied_revision.is_none() {
                return Err(DecisionStoreError::InvalidEvent(
                    "endpoint attribution requires a supported decision and verified applied context",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Retention {
    pub max_events: u64,
    pub max_age_seconds: i64,
}
impl Default for Retention {
    fn default() -> Self {
        Self {
            max_events: DEFAULT_MAX_EVENTS,
            max_age_seconds: DEFAULT_RETENTION_SECONDS,
        }
    }
}
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CollectorHealth {
    pub received: u64,
    pub retained: u64,
    pub suppressed: u64,
    pub dropped: u64,
}

#[derive(Clone)]
pub struct DecisionStore {
    conn: Arc<Mutex<Connection>>,
    retention: Retention,
}
impl DecisionStore {
    pub fn open(path: impl AsRef<Path>, retention: Retention) -> Result<Self, DecisionStoreError> {
        if retention.max_events == 0
            || retention.max_events > i64::MAX as u64
            || retention.max_age_seconds <= 0
        {
            return Err(DecisionStoreError::InvalidLimits);
        }
        let path = path.as_ref();
        secure_database_path(path)?;
        let conn = Connection::open(path)?;
        Self::initialize(conn, retention)
    }
    pub fn open_in_memory(retention: Retention) -> Result<Self, DecisionStoreError> {
        if retention.max_events == 0
            || retention.max_events > i64::MAX as u64
            || retention.max_age_seconds <= 0
        {
            return Err(DecisionStoreError::InvalidLimits);
        }
        Self::initialize(Connection::open_in_memory()?, retention)
    }
    fn initialize(conn: Connection, retention: Retention) -> Result<Self, DecisionStoreError> {
        conn.busy_timeout(std::time::Duration::from_secs(2))?;
        conn.execute_batch("PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS decision_store_metadata(
              singleton INTEGER PRIMARY KEY CHECK(singleton=1),
              source_store_id TEXT NOT NULL CHECK(length(source_store_id)=32 AND source_store_id NOT GLOB '*[^0-9a-f]*'));
            INSERT INTO decision_store_metadata(singleton,source_store_id)
              VALUES(1,lower(hex(randomblob(16)))) ON CONFLICT(singleton) DO NOTHING;
            CREATE TABLE IF NOT EXISTS decision_events(
              id INTEGER PRIMARY KEY AUTOINCREMENT, schema_version INTEGER NOT NULL CHECK(schema_version=1), timestamp_micros INTEGER NOT NULL,
              host_id TEXT NOT NULL, network_id TEXT NOT NULL, endpoint_id TEXT,
              direction TEXT NOT NULL, protocol TEXT NOT NULL, verdict TEXT NOT NULL, reason TEXT NOT NULL,
              policy_id TEXT NOT NULL, applied_revision INTEGER, enforcement_fingerprint TEXT, attribution TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS decision_events_time ON decision_events(timestamp_micros DESC,id DESC);
            CREATE TABLE IF NOT EXISTS decision_export_cursors(
              export_key TEXT PRIMARY KEY, last_event_id INTEGER NOT NULL CHECK(last_event_id >= 0));
            CREATE TABLE IF NOT EXISTS collector_health(singleton INTEGER PRIMARY KEY CHECK(singleton=1), received INTEGER NOT NULL, suppressed INTEGER NOT NULL, dropped INTEGER NOT NULL);
            INSERT OR IGNORE INTO collector_health VALUES(1,0,0,0);")?;
        trim(&conn, retention, now_micros())?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            retention,
        })
    }
    /// Persistent identity of this decision database, independent of local row IDs.
    /// Reopening or copying a database preserves the identity; a new store gets
    /// a fresh 128-bit lowercase hexadecimal identifier.
    pub fn source_store_id(&self) -> Result<String, DecisionStoreError> {
        let conn = self.conn.lock().expect("decision store mutex poisoned");
        Ok(conn.query_row(
            "SELECT source_store_id FROM decision_store_metadata WHERE singleton=1",
            [],
            |row| row.get(0),
        )?)
    }

    pub fn record(&self, event: &PolicyDecisionEvent) -> Result<i64, DecisionStoreError> {
        event.validate()?;
        let conn = self.conn.lock().expect("decision store mutex poisoned");
        let tx = conn.unchecked_transaction()?;
        tx.execute("INSERT INTO decision_events(schema_version,timestamp_micros,host_id,network_id,endpoint_id,direction,protocol,verdict,reason,policy_id,applied_revision,enforcement_fingerprint,attribution) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)", params![event.schema_version,event.timestamp_micros,event.host_id,event.network_id,event.endpoint_id,event.direction.as_str(),event.protocol.as_str(),event.verdict.as_str(),event.reason.as_str(),event.policy_id.as_str(),event.applied_revision.map(|v| v as i64),event.enforcement_fingerprint,event.attribution.as_str()])?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "UPDATE collector_health SET received=received+1 WHERE singleton=1",
            [],
        )?;
        trim(&tx, self.retention, now_micros())?;
        tx.commit()?;
        Ok(id)
    }
    pub fn page(
        &self,
        before_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<StoredDecision>, DecisionStoreError> {
        if limit == 0 || limit > MAX_PAGE_SIZE {
            return Err(DecisionStoreError::InvalidLimits);
        }
        let conn = self.conn.lock().expect("decision store mutex poisoned");
        let mut statement = conn.prepare("SELECT id,schema_version,timestamp_micros,host_id,network_id,endpoint_id,direction,protocol,verdict,reason,policy_id,applied_revision,enforcement_fingerprint,attribution FROM decision_events WHERE (?1 IS NULL OR id<?1) ORDER BY id DESC LIMIT ?2")?;
        let rows = statement.query_map(params![before_id, limit as i64], |row| {
            Ok(StoredDecision {
                id: row.get(0)?,
                schema_version: row.get(1)?,
                timestamp_micros: row.get(2)?,
                host_id: row.get(3)?,
                network_id: row.get(4)?,
                endpoint_id: row.get(5)?,
                direction: parse_direction(row.get(6)?, 6)?,
                protocol: parse_protocol(row.get(7)?, 7)?,
                verdict: parse_verdict(row.get(8)?, 8)?,
                reason: parse_reason(row.get(9)?, 9)?,
                policy_id: PolicyId(row.get(10)?),
                applied_revision: row.get::<_, Option<i64>>(11)?.map(|v| v as u64),
                enforcement_fingerprint: row.get(12)?,
                attribution: parse_attribution(row.get(13)?, 13)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }
    /// Return the next ascending page for an exporter without changing local
    /// retention or exposing packet tuple data.
    pub fn page_after(
        &self,
        after_id: i64,
        limit: usize,
    ) -> Result<Vec<StoredDecision>, DecisionStoreError> {
        if after_id < 0 || limit == 0 || limit > MAX_PAGE_SIZE {
            return Err(DecisionStoreError::InvalidLimits);
        }
        let conn = self.conn.lock().expect("decision store mutex poisoned");
        let mut statement = conn.prepare("SELECT id,schema_version,timestamp_micros,host_id,network_id,endpoint_id,direction,protocol,verdict,reason,policy_id,applied_revision,enforcement_fingerprint,attribution FROM decision_events WHERE id>?1 ORDER BY id ASC LIMIT ?2")?;
        let rows = statement.query_map(params![after_id, limit as i64], |row| {
            Ok(StoredDecision {
                id: row.get(0)?,
                schema_version: row.get(1)?,
                timestamp_micros: row.get(2)?,
                host_id: row.get(3)?,
                network_id: row.get(4)?,
                endpoint_id: row.get(5)?,
                direction: parse_direction(row.get(6)?, 6)?,
                protocol: parse_protocol(row.get(7)?, 7)?,
                verdict: parse_verdict(row.get(8)?, 8)?,
                reason: parse_reason(row.get(9)?, 9)?,
                policy_id: PolicyId(row.get(10)?),
                applied_revision: row.get::<_, Option<i64>>(11)?.map(|v| v as u64),
                enforcement_fingerprint: row.get(12)?,
                attribution: parse_attribution(row.get(13)?, 13)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }
    /// Return an export page restricted to one locally configured host/network.
    /// This prevents a shared host-local store from exporting another node's
    /// or network's events under the caller's mTLS identity.
    pub fn page_after_scope(
        &self,
        after_id: i64,
        host_id: &str,
        network_id: &str,
        limit: usize,
    ) -> Result<Vec<StoredDecision>, DecisionStoreError> {
        if after_id < 0
            || host_id.is_empty()
            || network_id.is_empty()
            || limit == 0
            || limit > MAX_PAGE_SIZE
        {
            return Err(DecisionStoreError::InvalidLimits);
        }
        let conn = self.conn.lock().expect("decision store mutex poisoned");
        let mut statement = conn.prepare("SELECT id,schema_version,timestamp_micros,host_id,network_id,endpoint_id,direction,protocol,verdict,reason,policy_id,applied_revision,enforcement_fingerprint,attribution FROM decision_events WHERE id>?1 AND host_id=?2 AND network_id=?3 ORDER BY id ASC LIMIT ?4")?;
        let rows = statement.query_map(
            params![after_id, host_id, network_id, limit as i64],
            |row| {
                Ok(StoredDecision {
                    id: row.get(0)?,
                    schema_version: row.get(1)?,
                    timestamp_micros: row.get(2)?,
                    host_id: row.get(3)?,
                    network_id: row.get(4)?,
                    endpoint_id: row.get(5)?,
                    direction: parse_direction(row.get(6)?, 6)?,
                    protocol: parse_protocol(row.get(7)?, 7)?,
                    verdict: parse_verdict(row.get(8)?, 8)?,
                    reason: parse_reason(row.get(9)?, 9)?,
                    policy_id: PolicyId(row.get(10)?),
                    applied_revision: row.get::<_, Option<i64>>(11)?.map(|v| v as u64),
                    enforcement_fingerprint: row.get(12)?,
                    attribution: parse_attribution(row.get(13)?, 13)?,
                })
            },
        )?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }
    /// Return the last locally acknowledged event ID for one export stream.
    pub fn export_cursor(&self, export_key: &str) -> Result<i64, DecisionStoreError> {
        validate_export_key(export_key)?;
        let conn = self.conn.lock().expect("decision store mutex poisoned");
        Ok(conn
            .query_row(
                "SELECT last_event_id FROM decision_export_cursors WHERE export_key=?1",
                [export_key],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(0))
    }
    /// Advance a stream cursor only after its remote batch is acknowledged.
    /// The SQL update is monotonic so concurrent export attempts cannot rewind it.
    pub fn advance_export_cursor(
        &self,
        export_key: &str,
        event_id: i64,
    ) -> Result<(), DecisionStoreError> {
        validate_export_key(export_key)?;
        if event_id <= 0 {
            return Err(DecisionStoreError::InvalidEvent(
                "export cursor must be positive",
            ));
        }
        self.conn
            .lock()
            .expect("decision store mutex poisoned")
            .execute(
                "INSERT INTO decision_export_cursors(export_key,last_event_id) VALUES(?1,?2) ON CONFLICT(export_key) DO UPDATE SET last_event_id=MAX(last_event_id,excluded.last_event_id)",
                params![export_key, event_id],
            )?;
        Ok(())
    }
    pub fn note_suppressed(&self, count: u64) -> Result<(), DecisionStoreError> {
        self.add_health("suppressed", count)
    }
    pub fn note_dropped(&self, count: u64) -> Result<(), DecisionStoreError> {
        self.add_health("dropped", count)
    }
    fn add_health(&self, column: &str, count: u64) -> Result<(), DecisionStoreError> {
        let sql = match column {
            "suppressed" => {
                "UPDATE collector_health SET suppressed=suppressed+?1 WHERE singleton=1"
            }
            _ => "UPDATE collector_health SET dropped=dropped+?1 WHERE singleton=1",
        };
        self.conn
            .lock()
            .expect("decision store mutex poisoned")
            .execute(sql, [i64::try_from(count).unwrap_or(i64::MAX)])?;
        Ok(())
    }
    pub fn health(&self) -> Result<CollectorHealth, DecisionStoreError> {
        let conn = self.conn.lock().expect("decision store mutex poisoned");
        let (received, suppressed, dropped): (i64, i64, i64) = conn.query_row(
            "SELECT received,suppressed,dropped FROM collector_health WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let retained: i64 =
            conn.query_row("SELECT COUNT(*) FROM decision_events", [], |r| r.get(0))?;
        Ok(CollectorHealth {
            received: received as u64,
            retained: retained as u64,
            suppressed: suppressed as u64,
            dropped: dropped as u64,
        })
    }
}

fn validate_export_key(export_key: &str) -> Result<(), DecisionStoreError> {
    if export_key.len() != 64
        || !export_key
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(DecisionStoreError::InvalidEvent(
            "export stream key must be 64 lowercase hexadecimal characters",
        ));
    }
    Ok(())
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StoredDecision {
    pub id: i64,
    pub schema_version: u8,
    pub timestamp_micros: i64,
    pub host_id: String,
    pub network_id: String,
    pub endpoint_id: Option<String>,
    pub direction: Direction,
    pub protocol: Protocol,
    pub verdict: Verdict,
    pub reason: DecisionReason,
    pub policy_id: PolicyId,
    pub applied_revision: Option<u64>,
    pub enforcement_fingerprint: Option<String>,
    pub attribution: Attribution,
}
fn bad_enum(index: usize, value: String) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        index,
        Type::Text,
        Box::new(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown enum value {value:?}"),
        )),
    )
}
fn parse_direction(s: String, i: usize) -> rusqlite::Result<Direction> {
    match s.as_str() {
        "ingress" => Ok(Direction::Ingress),
        "egress" => Ok(Direction::Egress),
        "forward" => Ok(Direction::Forward),
        _ => Err(bad_enum(i, s)),
    }
}
fn parse_protocol(s: String, i: usize) -> rusqlite::Result<Protocol> {
    match s.as_str() {
        "tcp" => Ok(Protocol::Tcp),
        "udp" => Ok(Protocol::Udp),
        "icmp" => Ok(Protocol::Icmp),
        "icmpv6" => Ok(Protocol::Icmpv6),
        "other" => Ok(Protocol::Other),
        _ => Err(bad_enum(i, s)),
    }
}
fn parse_verdict(s: String, i: usize) -> rusqlite::Result<Verdict> {
    match s.as_str() {
        "allow" => Ok(Verdict::Allow),
        "deny" => Ok(Verdict::Deny),
        _ => Err(bad_enum(i, s)),
    }
}
fn parse_reason(s: String, i: usize) -> rusqlite::Result<DecisionReason> {
    match s.as_str() {
        "policy" => Ok(DecisionReason::Policy),
        "default_deny" => Ok(DecisionReason::DefaultDeny),
        "anti_spoof" => Ok(DecisionReason::AntiSpoof),
        "reply_denied" => Ok(DecisionReason::ReplyDenied),
        _ => Err(bad_enum(i, s)),
    }
}
fn parse_attribution(s: String, i: usize) -> rusqlite::Result<Attribution> {
    match s.as_str() {
        "known" => Ok(Attribution::Known),
        "unknown" => Ok(Attribution::Unknown),
        _ => Err(bad_enum(i, s)),
    }
}

fn now_micros() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros()
        .min(i64::MAX as u128) as i64
}
fn trim(conn: &Connection, retention: Retention, now: i64) -> Result<(), rusqlite::Error> {
    let cutoff = now.saturating_sub(retention.max_age_seconds.saturating_mul(1_000_000));
    conn.execute(
        "DELETE FROM decision_events WHERE timestamp_micros<?1",
        [cutoff],
    )?;
    conn.execute("DELETE FROM decision_events WHERE id NOT IN (SELECT id FROM decision_events ORDER BY id DESC LIMIT ?1)", [retention.max_events as i64])?;
    Ok(())
}

fn secure_database_path(path: &Path) -> Result<(), DecisionStoreError> {
    if path.as_os_str().is_empty() {
        return Err(DecisionStoreError::UnsafePath("empty path".into()));
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = PathBuf::from(format!("{}{}", path.to_string_lossy(), suffix));
        match fs::symlink_metadata(&sidecar) {
            Ok(meta) if suffix == "-journal" => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(DecisionStoreError::UnsafePath(format!(
                        "rollback journal must be a regular non-symlink file: {}",
                        sidecar.display()
                    )));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let euid = unsafe { libc::geteuid() };
                    if meta.uid() != euid || meta.mode() & 0o777 != 0o600 {
                        return Err(DecisionStoreError::UnsafePath(format!(
                            "rollback journal must be owned by the service user with mode 0600: {}",
                            sidecar.display()
                        )));
                    }
                }
                #[cfg(not(unix))]
                return Err(DecisionStoreError::UnsafePath(format!(
                    "unexpected sidecar {}",
                    sidecar.display()
                )));
            }
            Ok(_) => {
                return Err(DecisionStoreError::UnsafePath(format!(
                    "unexpected sidecar {}",
                    sidecar.display()
                )));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(DecisionStoreError::UnsafePath(error.to_string())),
        }
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(DecisionStoreError::UnsafePath(
                    "database must be a regular non-symlink file".into(),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let euid = unsafe { libc::geteuid() };
                if meta.uid() != euid || meta.mode() & 0o777 != 0o600 {
                    return Err(DecisionStoreError::UnsafePath(
                        "database must be owned by the service user with mode 0600".into(),
                    ));
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options
                .open(path)
                .map_err(|e| DecisionStoreError::UnsafePath(e.to_string()))?;
        }
        Err(error) => return Err(DecisionStoreError::UnsafePath(error.to_string())),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn event(ts: i64) -> PolicyDecisionEvent {
        PolicyDecisionEvent {
            schema_version: 1,
            timestamp_micros: ts,
            host_id: "host-a".into(),
            network_id: "net-a".into(),
            endpoint_id: Some("0123456789abcdef0123456789abcdef".into()),
            direction: Direction::Forward,
            protocol: Protocol::Tcp,
            verdict: Verdict::Allow,
            reason: DecisionReason::Policy,
            policy_id: PolicyId::new("0123456789abcdef0123456789abcdef").unwrap(),
            applied_revision: Some(4),
            enforcement_fingerprint: Some("a".repeat(64)),
            attribution: Attribution::Known,
        }
    }
    #[test]
    fn source_store_id_is_stable_across_reopen() {
        let path = std::env::temp_dir().join(format!(
            "vnet-decision-source-{}-{}.db",
            std::process::id(),
            now_micros()
        ));
        let store = DecisionStore::open(&path, Retention::default()).unwrap();
        let source_id = store.source_store_id().unwrap();
        assert_eq!(source_id.len(), 32);
        assert!(
            source_id
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        );
        drop(store);

        let reopened = DecisionStore::open(&path, Retention::default()).unwrap();
        assert_eq!(reopened.source_store_id().unwrap(), source_id);
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn distinct_stores_have_distinct_source_store_ids() {
        let first = DecisionStore::open_in_memory(Retention::default()).unwrap();
        let second = DecisionStore::open_in_memory(Retention::default()).unwrap();
        assert_ne!(
            first.source_store_id().unwrap(),
            second.source_store_id().unwrap()
        );
        assert_eq!(
            first.clone().source_store_id().unwrap(),
            first.source_store_id().unwrap()
        );
    }

    #[test]
    fn legacy_store_gets_source_id_without_changing_events_or_cursors() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE decision_events(
              id INTEGER PRIMARY KEY AUTOINCREMENT, schema_version INTEGER NOT NULL,
              timestamp_micros INTEGER NOT NULL, host_id TEXT NOT NULL,
              network_id TEXT NOT NULL, endpoint_id TEXT, direction TEXT NOT NULL,
              protocol TEXT NOT NULL, verdict TEXT NOT NULL, reason TEXT NOT NULL,
              policy_id TEXT NOT NULL, applied_revision INTEGER,
              enforcement_fingerprint TEXT, attribution TEXT NOT NULL);
             CREATE TABLE decision_export_cursors(
              export_key TEXT PRIMARY KEY, last_event_id INTEGER NOT NULL);
             CREATE TABLE collector_health(singleton INTEGER PRIMARY KEY,
              received INTEGER NOT NULL, suppressed INTEGER NOT NULL, dropped INTEGER NOT NULL);
             INSERT INTO collector_health VALUES(1,1,2,3);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO decision_events VALUES(42,1,?1,'host-a','net-a',NULL,
             'forward','tcp','deny','policy','0123456789abcdef0123456789abcdef',
             NULL,NULL,'unknown')",
            [now_micros()],
        )
        .unwrap();
        let key = "a".repeat(64);
        conn.execute("INSERT INTO decision_export_cursors VALUES(?1,42)", [&key])
            .unwrap();

        let store = DecisionStore::initialize(conn, Retention::default()).unwrap();
        let source_id = store.source_store_id().unwrap();
        assert_eq!(source_id.len(), 32);
        assert_eq!(store.page(None, 10).unwrap()[0].id, 42);
        assert_eq!(store.export_cursor(&key).unwrap(), 42);
        assert_eq!(store.health().unwrap().received, 1);
        assert_eq!(store.health().unwrap().suppressed, 2);
        assert_eq!(store.health().unwrap().dropped, 3);
        assert!(store.record(&event(now_micros())).unwrap() > 42);
        assert_eq!(store.source_store_id().unwrap(), source_id);
    }

    #[test]
    fn persists_pages_and_tracks_collector_health() {
        let dir = std::env::temp_dir().join(format!("vnet-decision-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&dir);
        let s = DecisionStore::open(
            &dir,
            Retention {
                max_events: 10,
                max_age_seconds: 3600,
            },
        )
        .unwrap();
        let id = s.record(&event(now_micros())).unwrap();
        let export_key = "b".repeat(64);
        assert_eq!(s.export_cursor(&export_key).unwrap(), 0);
        s.advance_export_cursor(&export_key, id).unwrap();
        s.note_suppressed(3).unwrap();
        s.note_dropped(2).unwrap();
        drop(s);
        let s = DecisionStore::open(&dir, Retention::default()).unwrap();
        let page = s.page(None, 10).unwrap();
        assert_eq!(page[0].id, id);
        assert!(s.page_after(0, 10).unwrap().iter().any(|row| row.id == id));
        assert!(s.page_after(id, 10).unwrap().is_empty());
        assert_eq!(s.export_cursor(&export_key).unwrap(), id);
        s.advance_export_cursor(&export_key, id.saturating_add(1))
            .unwrap();
        s.advance_export_cursor(&export_key, id).unwrap();
        assert_eq!(s.export_cursor(&export_key).unwrap(), id.saturating_add(1));
        assert_eq!(
            page[0].policy_id.as_str(),
            "0123456789abcdef0123456789abcdef"
        );
        assert_eq!(
            s.health().unwrap(),
            CollectorHealth {
                received: 1,
                retained: 1,
                suppressed: 3,
                dropped: 2
            }
        );
        let _ = std::fs::remove_file(dir);
    }

    #[cfg(unix)]
    #[test]
    fn disk_store_recovers_a_hot_rollback_journal_after_writer_crash() {
        let path = std::env::temp_dir().join(format!(
            "vnet-decision-crash-{}-{}.db",
            std::process::id(),
            now_micros()
        ));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-journal", path.display()));
        drop(DecisionStore::open(&path, Retention::default()).unwrap());

        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::decision_store_crash_child",
                "--nocapture",
            ])
            .env("VNET_DECISION_AUDIT_CRASH_DB", &path)
            .status()
            .unwrap();
        assert!(child.success(), "crash fixture exited with {child}");
        assert!(PathBuf::from(format!("{}-journal", path.display())).exists());

        let recovered = DecisionStore::open(&path, Retention::default()).unwrap();
        assert_eq!(recovered.health().unwrap().received, 0);
        drop(recovered);
        let _ = std::fs::remove_file(format!("{}-journal", path.display()));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn decision_store_crash_child() {
        let Ok(path) = std::env::var("VNET_DECISION_AUDIT_CRASH_DB") else {
            return;
        };
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "BEGIN EXCLUSIVE;
             UPDATE collector_health SET received=received+1 WHERE singleton=1;",
        )
        .unwrap();
        // Model SIGKILL: SQLite cannot roll back the open transaction itself.
        std::process::exit(0);
    }

    #[test]
    fn export_cursor_is_validated_monotonic_and_paged_oldest_first() {
        let s = DecisionStore::open_in_memory(Retention::default()).unwrap();
        let first = s.record(&event(now_micros())).unwrap();
        let mut other_scope = event(now_micros());
        other_scope.host_id = "host-b".into();
        other_scope.network_id = "net-b".into();
        let other_id = s.record(&other_scope).unwrap();
        let second = s.record(&event(now_micros())).unwrap();
        let key = "a".repeat(64);
        assert!(s.export_cursor("bad").is_err());
        assert!(s.advance_export_cursor(&key, 0).is_err());
        let page = s.page_after(0, 10).unwrap();
        assert_eq!(
            page.iter().map(|row| row.id).collect::<Vec<_>>(),
            [first, other_id, second]
        );
        let scoped = s.page_after_scope(0, "host-a", "net-a", 10).unwrap();
        assert_eq!(
            scoped.iter().map(|row| row.id).collect::<Vec<_>>(),
            [first, second]
        );
        s.advance_export_cursor(&key, second).unwrap();
        s.advance_export_cursor(&key, first).unwrap();
        assert_eq!(s.export_cursor(&key).unwrap(), second);
    }
    #[test]
    fn trims_by_count_and_age() {
        let s = DecisionStore::open_in_memory(Retention {
            max_events: 2,
            max_age_seconds: 10,
        })
        .unwrap();
        let base = now_micros();
        for offset in [-20_000_000, -5_000_000, -1_000_000, 0] {
            s.record(&event(base + offset)).unwrap();
        }
        let p = s.page(None, 10).unwrap();
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].timestamp_micros, base);
        assert_eq!(p[1].timestamp_micros, base - 1_000_000);
        assert_eq!(s.health().unwrap().received, 4);
    }
    #[test]
    fn rejects_ambiguous_and_nonopaque_identity() {
        let s = DecisionStore::open_in_memory(Retention::default()).unwrap();
        let mut e = event(1);
        e.attribution = Attribution::Unknown;
        assert!(s.record(&e).is_err());
        let mut e = event(1);
        e.endpoint_id = Some("10.247.1.2".into());
        assert!(s.record(&e).is_err());
        let mut e = event(1);
        e.endpoint_id = Some("ABCDEF0123456789abcdef0123456789".into());
        assert!(s.record(&e).is_err());
        assert!(PolicyId::new("policy:web").is_err());
        assert!(s.page(None, MAX_PAGE_SIZE + 1).is_err());
    }
    #[test]
    fn serialized_event_has_no_packet_tuple_fields() {
        let value = serde_json::to_value(event(1)).unwrap();
        for forbidden in [
            "source_ip",
            "destination_ip",
            "source_port",
            "destination_port",
            "dns_name",
            "payload",
            "tuple",
        ] {
            assert!(value.get(forbidden).is_none());
        }
    }

    #[test]
    fn attributed_events_reject_semantic_and_applied_context_mismatches() {
        let valid = event(1);
        valid.validate().unwrap();
        for (reason, direction, verdict, policy) in [
            (
                DecisionReason::DefaultDeny,
                Direction::Forward,
                Verdict::Deny,
                "00000000000000000000000000000000",
            ),
            (
                DecisionReason::Policy,
                Direction::Ingress,
                Verdict::Allow,
                "0123456789abcdef0123456789abcdef",
            ),
            (
                DecisionReason::Policy,
                Direction::Forward,
                Verdict::Allow,
                "00000000000000000000000000000000",
            ),
            (
                DecisionReason::ReplyDenied,
                Direction::Forward,
                Verdict::Allow,
                "0123456789abcdef0123456789abcdef",
            ),
            (
                DecisionReason::AntiSpoof,
                Direction::Forward,
                Verdict::Deny,
                "00000000000000000000000000000000",
            ),
            (
                DecisionReason::AntiSpoof,
                Direction::Ingress,
                Verdict::Deny,
                "0123456789abcdef0123456789abcdef",
            ),
        ] {
            let mut invalid = valid.clone();
            invalid.reason = reason;
            invalid.direction = direction;
            invalid.verdict = verdict;
            invalid.policy_id = PolicyId::new(policy).unwrap();
            assert!(invalid.validate().is_err());
        }
        let mut unknown_context = valid;
        unknown_context.applied_revision = None;
        unknown_context.enforcement_fingerprint = None;
        assert!(unknown_context.validate().is_err());
    }
    #[test]
    fn policy_ids_are_stable_and_network_scoped() {
        let a = PolicyId::derive("network-a", "https").unwrap();
        assert_eq!(a, PolicyId::derive("network-a", "https").unwrap());
        assert_ne!(a, PolicyId::derive("network-b", "https").unwrap());
        assert_eq!(a.as_str().len(), 32);
    }
    #[test]
    fn unknown_stored_enums_fail_closed() {
        let s = DecisionStore::open_in_memory(Retention::default()).unwrap();
        s.record(&event(now_micros())).unwrap();
        s.conn
            .lock()
            .unwrap()
            .execute("UPDATE decision_events SET verdict='maybe'", [])
            .unwrap();
        assert!(s.page(None, 10).is_err());
    }
    #[cfg(unix)]
    #[test]
    fn disk_store_uses_private_mode_and_rejects_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = std::env::temp_dir().join(format!("vnet-decision-secure-{}", std::process::id()));
        let _ = std::fs::remove_file(&dir);
        let store = DecisionStore::open(&dir, Retention::default()).unwrap();
        drop(store);
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let alias = dir.with_extension("alias");
        let _ = std::fs::remove_file(&alias);
        symlink(&dir, &alias).unwrap();
        assert!(DecisionStore::open(&alias, Retention::default()).is_err());
        let _ = std::fs::remove_file(alias);
        let journal = PathBuf::from(format!("{}-journal", dir.display()));
        symlink(&dir, &journal).unwrap();
        assert!(DecisionStore::open(&dir, Retention::default()).is_err());
        let _ = std::fs::remove_file(journal);
        let _ = std::fs::remove_file(dir);
    }
}

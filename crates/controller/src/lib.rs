//! Durable desired-state store and transactional endpoint address allocation.

use ipnet::IpNet;
use rand::{RngCore, rngs::OsRng};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use std::{
    net::IpAddr,
    path::Path,
    str::FromStr,
    sync::{Arc, Mutex},
    time::Instant,
};
use thiserror::Error;
use vnet_core::{ApplyResult, Endpoint, EndpointAttachment, NetworkConfig, validate_config};

pub const MAX_CONTROLLER_DATABASE_BYTES: u64 = 1_073_741_824;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("secure random operation ID generation failed: {0}")]
    Random(#[from] rand::Error),
    #[error(transparent)]
    Sql(rusqlite::Error),
    #[error(
        "controller database storage exhausted (possible causes include the configured main database limit of {limit_bytes} bytes or exhausted filesystem capacity)"
    )]
    StorageExhausted { limit_bytes: u64 },
    #[error(
        "controller database size of {current_bytes} bytes exceeds the configured limit of {limit_bytes} bytes"
    )]
    DatabaseLimitExceeded {
        current_bytes: u64,
        limit_bytes: u64,
    },
    #[error(transparent)]
    Validation(#[from] vnet_core::ValidationError),
    #[error("network `{0}` was not found")]
    NotFound(String),
    #[error("network `{0}` is pending dataplane deletion")]
    DeletionPending(String),
    #[error("network `{0}` has endpoints that the requested configuration would invalidate")]
    NetworkInUse(String),
    #[error("subnet `{subnet}` was not found in network `{network}`")]
    SubnetNotFound { network: String, subnet: String },
    #[error("network `{0}` has no free IPv4 transit slots")]
    TransitSlotsExhausted(String),
    #[error("network `{network}` has reached the endpoint limit of {limit}")]
    EndpointLimitExceeded { network: String, limit: usize },
    #[error("controller has reached the active or pending-removal network limit of {limit}")]
    NetworkLimitExceeded { limit: usize },
    #[error("network has reached the remote agent assignment limit of {limit}")]
    AgentAssignmentLimitExceeded { limit: usize },
    #[error("subnet `{0}` has no free addresses")]
    Exhausted(String),
    #[error("endpoint `{0}` is pending dataplane deletion")]
    EndpointDeletionPending(String),
    #[error("endpoint assignment contains duplicate IDs")]
    InvalidEndpointAssignment,
    #[error("endpoint `{endpoint}` is already assigned to node `{node}`")]
    EndpointAssigned { endpoint: String, node: String },
    #[error("VM endpoint `{endpoint}` cannot be assigned to a remote node")]
    VmEndpointAssignmentUnsupported { endpoint: String },
    #[error("endpoint `{0}` already exists")]
    EndpointExists(String),
    #[error("Docker endpoint `{endpoint}` in network `{network}` was not found")]
    DockerEndpointNotFound { network: String, endpoint: String },
    #[error(
        "Docker endpoint mapping `{endpoint}` in network `{network}` conflicts with another vNET endpoint"
    )]
    DockerEndpointMappingConflict { network: String, endpoint: String },
    #[error("invalid Docker {0} ID")]
    InvalidDockerId(&'static str),
    #[error("invalid Docker endpoint MAC address")]
    InvalidDockerMac,
    #[error("invalid VM endpoint MAC address")]
    InvalidVmMac,
    #[error("invalid libvirt domain UUID")]
    InvalidVmDomainUuid,
    #[error("VM endpoint MAC `{mac}` conflicts in network `{network}` or domain `{domain_uuid}`")]
    VmEndpointIdentityConflict {
        network: String,
        domain_uuid: String,
        mac: String,
    },
    #[error("address `{address}` is unavailable for a VM endpoint on subnet `{subnet}`")]
    VmEndpointAddressUnavailable { address: IpAddr, subnet: String },
    #[error("Docker IPAM request is invalid: {0}")]
    DockerIpam(String),
    #[error("Docker IPAM pool `{0}` still has address leases")]
    DockerPoolInUse(String),
    #[error("endpoint `{name}` was not found in network `{network}`")]
    EndpointNotFound { network: String, name: String },
    #[error("network peering cannot connect a network to itself")]
    SelfPeering,
    #[error("network prefixes overlap and cannot be peered")]
    PeerPrefixOverlap,
    #[error(
        "peering policy in network `{network}` references missing subnet `{subnet}` in peer network `{peer}`"
    )]
    PeerSubnetNotFound {
        network: String,
        peer: String,
        subnet: String,
    },
    #[error(
        "peering policy in network `{network}` references missing endpoint `{endpoint}` in peer network `{peer}`"
    )]
    PeerEndpointNotFound {
        network: String,
        peer: String,
        endpoint: String,
    },
    #[error(
        "peering policy in network `{network}` references endpoint `{endpoint}` in the wrong peer subnet `{subnet}`"
    )]
    PeerEndpointSubnetMismatch {
        network: String,
        endpoint: String,
        subnet: String,
    },
    #[error("network peering between `{network}` and `{peer}` was not found")]
    PeeringNotFound { network: String, peer: String },
    #[error("a revision precondition is required for network `{0}`")]
    PreconditionRequired(String),
    #[error("network `{network}` is at revision {current}, not requested revision {expected}")]
    RevisionMismatch {
        network: String,
        expected: i64,
        current: i64,
    },
    #[error(
        "authority publication for {node}/{network} has generation {current}, not expected generation {expected}"
    )]
    AuthorityGenerationMismatch {
        node: String,
        network: String,
        expected: i64,
        current: i64,
    },
    #[error("invalid stored data: {0}")]
    Stored(String),
    #[error("decision event identity was reused with a different payload")]
    DecisionEventConflict,
}

impl From<rusqlite::Error> for StoreError {
    fn from(error: rusqlite::Error) -> Self {
        if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) {
            Self::StorageExhausted {
                limit_bytes: MAX_CONTROLLER_DATABASE_BYTES,
            }
        } else {
            Self::Sql(error)
        }
    }
}

#[derive(Clone)]
pub struct Store(Arc<Mutex<Connection>>);

struct VmEndpointIdentity {
    domain_uuid: String,
    mac: String,
    requested_address: Option<IpAddr>,
}

/// Maximum active or pending-cleanup endpoint records in one network.
pub const MAX_ENDPOINTS_PER_NETWORK: usize = 1024;
/// Maximum active or pending-removal network records stored by one controller.
pub const MAX_NETWORKS: usize = 1024;
/// Maximum active or pending-cleanup remote agent assignments per network.
pub const MAX_AGENT_ASSIGNMENTS_PER_NETWORK: usize = 1024;

/// Exact workload and endpoint incarnations needed for helper restart recovery.
/// The record survives endpoint deletion until the helper clears the invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunSession {
    pub invocation_id: String,
    pub endpoint: Endpoint,
    pub process: Option<RunProcess>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunProcess {
    pub child_pid: i64,
    pub child_start_time: u64,
    pub boot_id: String,
}

const CREATE_RUN_SESSIONS: &str = "CREATE TABLE IF NOT EXISTS run_sessions(
    invocation_id TEXT NOT NULL PRIMARY KEY, endpoint_id TEXT NOT NULL, endpoint TEXT,
    child_pid INTEGER, child_start_time BLOB, boot_id TEXT,
    CHECK ((child_pid IS NULL AND child_start_time IS NULL AND boot_id IS NULL)
        OR (child_pid IS NOT NULL AND typeof(child_start_time)='blob' AND length(child_start_time)=8 AND boot_id IS NOT NULL)))";

#[derive(Clone, Debug)]
pub struct PresentState {
    pub name: String,
    pub revision: i64,
    pub config: NetworkConfig,
    pub endpoints: Vec<Endpoint>,
    pub removed_endpoints: Vec<Endpoint>,
}

#[derive(Clone, Debug)]
pub struct RemovedState {
    pub name: String,
    pub revision: i64,
    pub endpoints: Vec<Endpoint>,
}

#[derive(Clone, Debug)]
pub enum DesiredState {
    Present(Box<PresentState>),
    Removed(RemovedState),
}

impl DesiredState {
    pub fn name(&self) -> &str {
        match self {
            Self::Present(state) => &state.name,
            Self::Removed(state) => &state.name,
        }
    }

    pub fn revision(&self) -> i64 {
        match self {
            Self::Present(state) => state.revision,
            Self::Removed(state) => state.revision,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciliationStatus {
    pub network: String,
    pub desired_revision: i64,
    pub observed_revision: i64,
    pub applied_revision: Option<i64>,
    pub status: String,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OperationTarget {
    pub kind: String,
    pub network: String,
    pub revision: i64,
    pub node: Option<String>,
    pub authority_generation: Option<i64>,
    pub authority_revision: Option<i64>,
    pub observed_revision: Option<i64>,
    pub applied_revision: Option<i64>,
    pub status: String,
    pub error: Option<String>,
    pub updated_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Operation {
    pub id: String,
    pub network: String,
    pub revision: i64,
    pub kind: String,
    pub status: String,
    pub created_at: String,
    pub completed_at: Option<String>,
    pub targets: Vec<OperationTarget>,
}

pub const MAX_RETAINED_OPERATIONS: i64 = 10_000;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkPeering {
    pub network: String,
    pub peer: String,
    pub approved_by_network: bool,
    pub approved_by_peer: bool,
    pub active: bool,
}

/// Immutable, node-scoped policy and membership view published by the controller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthoritySnapshot {
    pub controller: String,
    pub node: String,
    pub network: String,
    pub revision: i64,
    /// Canonically serialized JSON. The payload schema is validated by the API layer.
    pub payload: String,
    pub digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityAssignment {
    pub node: String,
    pub network: String,
    pub revision: Option<i64>,
    pub dirty: bool,
    pub generation: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DockerPool {
    pub pool_id: String,
    pub network: String,
    pub subnet: String,
    pub family: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DockerAddressLease {
    pub pool_id: String,
    pub network: String,
    pub subnet: String,
    pub address: IpAddr,
    pub endpoint_mac: String,
    pub endpoint_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseGrantRecord {
    pub grant_id: i64,
    pub challenge: String,
    pub snapshot: AuthoritySnapshot,
    pub duration_seconds: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentStatusReport {
    pub controller: String,
    pub node: String,
    pub network: String,
    pub grant_id: i64,
    pub report_sequence: i64,
    pub observed_revision: i64,
    pub applied_revision: Option<i64>,
    pub status: String,
    pub received_at: i64,
}

/// Agent-authenticated policy decision event received for bounded remote retention.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportedDecisionEvent {
    pub node: String,
    pub network: String,
    pub source_store_id: String,
    pub source_event_id: i64,
    pub timestamp_micros: i64,
    pub event_json: String,
    pub received_at: i64,
}

pub const MAX_EXPORTED_DECISION_EVENTS: usize = 100;
pub const MAX_RETAINED_EXPORTED_DECISION_EVENTS: i64 = 100_000;

#[derive(Debug)]
pub struct NodeAuthorityStatus {
    pub desired_revision: Option<i64>,
    pub publication_pending: bool,
    /// The last observation and its original grant deadline (Unix seconds).
    pub last_report: Option<(AgentStatusReport, i64)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditSource {
    Http,
    Cli,
    Helper,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum LocalAuditOperation {
    #[serde(rename = "network.apply")]
    NetworkApply,
    #[serde(rename = "network.delete")]
    NetworkDelete,
    #[serde(rename = "endpoint.create")]
    EndpointCreate,
    #[serde(rename = "endpoint.delete")]
    EndpointDelete,
    #[serde(rename = "endpoint.cleanup")]
    EndpointCleanup,
    #[serde(rename = "network.reconcile")]
    NetworkReconcile,
    #[serde(rename = "overlay.reconcile")]
    OverlayReconcile,
    #[serde(rename = "overlay.automatic_reconcile")]
    OverlayAutomaticReconcile,
    #[serde(rename = "identity.endpoint.set")]
    IdentityEndpointSet,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LocalAuditOutcome {
    Accepted,
    Rejected,
    Applied,
    Failed,
}

/// Bounded administrative metadata only; never include argv, environment, or secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalAuditEvent {
    pub occurred_at: i64,
    pub request_id: String,
    pub actor_uid: u32,
    pub operation: LocalAuditOperation,
    /// A validated network name or network/endpoint pair.
    pub target: String,
}

/// A bounded, durable record of an HTTP or local administrator operation.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub id: i64,
    pub occurred_at: i64,
    pub completed_at: Option<i64>,
    pub request_id: String,
    pub actor_fingerprint: Option<String>,
    pub method: Option<String>,
    pub target: String,
    pub response_status: Option<u16>,
    pub source: AuditSource,
    pub actor_uid: Option<u32>,
    pub operation: Option<LocalAuditOperation>,
    pub revision: Option<i64>,
    pub outcome: Option<LocalAuditOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_operation: Option<IdentityAuditOperation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_network: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityAuditOperation {
    EnrollmentIssue,
    EnrollmentConsume,
    MembershipEndpointSet,
    MembershipKeyRotate,
    MembershipRevoke,
    AgentCredentialProvision,
    AgentCredentialReplace,
    AgentCredentialRevoke,
    AgentEndpointAssignmentsSet,
}

impl serde::Serialize for IdentityAuditOperation {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str((*self).as_str())
    }
}

impl IdentityAuditOperation {
    fn as_str(self) -> &'static str {
        match self {
            Self::EnrollmentIssue => "enrollment.issue",
            Self::EnrollmentConsume => "enrollment.consume",
            Self::MembershipEndpointSet => "membership.endpoint.set",
            Self::MembershipKeyRotate => "membership.key.rotate",
            Self::MembershipRevoke => "membership.revoke",
            Self::AgentCredentialProvision => "agent_credential.provision",
            Self::AgentCredentialReplace => "agent_credential.replace",
            Self::AgentCredentialRevoke => "agent_credential.revoke",
            Self::AgentEndpointAssignmentsSet => "agent_endpoint.assignments.set",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityAuditContext {
    pub operation: IdentityAuditOperation,
    pub network: Option<String>,
    pub identity: Option<String>,
}

const MAX_AUDIT_EVENTS: i64 = 10_000;

const CREATE_AUDIT_EVENTS: &str = "CREATE TABLE audit_events(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at INTEGER NOT NULL,
    completed_at INTEGER,
    request_id TEXT NOT NULL,
    actor_fingerprint TEXT,
    method TEXT,
    target TEXT NOT NULL,
    response_status INTEGER,
    source TEXT NOT NULL DEFAULT 'http' CHECK(source IN ('http','cli','helper')),
    actor_uid INTEGER CHECK(actor_uid BETWEEN 0 AND 4294967295),
    operation TEXT CHECK(operation IN ('network.apply','network.delete','endpoint.create','endpoint.delete','endpoint.cleanup','network.reconcile','overlay.reconcile','overlay.automatic_reconcile','identity.endpoint.set')),
    revision INTEGER CHECK(revision >= 0),
    outcome TEXT CHECK(outcome IN ('accepted','rejected','applied','failed')),
    identity_operation TEXT CHECK(identity_operation IN ('enrollment.issue','enrollment.consume','membership.endpoint.set','membership.key.rotate','membership.revoke','agent_credential.provision','agent_credential.replace','agent_credential.revoke','agent_endpoint.assignments.set')),
    identity_network TEXT,
    identity TEXT,
    CHECK((source='http' AND actor_fingerprint IS NOT NULL AND method IS NOT NULL
        AND actor_uid IS NULL AND operation IS NULL AND revision IS NULL AND outcome IS NULL)
        OR (source IN ('cli','helper') AND actor_uid IS NOT NULL AND operation IS NOT NULL
        AND actor_fingerprint IS NULL AND method IS NULL AND response_status IS NULL
        AND ((completed_at IS NULL AND outcome IS NULL AND revision IS NULL)
            OR (completed_at IS NOT NULL AND outcome IS NOT NULL))))
)";

fn migrate_audit_events(tx: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
    let exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_events')",
        [],
        |row| row.get(0),
    )?;
    if !exists {
        tx.execute_batch(CREATE_AUDIT_EVENTS)?;
        return Ok(());
    }
    let migrated: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('audit_events') WHERE name='source')",
        [],
        |row| row.get(0),
    )?;
    if migrated {
        for (column, declaration) in [
            ("identity_operation", "TEXT"),
            ("identity_network", "TEXT"),
            ("identity", "TEXT"),
        ] {
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('audit_events') WHERE name=?1)",
                [column],
                |row| row.get(0),
            )?;
            if !exists {
                tx.execute_batch(&format!(
                    "ALTER TABLE audit_events ADD COLUMN {column} {declaration}"
                ))?;
            }
        }
        let schema: String = tx.query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='audit_events'",
            [],
            |row| row.get(0),
        )?;
        if !schema.contains("identity.endpoint.set")
            || !schema.contains("overlay.automatic_reconcile")
        {
            let sequence: Option<i64> = tx
                .query_row(
                    "SELECT seq FROM sqlite_sequence WHERE name='audit_events'",
                    [],
                    |row| row.get(0),
                )
                .optional()?;
            tx.execute_batch("ALTER TABLE audit_events RENAME TO previous_audit_events")?;
            tx.execute_batch(CREATE_AUDIT_EVENTS)?;
            tx.execute_batch("INSERT INTO audit_events(id,occurred_at,completed_at,request_id,actor_fingerprint,method,target,response_status,source,actor_uid,operation,revision,outcome,identity_operation,identity_network,identity)
                SELECT id,occurred_at,completed_at,request_id,actor_fingerprint,method,target,response_status,source,actor_uid,operation,revision,outcome,identity_operation,identity_network,identity FROM previous_audit_events;
                DROP TABLE previous_audit_events;")?;
            if let Some(sequence) = sequence
                && tx.execute(
                    "UPDATE sqlite_sequence SET seq=MAX(seq,?1) WHERE name='audit_events'",
                    [sequence],
                )? == 0
            {
                tx.execute(
                    "INSERT INTO sqlite_sequence(name,seq) VALUES('audit_events',?1)",
                    [sequence],
                )?;
            }
        }
        return Ok(());
    }
    let sequence: Option<i64> = tx
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name='audit_events'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    tx.execute_batch("ALTER TABLE audit_events RENAME TO previous_audit_events")?;
    tx.execute_batch(CREATE_AUDIT_EVENTS)?;
    tx.execute_batch("INSERT INTO audit_events(id,occurred_at,completed_at,request_id,actor_fingerprint,method,target,response_status)
        SELECT id,occurred_at,completed_at,request_id,actor_fingerprint,method,target,response_status FROM previous_audit_events;
        DROP TABLE previous_audit_events;")?;
    // AUTOINCREMENT must also remember deleted IDs, not only the copied rows.
    if let Some(sequence) = sequence
        && tx.execute(
            "UPDATE sqlite_sequence SET seq=MAX(seq,?1) WHERE name='audit_events'",
            [sequence],
        )? == 0
    {
        tx.execute(
            "INSERT INTO sqlite_sequence(name,seq) VALUES('audit_events',?1)",
            [sequence],
        )?;
    }
    Ok(())
}

fn migrate_exported_decision_events(tx: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
    let has_store_id: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('exported_decision_events') WHERE name='source_store_id')",
        [],
        |row| row.get(0),
    )?;
    if !has_store_id {
        tx.execute_batch(
            "ALTER TABLE exported_decision_events RENAME TO exported_decision_events_legacy;
             CREATE TABLE exported_decision_events(
               id INTEGER PRIMARY KEY AUTOINCREMENT,node TEXT NOT NULL,network TEXT NOT NULL,
               source_store_id TEXT NOT NULL,source_event_id INTEGER NOT NULL CHECK(source_event_id>0),
               timestamp_micros INTEGER NOT NULL CHECK(timestamp_micros>=0),event_json TEXT NOT NULL,
               received_at INTEGER NOT NULL,UNIQUE(node,network,source_store_id,source_event_id));
             INSERT INTO exported_decision_events(id,node,network,source_store_id,source_event_id,timestamp_micros,event_json,received_at)
               SELECT id,node,network,'legacy',source_event_id,timestamp_micros,event_json,received_at
               FROM exported_decision_events_legacy;
             DROP TABLE exported_decision_events_legacy;",
        )?;
    }
    tx.execute_batch(
        "CREATE INDEX IF NOT EXISTS exported_decisions_scope ON exported_decision_events(network,node,id DESC);",
    )?;
    Ok(())
}

fn audit_enum_text(value: impl serde::Serialize) -> Result<String, StoreError> {
    serde_json::to_value(value)
        .map_err(|error| StoreError::Stored(error.to_string()))?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| StoreError::Stored("invalid audit enum".into()))
}

fn audit_enum_column<T: serde::de::DeserializeOwned>(
    row: &rusqlite::Row<'_>,
    index: usize,
) -> rusqlite::Result<T> {
    let value: String = row.get(index)?;
    serde_json::from_value(serde_json::Value::String(value)).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Text,
            Box::new(error),
        )
    })
}

fn trim_audit_events(tx: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
    let cutoff: Option<i64> = tx
        .query_row(
            "SELECT id FROM audit_events ORDER BY id DESC LIMIT 1 OFFSET ?1",
            [MAX_AUDIT_EVENTS - 1],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(cutoff) = cutoff {
        tx.execute("DELETE FROM audit_events WHERE id<?1", [cutoff])?;
    }
    Ok(())
}

pub const MAX_AUTHORITY_LEASE_SECONDS: u32 = 24 * 60 * 60;
pub const AUTHORITY_GRANTS_PER_ASSIGNMENT: i64 = 256;

fn enforce_database_limit(conn: &Connection, limit_bytes: u64) -> Result<(), StoreError> {
    let main = Some("main");
    let page_size: i64 = conn.pragma_query_value(main, "page_size", |row| row.get(0))?;
    let page_size = u64::try_from(page_size)
        .map_err(|_| StoreError::Stored("invalid SQLite page size".into()))?;
    let max_pages = limit_bytes
        .checked_div(page_size)
        .and_then(|pages| i64::try_from(pages).ok())
        .ok_or_else(|| StoreError::Stored("invalid SQLite page limit".into()))?;
    let check_page_count = || -> Result<(), StoreError> {
        let page_count: i64 = conn.pragma_query_value(main, "page_count", |row| row.get(0))?;
        if page_count > max_pages {
            let current_bytes = u64::try_from(page_count)
                .ok()
                .and_then(|pages| pages.checked_mul(page_size))
                .ok_or_else(|| StoreError::Stored("invalid SQLite database size".into()))?;
            return Err(StoreError::DatabaseLimitExceeded {
                current_bytes,
                limit_bytes,
            });
        }
        Ok(())
    };

    check_page_count()?;
    if max_pages == 0 {
        return Err(StoreError::Stored(
            "controller database limit must allow at least one SQLite page".into(),
        ));
    }

    conn.pragma_update(main, "max_page_count", max_pages)?;
    let effective_max_pages: i64 =
        conn.pragma_query_value(main, "max_page_count", |row| row.get(0))?;
    // SQLite can clamp the limit to the current size if another connection
    // grew the database after the first check.
    check_page_count()?;
    if effective_max_pages != max_pages {
        return Err(StoreError::Stored(
            "SQLite did not apply the configured controller database page limit".into(),
        ));
    }
    Ok(())
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        secure_database_file(path)?;
        let conn = Connection::open(path)?;
        Self::from_connection(conn)
    }

    /// Open a provisioned database without creating it or changing its permissions.
    /// The caller is responsible for provisioning SQLite sidecar access in the parent directory.
    pub fn open_existing(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        let metadata = std::fs::symlink_metadata(path)?;
        if !metadata.file_type().is_file() {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "database must be a regular non-symlink file",
            )));
        }
        let conn = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
                | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        Self::from_connection(conn)
    }

    pub fn in_memory() -> Result<Self, StoreError> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    pub fn record_run_session(&self, session: &RunSession) -> Result<(), StoreError> {
        let guard = self.0.lock().expect("database mutex poisoned");
        Self::insert_run_session(&guard, session)
    }

    fn insert_run_session(db: &Connection, session: &RunSession) -> Result<(), StoreError> {
        let process = session.process.as_ref();
        db.execute(
            "INSERT INTO run_sessions (invocation_id, endpoint_id, child_pid, child_start_time, boot_id, endpoint)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                session.invocation_id,
                session.endpoint.id,
                process.map(|p| p.child_pid),
                // SQLite INTEGER is signed. Use eight bytes to preserve the full u64.
                process.map(|p| p.child_start_time.to_be_bytes()),
                process.map(|p| &p.boot_id),
                serde_json::to_string(&session.endpoint).map_err(|e| StoreError::Stored(e.to_string()))?,
            ],
        )?;
        Ok(())
    }

    pub fn active_run_sessions(&self) -> Result<Vec<RunSession>, StoreError> {
        self.read_run_sessions(None)
    }

    pub fn run_session(&self, id: &str) -> Result<Option<RunSession>, StoreError> {
        Ok(self.read_run_sessions(Some(id))?.pop())
    }

    pub fn attach_run_process(
        &self,
        session: &RunSession,
        process: &RunProcess,
    ) -> Result<(), StoreError> {
        let guard = self.0.lock().expect("database mutex poisoned");
        if guard.execute(
            "UPDATE run_sessions SET child_pid=?1, child_start_time=?2, boot_id=?3
            WHERE invocation_id=?4 AND endpoint_id=?5 AND child_pid IS NULL",
            params![
                process.child_pid,
                process.child_start_time.to_be_bytes(),
                process.boot_id,
                session.invocation_id,
                session.endpoint.id
            ],
        )? != 1
        {
            return Err(StoreError::Stored(
                "run intent is missing or already has a child".into(),
            ));
        }
        Ok(())
    }

    fn read_run_sessions(&self, id: Option<&str>) -> Result<Vec<RunSession>, StoreError> {
        let guard = self.0.lock().expect("database mutex poisoned");
        let mut stmt = guard.prepare(
            "SELECT invocation_id, endpoint_id, child_pid, child_start_time, boot_id, endpoint
             FROM run_sessions WHERE ?1 IS NULL OR invocation_id=?1 ORDER BY invocation_id",
        )?;
        let mut rows = stmt.query([id])?;
        let mut sessions = Vec::new();
        while let Some(row) = rows.next()? {
            let endpoint: Endpoint = serde_json::from_str(&row.get::<_, String>(5)?)
                .map_err(|e| StoreError::Stored(e.to_string()))?;
            if endpoint.id != row.get::<_, String>(1)? {
                return Err(StoreError::Stored(
                    "run session endpoint ID mismatch".into(),
                ));
            }
            sessions.push(RunSession {
                invocation_id: row.get(0)?,
                endpoint,
                process: match (row.get(2)?, row.get(3)?, row.get(4)?) {
                    (Some(child_pid), Some(start), Some(boot_id)) => Some(RunProcess {
                        child_pid,
                        child_start_time: u64::from_be_bytes(start),
                        boot_id,
                    }),
                    (None, None, None) => None,
                    _ => return Err(StoreError::Stored("incomplete run process identity".into())),
                },
            });
        }
        Ok(sessions)
    }

    /// Clear an invocation after its exact-incarnation cleanup succeeds.
    pub fn clear_run_session(&self, invocation_id: &str) -> Result<(), StoreError> {
        let guard = self.0.lock().expect("database mutex poisoned");
        guard.execute(
            "DELETE FROM run_sessions WHERE invocation_id = ?1",
            [invocation_id],
        )?;
        Ok(())
    }

    fn from_connection(conn: Connection) -> Result<Self, StoreError> {
        Self::from_connection_with_limit(conn, MAX_CONTROLLER_DATABASE_BYTES)
    }

    fn from_connection_with_limit(
        mut conn: Connection,
        limit_bytes: u64,
    ) -> Result<Self, StoreError> {
        enforce_database_limit(&conn, limit_bytes)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        migrate_endpoints(&mut conn)?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS networks(name TEXT PRIMARY KEY, revision INTEGER NOT NULL, config TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS removed_endpoints(network TEXT NOT NULL, id TEXT NOT NULL, revision INTEGER NOT NULL, endpoint TEXT NOT NULL, PRIMARY KEY(network,id));
            CREATE TABLE IF NOT EXISTS removed_networks(name TEXT PRIMARY KEY, revision INTEGER NOT NULL, endpoints TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS reconciliation_status(network TEXT PRIMARY KEY, desired_revision INTEGER NOT NULL, observed_revision INTEGER NOT NULL, applied_revision INTEGER, status TEXT NOT NULL, error TEXT, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS operations(id INTEGER PRIMARY KEY AUTOINCREMENT, public_id TEXT NOT NULL UNIQUE, network TEXT NOT NULL, revision INTEGER NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, completed_at TEXT);
            CREATE INDEX IF NOT EXISTS operations_network_id ON operations(network,id DESC);
            CREATE TABLE IF NOT EXISTS operation_targets(operation_id INTEGER NOT NULL REFERENCES operations(id) ON DELETE CASCADE, target_id TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('local','agent')), network TEXT NOT NULL, revision INTEGER NOT NULL, node TEXT, authority_generation INTEGER, authority_revision INTEGER, observed_revision INTEGER, applied_revision INTEGER, status TEXT NOT NULL DEFAULT 'pending', error TEXT, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(operation_id,target_id), CHECK((kind='local' AND node IS NULL) OR (kind='agent' AND node IS NOT NULL)));
            CREATE INDEX IF NOT EXISTS operation_targets_local_revision ON operation_targets(network,revision,kind,status);
            CREATE INDEX IF NOT EXISTS operation_targets_agent_authority ON operation_targets(network,node,authority_revision,status);
            CREATE TABLE IF NOT EXISTS network_peerings(network_a TEXT NOT NULL, network_b TEXT NOT NULL, approved_a INTEGER NOT NULL DEFAULT 0 CHECK(approved_a IN(0,1)), approved_b INTEGER NOT NULL DEFAULT 0 CHECK(approved_b IN(0,1)), PRIMARY KEY(network_a,network_b), CHECK(network_a < network_b));
            CREATE TABLE IF NOT EXISTS authority_meta(singleton INTEGER PRIMARY KEY CHECK(singleton=1), controller TEXT NOT NULL, next_revision INTEGER NOT NULL DEFAULT 1, next_grant_id INTEGER NOT NULL DEFAULT 1);
            CREATE TABLE IF NOT EXISTS authority_assignments(node TEXT NOT NULL, network TEXT NOT NULL, revision INTEGER, dirty INTEGER NOT NULL CHECK(dirty IN(0,1)), generation INTEGER NOT NULL DEFAULT 0 CHECK(generation>=0), PRIMARY KEY(node,network));
            CREATE TABLE IF NOT EXISTS authority_snapshots(node TEXT NOT NULL, network TEXT NOT NULL, revision INTEGER NOT NULL, controller TEXT NOT NULL, payload TEXT NOT NULL, digest TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(node,network,revision));
            CREATE TABLE IF NOT EXISTS authority_grants(grant_id INTEGER PRIMARY KEY, challenge TEXT NOT NULL, node TEXT NOT NULL, network TEXT NOT NULL, revision INTEGER NOT NULL, duration_seconds INTEGER NOT NULL, issued_at INTEGER NOT NULL, UNIQUE(node,network,challenge), FOREIGN KEY(node,network,revision) REFERENCES authority_snapshots(node,network,revision));
            CREATE TABLE IF NOT EXISTS exported_decision_events(id INTEGER PRIMARY KEY AUTOINCREMENT,node TEXT NOT NULL,network TEXT NOT NULL,source_store_id TEXT NOT NULL,source_event_id INTEGER NOT NULL CHECK(source_event_id>0),timestamp_micros INTEGER NOT NULL CHECK(timestamp_micros>=0),event_json TEXT NOT NULL,received_at INTEGER NOT NULL,UNIQUE(node,network,source_store_id,source_event_id));
            CREATE TABLE IF NOT EXISTS agent_endpoint_assignments(network TEXT NOT NULL, node TEXT NOT NULL, endpoint_id TEXT NOT NULL UNIQUE REFERENCES endpoints(id) ON DELETE CASCADE, PRIMARY KEY(network,node,endpoint_id), FOREIGN KEY(node,network) REFERENCES authority_assignments(node,network) ON DELETE CASCADE);")?;
        migrate_audit_events(&tx)?;
        migrate_exported_decision_events(&tx)?;
        tx.execute_batch(CREATE_RUN_SESSIONS)?;
        // Keep the Docker mapping after its endpoint moves to the tombstone
        // table. The exact Docker IDs are needed to retry cleanup until the
        // dataplane acknowledges removal; cleanup owns deleting this row.
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS docker_endpoint_mappings(
                docker_network_id TEXT NOT NULL,
                docker_endpoint_id TEXT NOT NULL,
                endpoint_id TEXT NOT NULL UNIQUE,
                PRIMARY KEY(docker_network_id,docker_endpoint_id)
            );",
        )?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS docker_network_mappings(
                docker_network_id TEXT PRIMARY KEY,
                network TEXT NOT NULL,
                subnet TEXT NOT NULL,
                pool_id TEXT
            );
            CREATE TABLE IF NOT EXISTS docker_ipam_pools(
                pool_id TEXT PRIMARY KEY,
                network TEXT NOT NULL,
                subnet TEXT NOT NULL,
                family INTEGER NOT NULL CHECK(family IN (4,6))
            );
            CREATE TABLE IF NOT EXISTS docker_address_leases(
                pool_id TEXT NOT NULL REFERENCES docker_ipam_pools(pool_id) ON DELETE CASCADE,
                network TEXT NOT NULL,
                subnet TEXT NOT NULL,
                address TEXT NOT NULL,
                endpoint_mac TEXT NOT NULL,
                endpoint_id TEXT,
                release_requested INTEGER NOT NULL DEFAULT 0 CHECK(release_requested IN (0,1)),
                PRIMARY KEY(pool_id,endpoint_mac),
                UNIQUE(network,address)
            );",
        )?;
        let has_docker_pool_id: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('docker_network_mappings') WHERE name='pool_id')",
            [],
            |r| r.get(0),
        )?;
        if !has_docker_pool_id {
            tx.execute(
                "ALTER TABLE docker_network_mappings ADD COLUMN pool_id TEXT",
                [],
            )?;
        }
        let has_release_requested: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('docker_address_leases') WHERE name='release_requested')",
            [],
            |r| r.get(0),
        )?;
        if !has_release_requested {
            tx.execute(
                "ALTER TABLE docker_address_leases ADD COLUMN release_requested INTEGER NOT NULL DEFAULT 0 CHECK(release_requested IN (0,1))",
                [],
            )?;
        }
        let has_generation: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('authority_assignments') WHERE name='generation')",
            [],
            |row| row.get(0),
        )?;
        if !has_generation {
            tx.execute(
                "ALTER TABLE authority_assignments ADD COLUMN generation INTEGER NOT NULL DEFAULT 0 CHECK(generation>=0)",
                [],
            )?;
        }
        migrate_authority_status(&tx)?;
        migrate_endpoint_retirements(&tx)?;
        // The first run-record schema stored only an ID. Restore snapshots where
        // possible. An unidentifiable legacy row must still fail closed on recovery.
        if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('run_sessions') WHERE name='endpoint')",
            [],
            |r| r.get::<_, bool>(0),
        )? {
            tx.execute_batch("ALTER TABLE run_sessions ADD COLUMN endpoint TEXT;
                UPDATE run_sessions SET endpoint = COALESCE(
                  (SELECT json_object('id',id,'network',network,'subnet',subnet,'name',name,'address',address,
                                      'attachment',attachment,'mac',mac,'domain_uuid',domain_uuid)
                   FROM endpoints WHERE id=run_sessions.endpoint_id),
                  (SELECT endpoint FROM removed_endpoints WHERE id=run_sessions.endpoint_id),
                  (SELECT e.value FROM removed_networks, json_each(removed_networks.endpoints) e
                   WHERE json_extract(e.value,'$.id')=run_sessions.endpoint_id));")?;
        }
        if tx.query_row(
            "SELECT [notnull] FROM pragma_table_info('run_sessions') WHERE name='child_pid'",
            [],
            |r| r.get::<_, bool>(0),
        )? {
            tx.execute_batch("ALTER TABLE run_sessions RENAME TO previous_run_sessions")?;
            tx.execute_batch(CREATE_RUN_SESSIONS)?;
            tx.execute_batch("INSERT INTO run_sessions(invocation_id, endpoint_id, endpoint, child_pid, child_start_time, boot_id)
                SELECT invocation_id, endpoint_id, endpoint, child_pid, child_start_time, boot_id FROM previous_run_sessions;
                DROP TABLE previous_run_sessions")?;
        }
        tx.commit()?;
        Ok(Self(Arc::new(Mutex::new(conn))))
    }

    pub fn apply(&self, config: &NetworkConfig) -> Result<ApplyResult, StoreError> {
        self.apply_inner(config, None, false)
    }

    /// Atomically creates a network when absent, or updates it only when `expected_revision`
    /// matches. Updating without a precondition returns `PreconditionRequired`.
    pub fn apply_if_revision(
        &self,
        config: &NetworkConfig,
        expected_revision: Option<i64>,
    ) -> Result<ApplyResult, StoreError> {
        self.apply_inner(config, expected_revision, true)
    }

    fn apply_inner(
        &self,
        config: &NetworkConfig,
        expected_revision: Option<i64>,
        require_for_update: bool,
    ) -> Result<ApplyResult, StoreError> {
        validate_config(config)?;
        let encoded =
            serde_json::to_string(config).map_err(|e| StoreError::Stored(e.to_string()))?;
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let deletion_pending: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM removed_networks WHERE name=?1)",
            [&config.network.name],
            |row| row.get(0),
        )?;
        if deletion_pending {
            return Err(StoreError::DeletionPending(config.network.name.clone()));
        }
        let old: Option<i64> = tx
            .query_row(
                "SELECT revision FROM networks WHERE name=?1",
                [&config.network.name],
                |r| r.get(0),
            )
            .optional()?;
        let prior_config: Option<NetworkConfig> = if old.is_some() {
            let prior_raw: String = tx.query_row(
                "SELECT config FROM networks WHERE name=?1",
                [&config.network.name],
                |r| r.get(0),
            )?;
            Some(serde_json::from_str(&prior_raw).map_err(|e| StoreError::Stored(e.to_string()))?)
        } else {
            None
        };
        if let Some(current) = old {
            match expected_revision {
                Some(expected) if expected != current => {
                    return Err(StoreError::RevisionMismatch {
                        network: config.network.name.clone(),
                        expected,
                        current,
                    });
                }
                None if require_for_update => {
                    return Err(StoreError::PreconditionRequired(
                        config.network.name.clone(),
                    ));
                }
                _ => {}
            }
        } else if let Some(expected) = expected_revision {
            return Err(StoreError::RevisionMismatch {
                network: config.network.name.clone(),
                expected,
                current: 0,
            });
        }
        if old.is_none() {
            // Pending network removals retain endpoint and authority cleanup
            // state, so they consume capacity until the dataplane acknowledges.
            let count: i64 = tx.query_row(
                "SELECT (SELECT COUNT(*) FROM networks) + (SELECT COUNT(*) FROM removed_networks)",
                [],
                |row| row.get(0),
            )?;
            if count >= MAX_NETWORKS as i64 {
                return Err(StoreError::NetworkLimitExceeded {
                    limit: MAX_NETWORKS,
                });
            }
        }
        if old.is_some() {
            let prior = prior_config.as_ref().expect("existing network has config");
            let mut pool_stmt =
                tx.prepare("SELECT subnet,family FROM docker_ipam_pools WHERE network=?1")?;
            let pools = pool_stmt.query_map([&config.network.name], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i32>(1)?))
            })?;
            for pool in pools {
                let (subnet_name, family) = pool?;
                let previous = prior.subnets.iter().find(|s| s.name == subnet_name);
                let updated = config.subnets.iter().find(|s| s.name == subnet_name);
                let family_matches =
                    updated.is_some_and(|s| (family == 4) == matches!(s.cidr, IpNet::V4(_)));
                if previous.map(|s| s.cidr) != updated.map(|s| s.cidr) || !family_matches {
                    return Err(StoreError::NetworkInUse(config.network.name.clone()));
                }
            }
            let mut stmt = tx.prepare("SELECT subnet,address FROM endpoints WHERE network=?1")?;
            let rows = stmt.query_map([&config.network.name], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (subnet_name, address) = row?;
                let Some(subnet) = config.subnets.iter().find(|s| s.name == subnet_name) else {
                    return Err(StoreError::NetworkInUse(config.network.name.clone()));
                };
                let address =
                    IpAddr::from_str(&address).map_err(|e| StoreError::Stored(e.to_string()))?;
                let reserved = match subnet.cidr {
                    IpNet::V4(_) => subnet.cidr.hosts().next(),
                    IpNet::V6(_) => Some(subnet.cidr.network()), // IPv6 subnet-router anycast.
                };
                if vnet_core::address_in_subnet(address, subnet.cidr).is_err()
                    || reserved == Some(address)
                {
                    return Err(StoreError::NetworkInUse(config.network.name.clone()));
                }
            }
            let mut stmt =
                tx.prepare("SELECT subnet,address FROM docker_address_leases WHERE network=?1")?;
            let rows = stmt.query_map([&config.network.name], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (subnet_name, address) = row?;
                let Some(subnet) = config.subnets.iter().find(|s| s.name == subnet_name) else {
                    return Err(StoreError::NetworkInUse(config.network.name.clone()));
                };
                let address =
                    IpAddr::from_str(&address).map_err(|e| StoreError::Stored(e.to_string()))?;
                if vnet_core::address_in_subnet(address, subnet.cidr).is_err()
                    || !is_assignable_host(address, subnet.cidr)
                {
                    return Err(StoreError::NetworkInUse(config.network.name.clone()));
                }
            }
        }
        ensure_network_peer_prefixes(&tx, &config.network.name, config, prior_config.as_ref())?;
        if old.is_none() {
            // A reused name starts a new incarnation at revision one.
            tx.execute(
                "DELETE FROM reconciliation_status WHERE network=?1",
                [&config.network.name],
            )?;
        }
        let revision = old.unwrap_or(0) + 1;
        tx.execute("INSERT INTO networks(name,revision,config) VALUES(?1,?2,?3) ON CONFLICT(name) DO UPDATE SET revision=excluded.revision,config=excluded.config,updated_at=CURRENT_TIMESTAMP", params![config.network.name, revision, encoded])?;
        create_operation_tx(&tx, &config.network.name, revision, "network.apply")?;
        tx.commit()?;
        Ok(ApplyResult {
            network: config.network.name.clone(),
            revision,
            status: "accepted".into(),
        })
    }

    /// Pins the durable database to a stable controller identifier. Changing it requires
    /// explicit state recovery so a restored backup cannot silently mint a new authority.
    pub fn set_authority_controller(&self, controller: &str) -> Result<(), StoreError> {
        validate_authority_text(controller, "controller")?;
        let guard = self.0.lock().expect("database mutex poisoned");
        let existing: Option<String> = guard
            .query_row(
                "SELECT controller FROM authority_meta WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match existing {
            Some(current) if current != controller => Err(StoreError::Stored(
                "controller identity mismatch; explicit authority recovery is required".into(),
            )),
            Some(_) => Ok(()),
            None => {
                guard.execute(
                    "INSERT INTO authority_meta(singleton,controller) VALUES(1,?1)",
                    [controller],
                )?;
                Ok(())
            }
        }
    }

    pub fn authority_controller(&self) -> Result<Option<String>, StoreError> {
        let guard = self.0.lock().expect("database mutex poisoned");
        Ok(guard
            .query_row(
                "SELECT controller FROM authority_meta WHERE singleton=1",
                [],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Persist a dirty marker before changing policy or membership in another store.
    /// Lease issuance remains disabled until `publish_authority` completes successfully.
    pub fn begin_authority_publication(
        &self,
        node: &str,
        network: &str,
    ) -> Result<i64, StoreError> {
        validate_authority_text(node, "node")?;
        validate_authority_text(network, "network")?;
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let generation: i64 = tx.query_row(
            "INSERT INTO authority_assignments(node,network,revision,dirty,generation) VALUES(?1,?2,NULL,1,1)
             ON CONFLICT(node,network) DO UPDATE SET dirty=1,generation=authority_assignments.generation+1
             RETURNING generation",
            params![node, network],
            |row| row.get(0),
        )?;
        tx.commit()?;
        Ok(generation)
    }

    /// Publish one complete policy and membership view. Repeated identical publication
    /// returns the existing immutable revision; changed and withdrawn payloads allocate
    /// a controller-wide sequence that survives network deletion and recreation.
    pub fn publish_authority(
        &self,
        node: &str,
        network: &str,
        expected_generation: i64,
        payload: &serde_json::Value,
    ) -> Result<AuthoritySnapshot, StoreError> {
        validate_authority_text(node, "node")?;
        validate_authority_text(network, "network")?;
        let encoded =
            serde_json::to_string(payload).map_err(|e| StoreError::Stored(e.to_string()))?;
        let digest = format!("{:x}", Sha256::digest(encoded.as_bytes()));
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (controller, next_revision): (String, i64) = tx
            .query_row(
                "SELECT controller,next_revision FROM authority_meta WHERE singleton=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| StoreError::Stored("authority controller is not configured".into()))?;
        let assignment: Option<(Option<i64>, bool, i64)> = tx
            .query_row(
                "SELECT revision,dirty,generation FROM authority_assignments WHERE node=?1 AND network=?2",
                params![node, network],
                |r| Ok((r.get(0)?, r.get::<_, i64>(1)? != 0, r.get(2)?)),
            )
            .optional()?;
        let Some((assignment_revision, dirty, generation)) = assignment else {
            return Err(StoreError::AuthorityGenerationMismatch {
                node: node.into(),
                network: network.into(),
                expected: expected_generation,
                current: 0,
            });
        };
        if generation != expected_generation {
            return Err(StoreError::AuthorityGenerationMismatch {
                node: node.into(),
                network: network.into(),
                expected: expected_generation,
                current: generation,
            });
        }
        if !dirty
            && let Some((revision, old_digest)) = tx
                .query_row(
                    "SELECT revision,digest FROM authority_snapshots WHERE node=?1 AND network=?2 ORDER BY revision DESC LIMIT 1",
                    params![node, network],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
                )
                .optional()?
            && assignment_revision == Some(revision)
            && old_digest == digest
        {
            let snapshot = AuthoritySnapshot { controller, node: node.into(), network: network.into(), revision, payload: encoded, digest };
            tx.commit()?;
            return Ok(snapshot);
        }
        if !dirty {
            return Err(StoreError::Stored(
                "authority publication must be marked dirty before mutation".into(),
            ));
        }
        if dirty
            && let Some((revision, old_digest)) = tx
                .query_row(
                    "SELECT revision,digest FROM authority_snapshots WHERE node=?1 AND network=?2 ORDER BY revision DESC LIMIT 1",
                    params![node, network],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
                )
                .optional()?
            && assignment_revision == Some(revision)
            && old_digest == digest
        {
            let changed = tx.execute("UPDATE authority_assignments SET revision=?3,dirty=0 WHERE node=?1 AND network=?2 AND generation=?4 AND dirty=1", params![node,network,revision,expected_generation])?;
            if changed != 1 {
                return Err(StoreError::AuthorityGenerationMismatch {
                    node: node.into(), network: network.into(), expected: expected_generation, current: generation,
                });
            }
            bind_operation_authority_revision(&tx, node, network, expected_generation, revision)?;
            prune_unreferenced_authority_snapshots(&tx, node, network)?;
            let snapshot = AuthoritySnapshot { controller, node: node.into(), network: network.into(), revision, payload: encoded, digest };
            tx.commit()?;
            return Ok(snapshot);
        }
        let revision = next_revision;
        tx.execute(
            "INSERT INTO authority_snapshots(node,network,revision,controller,payload,digest) VALUES(?1,?2,?3,?4,?5,?6)",
            params![node, network, revision, controller, encoded, digest],
        )?;
        tx.execute(
            "UPDATE authority_meta SET next_revision=next_revision+1 WHERE singleton=1",
            [],
        )?;
        let changed = tx.execute(
            "UPDATE authority_assignments SET revision=?3,dirty=0 WHERE node=?1 AND network=?2 AND generation=?4 AND dirty=1",
            params![node, network, revision, expected_generation],
        )?;
        if changed != 1 {
            return Err(StoreError::AuthorityGenerationMismatch {
                node: node.into(),
                network: network.into(),
                expected: expected_generation,
                current: generation,
            });
        }
        bind_operation_authority_revision(&tx, node, network, expected_generation, revision)?;
        prune_unreferenced_authority_snapshots(&tx, node, network)?;
        tx.commit()?;
        Ok(AuthoritySnapshot {
            controller,
            node: node.into(),
            network: network.into(),
            revision,
            payload: encoded,
            digest,
        })
    }

    pub fn authority_assignment(
        &self,
        node: &str,
        network: &str,
    ) -> Result<Option<AuthorityAssignment>, StoreError> {
        validate_authority_text(node, "node")?;
        validate_authority_text(network, "network")?;
        let guard = self.0.lock().expect("database mutex poisoned");
        Ok(guard
            .query_row(
                "SELECT revision,dirty,generation FROM authority_assignments WHERE node=?1 AND network=?2",
                params![node, network],
                |r| {
                    Ok(AuthorityAssignment {
                        node: node.into(),
                        network: network.into(),
                        revision: r.get(0)?,
                        dirty: r.get::<_, i64>(1)? != 0,
                        generation: r.get(2)?,
                    })
                },
            )
            .optional()?)
    }

    /// Lists assignments for publication reconciliation, including dirty assignments
    /// that still need a complete snapshot (for example, after a membership withdrawal).
    pub fn authority_assignments(
        &self,
        network: Option<&str>,
    ) -> Result<Vec<AuthorityAssignment>, StoreError> {
        if let Some(network) = network {
            validate_authority_text(network, "network")?;
        }
        let guard = self.0.lock().expect("database mutex poisoned");
        let mut stmt = guard.prepare(
            "SELECT node,network,revision,dirty,generation FROM authority_assignments
             WHERE (?1 IS NULL OR network=?1) ORDER BY network,node",
        )?;
        let rows = stmt.query_map([network], |r| {
            Ok(AuthorityAssignment {
                node: r.get(0)?,
                network: r.get(1)?,
                revision: r.get(2)?,
                dirty: r.get::<_, i64>(3)? != 0,
                generation: r.get(4)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Aggregate latest remote-agent reports without returning node identifiers.
    /// Freshness is measured against each report's original lease deadline.
    pub fn agent_status_counts(&self, now: i64) -> Result<Vec<(String, String, i64)>, StoreError> {
        let guard = self.0.lock().expect("database mutex poisoned");
        let mut stmt = guard.prepare(
            "SELECT CASE
                WHEN s.grant_id IS NULL THEN 'never_reported'
                WHEN s.received_at<=?1 AND ?1<s.grant_expires_at THEN 'recent'
                ELSE 'stale'
             END AS freshness,
             COALESCE(s.status,'none') AS status,COUNT(*)
             FROM authority_assignments a
             LEFT JOIN authority_status s ON s.node=a.node AND s.network=a.network
             GROUP BY freshness,status ORDER BY freshness,status",
        )?;
        let rows = stmt.query_map([now], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Persist the start of an authenticated administrator mutation before it runs.
    pub fn record_audit_start(
        &self,
        occurred_at: i64,
        request_id: &str,
        actor_fingerprint: &str,
        method: &str,
        target: &str,
    ) -> Result<i64, StoreError> {
        if occurred_at <= 0
            || request_id.is_empty()
            || request_id.len() > 128
            || actor_fingerprint.len() != 64
            || !actor_fingerprint
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || method.len() > 16
            || !method.bytes().all(|byte| byte.is_ascii_uppercase())
            || target.is_empty()
            || !target.starts_with("/v1/")
            || target.len() > 1024
        {
            return Err(StoreError::Stored("invalid audit event".into()));
        }
        let guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO audit_events(occurred_at,request_id,actor_fingerprint,method,target)
             VALUES(?1,?2,?3,?4,?5)",
            params![occurred_at, request_id, actor_fingerprint, method, target],
        )?;
        let id = tx.last_insert_rowid();
        trim_audit_events(&tx)?;
        tx.commit()?;
        Ok(id)
    }

    /// Complete an audit event with the final HTTP status after request handling.
    pub fn complete_audit_event(
        &self,
        id: i64,
        completed_at: i64,
        response_status: u16,
    ) -> Result<(), StoreError> {
        if id <= 0 || completed_at <= 0 || !(100..=599).contains(&response_status) {
            return Err(StoreError::Stored("invalid audit completion".into()));
        }
        let guard = self.0.lock().expect("database mutex poisoned");
        let changed = guard.execute(
            "UPDATE audit_events SET completed_at=?2,response_status=?3
             WHERE id=?1 AND source='http' AND completed_at IS NULL",
            params![id, completed_at, response_status],
        )?;
        if changed != 1 {
            return Err(StoreError::NotFound(format!("audit event {id}")));
        }
        Ok(())
    }

    /// Attach bounded, non-secret identity semantics to a pending HTTP audit row.
    pub fn record_identity_audit_context(
        &self,
        id: i64,
        context: &IdentityAuditContext,
    ) -> Result<(), StoreError> {
        if id <= 0
            || context
                .network
                .as_deref()
                .is_some_and(|network| vnet_core::validate_name(network).is_err())
            || context.identity.as_deref().is_some_and(|identity| {
                identity.is_empty()
                    || identity.len() > 512
                    || !identity.bytes().all(|byte| byte.is_ascii_graphic())
            })
        {
            return Err(StoreError::Stored("invalid identity audit context".into()));
        }
        let guard = self.0.lock().expect("database mutex poisoned");
        let changed = guard.execute(
            "UPDATE audit_events SET identity_operation=?2,identity_network=?3,identity=?4
             WHERE id=?1 AND source='http' AND completed_at IS NULL
               AND (identity_operation IS NULL OR (identity_operation=?2 AND identity_network IS ?3 AND identity IS NULL AND ?4 IS NOT NULL))",
            params![id, context.operation.as_str(), context.network, context.identity],
        )?;
        if changed != 1 {
            return Err(StoreError::NotFound(format!(
                "pending HTTP audit event {id}"
            )));
        }
        Ok(())
    }

    /// Persist a CLI mutation attempt before desired state or the dataplane changes.
    pub fn record_local_audit_start(&self, event: &LocalAuditEvent) -> Result<i64, StoreError> {
        self.record_unix_audit_start(event, AuditSource::Cli)
    }

    /// Persist a local identity operation and its safe subject before mutation.
    pub fn record_local_identity_audit_start(
        &self,
        event: &LocalAuditEvent,
        context: &IdentityAuditContext,
    ) -> Result<i64, StoreError> {
        if event.operation != LocalAuditOperation::IdentityEndpointSet
            || context.operation != IdentityAuditOperation::MembershipEndpointSet
            || context.identity.is_none()
            || context
                .network
                .as_deref()
                .is_some_and(|network| vnet_core::validate_name(network).is_err())
            || context.identity.as_deref().is_some_and(|identity| {
                identity.is_empty()
                    || identity.len() > 512
                    || !identity.bytes().all(|byte| byte.is_ascii_graphic())
            })
        {
            return Err(StoreError::Stored(
                "invalid local identity audit context".into(),
            ));
        }
        let (id, source, operation) =
            self.record_unix_audit_start_inner(event, AuditSource::Cli, Some(context))?;
        debug_assert_eq!(source, AuditSource::Cli);
        debug_assert_eq!(operation, LocalAuditOperation::IdentityEndpointSet);
        Ok(id)
    }

    /// The helper must obtain actor_uid from its authenticated Unix peer.
    pub fn record_helper_audit_start(&self, event: &LocalAuditEvent) -> Result<i64, StoreError> {
        self.record_unix_audit_start(event, AuditSource::Helper)
    }

    fn record_unix_audit_start(
        &self,
        event: &LocalAuditEvent,
        source: AuditSource,
    ) -> Result<i64, StoreError> {
        self.record_unix_audit_start_inner(event, source, None)
            .map(|row| row.0)
    }

    fn record_unix_audit_start_inner(
        &self,
        event: &LocalAuditEvent,
        source: AuditSource,
        identity: Option<&IdentityAuditContext>,
    ) -> Result<(i64, AuditSource, LocalAuditOperation), StoreError> {
        if event.occurred_at <= 0
            || event.request_id.is_empty()
            || event.request_id.len() > 128
            || !event.request_id.bytes().all(|byte| byte.is_ascii_graphic())
            || event.target.is_empty()
            || event.target.len() > 127
        {
            return Err(StoreError::Stored("invalid local audit event".into()));
        }
        let names = event.target.split('/').collect::<Vec<_>>();
        if names.len() > 2
            || names
                .iter()
                .any(|name| vnet_core::validate_name(name).is_err())
        {
            return Err(StoreError::Stored("invalid local audit target".into()));
        }
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO audit_events(occurred_at,request_id,target,source,actor_uid,operation,identity_operation,identity_network,identity)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                event.occurred_at,
                event.request_id,
                event.target,
                audit_enum_text(source)?,
                event.actor_uid,
                audit_enum_text(event.operation)?,
                identity.map(|context| context.operation.as_str()),
                identity.and_then(|context| context.network.as_deref()),
                identity.and_then(|context| context.identity.as_deref())
            ],
        )?;
        let id = tx.last_insert_rowid();
        trim_audit_events(&tx)?;
        tx.commit()?;
        Ok((id, source, event.operation))
    }

    /// Complete a local attempt once; persistence and deployment use distinct outcomes.
    pub fn complete_local_audit_event(
        &self,
        id: i64,
        completed_at: i64,
        outcome: LocalAuditOutcome,
        revision: Option<i64>,
    ) -> Result<(), StoreError> {
        if id <= 0 || completed_at <= 0 || revision.is_some_and(|revision| revision < 0) {
            return Err(StoreError::Stored("invalid local audit completion".into()));
        }
        let guard = self.0.lock().expect("database mutex poisoned");
        let changed = guard.execute("UPDATE audit_events SET completed_at=?2,outcome=?3,revision=?4
            WHERE id=?1 AND source IN ('cli','helper') AND completed_at IS NULL AND occurred_at<=?2",
            params![id,completed_at,audit_enum_text(outcome)?,revision])?;
        if changed != 1 {
            return Err(StoreError::NotFound(format!(
                "incomplete local audit event {id}"
            )));
        }
        Ok(())
    }

    /// Read newest audit entries first, optionally continuing before a previous ID.
    pub fn audit_events(
        &self,
        before_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<AuditEvent>, StoreError> {
        if before_id.is_some_and(|id| id <= 0) || !(1..=201).contains(&limit) {
            return Err(StoreError::Stored("invalid audit query".into()));
        }
        let guard = self.0.lock().expect("database mutex poisoned");
        let mut stmt = guard.prepare(
            "SELECT id,occurred_at,completed_at,request_id,actor_fingerprint,method,target,response_status,source,actor_uid,operation,revision,outcome,identity_operation,identity_network,identity
             FROM audit_events WHERE (?1 IS NULL OR id<?1) ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![before_id, limit as i64], |row| {
            Ok(AuditEvent {
                id: row.get(0)?,
                occurred_at: row.get(1)?,
                completed_at: row.get(2)?,
                request_id: row.get(3)?,
                actor_fingerprint: row.get(4)?,
                method: row.get(5)?,
                target: row.get(6)?,
                response_status: row.get(7)?,
                source: audit_enum_column(row, 8)?,
                actor_uid: row.get(9)?,
                operation: if row.get::<_, Option<String>>(10)?.is_some() {
                    Some(audit_enum_column(row, 10)?)
                } else {
                    None
                },
                revision: row.get(11)?,
                outcome: if row.get::<_, Option<String>>(12)?.is_some() {
                    Some(audit_enum_column(row, 12)?)
                } else {
                    None
                },
                identity_operation: row.get::<_, Option<String>>(13)?.map(|value| {
                    match value.as_str() {
                        "enrollment.issue" => IdentityAuditOperation::EnrollmentIssue,
                        "enrollment.consume" => IdentityAuditOperation::EnrollmentConsume,
                        "membership.endpoint.set" => IdentityAuditOperation::MembershipEndpointSet,
                        "membership.key.rotate" => IdentityAuditOperation::MembershipKeyRotate,
                        "membership.revoke" => IdentityAuditOperation::MembershipRevoke,
                        "agent_credential.provision" => {
                            IdentityAuditOperation::AgentCredentialProvision
                        }
                        "agent_credential.replace" => {
                            IdentityAuditOperation::AgentCredentialReplace
                        }
                        "agent_credential.revoke" => IdentityAuditOperation::AgentCredentialRevoke,
                        "agent_endpoint.assignments.set" => {
                            IdentityAuditOperation::AgentEndpointAssignmentsSet
                        }
                        _ => unreachable!("identity operation constrained by schema"),
                    }
                }),
                identity_network: row.get(14)?,
                identity: row.get(15)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Assigns existing endpoint IDs to one remote node. The authority assignment
    /// is marked dirty in the same transaction, so pulls cannot issue a grant until
    /// a complete node snapshot has been published.
    pub fn set_agent_endpoints(
        &self,
        node: &str,
        network: &str,
        endpoint_ids: &[String],
    ) -> Result<(), StoreError> {
        validate_authority_text(node, "node")?;
        validate_authority_text(network, "network")?;
        let mut requested = endpoint_ids.to_vec();
        for id in &requested {
            validate_authority_text(id, "endpoint id")?;
        }
        requested.sort();
        if requested.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(StoreError::InvalidEndpointAssignment);
        }

        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM networks WHERE name=?1)",
            [network],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(StoreError::NotFound(network.into()));
        }

        for endpoint_id in &requested {
            let attachment: Option<String> = tx
                .query_row(
                    "SELECT attachment FROM endpoints WHERE id=?1 AND network=?2",
                    params![endpoint_id, network],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(attachment) = attachment else {
                // A missing ID and an ID from another network have the same
                // response so a scoped caller does not learn foreign IDs.
                return Err(StoreError::EndpointNotFound {
                    network: network.into(),
                    name: endpoint_id.clone(),
                });
            };
            if parse_endpoint_attachment(&attachment)? == EndpointAttachment::VmTap {
                return Err(StoreError::VmEndpointAssignmentUnsupported {
                    endpoint: endpoint_id.clone(),
                });
            }
            let assigned: Option<String> = tx
                .query_row(
                    "SELECT node FROM agent_endpoint_assignments
                     WHERE endpoint_id=?1 AND node<>?2",
                    params![endpoint_id, node],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(owner) = assigned {
                return Err(StoreError::EndpointAssigned {
                    endpoint: endpoint_id.clone(),
                    node: owner,
                });
            }
        }

        let mut statement = tx.prepare(
            "SELECT endpoint_id FROM agent_endpoint_assignments
             WHERE node=?1 AND network=?2 ORDER BY endpoint_id",
        )?;
        let current = statement
            .query_map(params![node, network], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        let has_authority: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM authority_assignments WHERE node=?1 AND network=?2)",
            params![node, network],
            |row| row.get(0),
        )?;
        if !has_authority {
            let assignments: i64 = tx.query_row(
                "SELECT COUNT(*) FROM authority_assignments WHERE network=?1",
                [network],
                |row| row.get(0),
            )?;
            if assignments >= MAX_AGENT_ASSIGNMENTS_PER_NETWORK as i64 {
                return Err(StoreError::AgentAssignmentLimitExceeded {
                    limit: MAX_AGENT_ASSIGNMENTS_PER_NETWORK,
                });
            }
        }
        if current == requested {
            if !has_authority {
                tx.execute(
                    "INSERT INTO authority_assignments(node,network,revision,dirty,generation)
                     VALUES(?1,?2,NULL,1,1)",
                    params![node, network],
                )?;
            }
            tx.commit()?;
            return Ok(());
        }

        // Compact acknowledged cleanup only while changing an assignment. Clean
        // recovery must still be able to reproduce the currently published digest.
        compact_acknowledged_retirements(&tx, network, Some(node))?;
        tx.execute(
            "INSERT INTO authority_assignments(node,network,revision,dirty,generation)
             VALUES(?1,?2,NULL,1,1)
             ON CONFLICT(node,network) DO UPDATE SET dirty=1,generation=authority_assignments.generation+1",
            params![node, network],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO agent_endpoint_retirements(node,network,id,endpoint)
             SELECT a.node,e.network,e.id,json_object('id',e.id,'network',e.network,'subnet',e.subnet,'name',e.name,'address',e.address,
                                                    'attachment',e.attachment,'mac',e.mac,'domain_uuid',e.domain_uuid)
             FROM agent_endpoint_assignments a JOIN endpoints e ON e.id=a.endpoint_id
             WHERE a.node=?1 AND a.network=?2",
            params![node,network],
        )?;
        tx.execute(
            "DELETE FROM agent_endpoint_assignments WHERE node=?1 AND network=?2",
            params![node, network],
        )?;
        for endpoint_id in requested {
            tx.execute(
                "INSERT INTO agent_endpoint_assignments(network,node,endpoint_id)
                 VALUES(?1,?2,?3)",
                params![network, node, endpoint_id],
            )?;
        }
        tx.execute("DELETE FROM agent_endpoint_retirements WHERE node=?1 AND network=?2
            AND id IN (SELECT endpoint_id FROM agent_endpoint_assignments WHERE node=?1 AND network=?2)",
            params![node,network])?;
        tx.commit()?;
        Ok(())
    }

    pub fn retired_agent_endpoints(
        &self,
        node: &str,
        network: &str,
    ) -> Result<Vec<Endpoint>, StoreError> {
        let guard = self.0.lock().expect("database mutex poisoned");
        let mut stmt = guard.prepare("SELECT endpoint FROM agent_endpoint_retirements WHERE node=?1 AND network=?2 ORDER BY id")?;
        stmt.query_map(params![node, network], |r| r.get::<_, String>(0))?
            .map(|row| serde_json::from_str(&row?).map_err(|e| StoreError::Stored(e.to_string())))
            .collect()
    }

    pub fn assigned_endpoints(
        &self,
        node: &str,
        network: &str,
    ) -> Result<Vec<Endpoint>, StoreError> {
        validate_authority_text(node, "node")?;
        validate_authority_text(network, "network")?;
        let guard = self.0.lock().expect("database mutex poisoned");
        let mut statement = guard.prepare(
            "SELECT e.id,e.network,e.subnet,e.name,e.address,e.attachment,e.mac,e.domain_uuid
             FROM agent_endpoint_assignments a JOIN endpoints e ON e.id=a.endpoint_id
             WHERE a.node=?1 AND a.network=?2 ORDER BY e.name",
        )?;
        statement
            .query_map(params![node, network], map_endpoint)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn current_authority(
        &self,
        node: &str,
        network: &str,
    ) -> Result<Option<AuthoritySnapshot>, StoreError> {
        validate_authority_text(node, "node")?;
        validate_authority_text(network, "network")?;
        let guard = self.0.lock().expect("database mutex poisoned");
        let assignment: Option<(Option<i64>, i64)> = guard
            .query_row(
                "SELECT revision,dirty FROM authority_assignments WHERE node=?1 AND network=?2",
                params![node, network],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((Some(revision), dirty)) = assignment else {
            return Ok(None);
        };
        if dirty != 0 {
            return Err(StoreError::Stored("authority assignment is dirty".into()));
        }
        authority_snapshot(&guard, node, network, revision)
    }

    /// Issues a one-use challenge-bound grant only for a clean current assignment.
    /// Expired grants are pruned on issue and each assignment retains at most 256 grants.
    pub fn issue_lease(
        &self,
        node: &str,
        network: &str,
        challenge: &str,
        duration_seconds: u32,
        now: i64,
    ) -> Result<LeaseGrantRecord, StoreError> {
        validate_authority_text(node, "node")?;
        validate_authority_text(network, "network")?;
        validate_authority_text(challenge, "challenge")?;
        if challenge.len() > 256
            || duration_seconds == 0
            || duration_seconds > MAX_AUTHORITY_LEASE_SECONDS
        {
            return Err(StoreError::Stored(
                "invalid authority challenge or lease duration".into(),
            ));
        }
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM authority_grants WHERE issued_at + duration_seconds < ?1",
            [now],
        )?;
        let assignment: Option<(Option<i64>, i64)> = tx
            .query_row(
                "SELECT revision,dirty FROM authority_assignments WHERE node=?1 AND network=?2",
                params![node, network],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((Some(revision), dirty)) = assignment else {
            return Err(StoreError::NotFound(network.into()));
        };
        if dirty != 0 {
            return Err(StoreError::Stored("authority assignment is dirty".into()));
        }
        let snapshot = authority_snapshot(&tx, node, network, revision)?
            .ok_or_else(|| StoreError::Stored("current authority snapshot is missing".into()))?;
        let grant_id: i64 = tx.query_row(
            "SELECT next_grant_id FROM authority_meta WHERE singleton=1",
            [],
            |r| r.get(0),
        )?;
        tx.execute(
            "UPDATE authority_meta SET next_grant_id=next_grant_id+1 WHERE singleton=1",
            [],
        )?;
        tx.execute(
            "INSERT INTO authority_grants(grant_id,challenge,node,network,revision,duration_seconds,issued_at) VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![grant_id,challenge,node,network,revision,duration_seconds,now],
        )?;
        tx.execute(
            "DELETE FROM authority_grants WHERE node=?1 AND network=?2 AND grant_id IN (
                SELECT grant_id FROM authority_grants WHERE node=?1 AND network=?2
                ORDER BY grant_id DESC LIMIT -1 OFFSET ?3
             )",
            params![node, network, AUTHORITY_GRANTS_PER_ASSIGNMENT],
        )?;
        prune_unreferenced_authority_snapshots(&tx, node, network)?;
        tx.commit()?;
        Ok(LeaseGrantRecord {
            grant_id,
            challenge: challenge.into(),
            snapshot,
            duration_seconds,
        })
    }

    /// Record only reports backed by a grant issued to this node and its current
    /// authority revision. Grant IDs and report sequence prevent delayed reports
    /// from overwriting newer health information.
    pub fn record_agent_status(
        &self,
        report: &AgentStatusReport,
        received_at: i64,
    ) -> Result<(), StoreError> {
        validate_authority_text(&report.controller, "controller")?;
        validate_authority_text(&report.node, "node")?;
        validate_authority_text(&report.network, "network")?;
        if received_at <= 0
            || report.report_sequence <= 0
            || report.observed_revision <= 0
            || report
                .applied_revision
                .is_some_and(|r| r < 0 || r > report.observed_revision)
            || !matches!(
                report.status.as_str(),
                "pending" | "applied" | "degraded" | "expired" | "withdrawn"
            )
        {
            return Err(StoreError::Stored("invalid agent status report".into()));
        }
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let issued: Option<(String, i64, i64)> = tx.query_row(
            "SELECT g.node,g.revision,g.issued_at+g.duration_seconds FROM authority_grants g JOIN authority_snapshots s ON s.node=g.node AND s.network=g.network AND s.revision=g.revision WHERE g.grant_id=?1 AND g.network=?2 AND s.controller=?3",
            params![report.grant_id,report.network,report.controller], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
        ).optional()?;
        let Some((issued_node, issued_revision, grant_expires_at)) = issued else {
            return Err(StoreError::Stored(
                "status report references an unissued grant".into(),
            ));
        };
        if issued_node != report.node || issued_revision != report.observed_revision {
            return Err(StoreError::Stored(
                "status report does not match its grant scope".into(),
            ));
        }
        let current: Option<(Option<i64>,i64,i64)> = tx.query_row(
            "SELECT a.revision,a.dirty,COALESCE(s.grant_id,0) FROM authority_assignments a LEFT JOIN authority_status s ON s.node=a.node AND s.network=a.network WHERE a.node=?1 AND a.network=?2",
            params![report.node,report.network], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
        ).optional()?;
        let Some((Some(revision), dirty, old_grant)) = current else {
            return Err(StoreError::NotFound(report.network.clone()));
        };
        if dirty != 0 {
            return Err(StoreError::Stored(format!(
                "authority status rejected while {}/{} assignment is dirty",
                report.node, report.network
            )));
        }
        if revision != report.observed_revision {
            return Err(StoreError::Stored(format!(
                "authority status revision {} is stale for {}/{} current revision {}",
                report.observed_revision, report.node, report.network, revision
            )));
        }
        if report.grant_id < old_grant {
            return Err(StoreError::Stored(format!(
                "authority status grant {} is older than {}/{} accepted grant {}",
                report.grant_id, report.node, report.network, old_grant
            )));
        }
        let prior: Option<(i64,i64)> = tx.query_row("SELECT grant_id,report_sequence FROM authority_status WHERE node=?1 AND network=?2", params![report.node,report.network], |r| Ok((r.get(0)?,r.get(1)?))).optional()?;
        if prior.is_some_and(|(grant, sequence)| {
            report.grant_id < grant
                || (report.grant_id == grant && report.report_sequence <= sequence)
        }) {
            return Err(StoreError::Stored("obsolete agent status report".into()));
        }
        tx.execute(
            "INSERT INTO authority_status(node,network,grant_id,report_sequence,observed_revision,applied_revision,status,received_at,grant_expires_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9) ON CONFLICT(node,network) DO UPDATE SET grant_id=excluded.grant_id,report_sequence=excluded.report_sequence,observed_revision=excluded.observed_revision,applied_revision=excluded.applied_revision,status=excluded.status,received_at=excluded.received_at,grant_expires_at=excluded.grant_expires_at",
            params![report.node,report.network,report.grant_id,report.report_sequence,report.observed_revision,report.applied_revision,report.status,received_at,grant_expires_at],
        )?;
        let target_status = match report.status.as_str() {
            "applied" if report.applied_revision == Some(report.observed_revision) => "succeeded",
            "degraded" | "expired" | "withdrawn" => "failed",
            _ => "running",
        };
        let mut stmt = tx.prepare(
            "SELECT t.operation_id FROM operation_targets t WHERE t.network=?1 AND t.kind='agent' AND t.node=?2 AND t.authority_revision=?3 AND t.status IN ('pending','running','failed')",
        )?;
        let operation_ids = stmt
            .query_map(
                params![report.network, report.node, report.observed_revision],
                |row| row.get::<_, i64>(0),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        tx.execute(
            "UPDATE operation_targets SET observed_revision=?4,applied_revision=?5,status=?6,error=?7,updated_at=CURRENT_TIMESTAMP WHERE kind='agent' AND network=?1 AND node=?2 AND authority_revision=?3 AND status IN ('pending','running','failed')",
            params![report.network, report.node, report.observed_revision, report.observed_revision, report.applied_revision, target_status, (target_status == "failed").then_some(report.status.as_str())],
        )?;
        for operation_id in operation_ids {
            refresh_operation_status(&tx, operation_id)?;
        }
        compact_acknowledged_endpoint_tombstones(&tx, &report.network)?;
        tx.commit()?;
        Ok(())
    }

    /// Insert a decision batch atomically. Repeated source IDs are harmless retries.
    pub fn record_exported_decisions(
        &self,
        events: &[ExportedDecisionEvent],
    ) -> Result<(), StoreError> {
        if events.len() > MAX_EXPORTED_DECISION_EVENTS {
            return Err(StoreError::Stored(
                "decision batch exceeds event limit".into(),
            ));
        }
        let guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.unchecked_transaction()?;
        for event in events {
            let prior: Option<(i64, String)> = tx.query_row(
                "SELECT timestamp_micros,event_json FROM exported_decision_events WHERE node=?1 AND network=?2 AND source_store_id=?3 AND source_event_id=?4",
                params![event.node,event.network,event.source_store_id,event.source_event_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ).optional()?;
            if let Some((timestamp, payload)) = prior {
                if timestamp != event.timestamp_micros || payload != event.event_json {
                    return Err(StoreError::DecisionEventConflict);
                }
                continue;
            }
            tx.execute("INSERT INTO exported_decision_events(node,network,source_store_id,source_event_id,timestamp_micros,event_json,received_at) VALUES(?1,?2,?3,?4,?5,?6,?7)", params![event.node,event.network,event.source_store_id,event.source_event_id,event.timestamp_micros,event.event_json,event.received_at])?;
        }
        tx.execute("DELETE FROM exported_decision_events WHERE id NOT IN (SELECT id FROM exported_decision_events ORDER BY id DESC LIMIT ?1)", [MAX_RETAINED_EXPORTED_DECISION_EVENTS])?;
        tx.commit()?;
        Ok(())
    }

    pub fn exported_decision_event_count(&self) -> Result<i64, StoreError> {
        let guard = self.0.lock().expect("database mutex poisoned");
        Ok(
            guard.query_row("SELECT COUNT(*) FROM exported_decision_events", [], |row| {
                row.get(0)
            })?,
        )
    }

    pub fn agent_status(
        &self,
        node: &str,
        network: &str,
    ) -> Result<Option<AgentStatusReport>, StoreError> {
        Ok(self
            .node_authority_status(node, network)?
            .and_then(|s| s.last_report.map(|(r, _)| r)))
    }

    /// Read the assignment and its latest accepted report from one SQLite view.
    pub fn node_authority_status(
        &self,
        node: &str,
        network: &str,
    ) -> Result<Option<NodeAuthorityStatus>, StoreError> {
        validate_authority_text(node, "node")?;
        validate_authority_text(network, "network")?;
        let guard = self.0.lock().expect("database mutex poisoned");
        Ok(guard.query_row(
            "SELECT a.revision,a.dirty,s.grant_id,s.report_sequence,s.observed_revision,s.applied_revision,
                s.status,s.received_at,p.controller,s.grant_expires_at FROM authority_assignments a
             LEFT JOIN authority_status s ON s.node=a.node AND s.network=a.network
             LEFT JOIN authority_snapshots p ON p.node=s.node AND p.network=s.network AND p.revision=s.observed_revision
             WHERE a.node=?1 AND a.network=?2",
            params![node, network], |row| {
                let last_report = if let Some(grant_id) = row.get(2)? {
                    let report = AgentStatusReport {
                        node: node.into(),
                        network: network.into(),
                        grant_id,
                        report_sequence: row.get(3)?,
                        observed_revision: row.get(4)?,
                        applied_revision: row.get(5)?,
                        status: row.get(6)?,
                        received_at: row.get(7)?,
                        controller: row.get(8)?,
                    };
                    Some((report, row.get(9)?))
                } else {
                    None
                };
                Ok(NodeAuthorityStatus {
                    desired_revision: row.get(0)?,
                    publication_pending: row.get(1)?,
                    last_report,
                })
            },
        ).optional()?)
    }

    pub fn networks(&self) -> Result<Vec<(String, i64, NetworkConfig)>, StoreError> {
        let guard = self.0.lock().expect("database mutex poisoned");
        let mut stmt = guard.prepare("SELECT name,revision,config FROM networks ORDER BY name")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        rows.map(|row| {
            let (n, r, c) = row?;
            let cfg = serde_json::from_str(&c).map_err(|e| StoreError::Stored(e.to_string()))?;
            Ok((n, r, cfg))
        })
        .collect()
    }

    pub fn get_network(&self, name: &str) -> Result<(i64, NetworkConfig), StoreError> {
        let guard = self.0.lock().expect("database mutex poisoned");
        let row: Option<(i64, String)> = guard
            .query_row(
                "SELECT revision,config FROM networks WHERE name=?1",
                [name],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((rev, cfg)) => Ok((
                rev,
                serde_json::from_str(&cfg).map_err(|e| StoreError::Stored(e.to_string()))?,
            )),
            None => Err(StoreError::NotFound(name.into())),
        }
    }

    /// Record this network's approval to peer with `peer`. The relationship stays
    /// pending until each network has independently approved it.
    pub fn approve_network_peering(
        &self,
        network: &str,
        peer: &str,
    ) -> Result<NetworkPeering, StoreError> {
        self.approve_network_peering_with_operation(network, peer)
            .map(|(peering, _, _, _)| peering)
    }

    pub fn approve_network_peering_with_operation(
        &self,
        network: &str,
        peer: &str,
    ) -> Result<(NetworkPeering, String, i64, i64), StoreError> {
        if network == peer {
            return Err(StoreError::SelfPeering);
        }
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let local = load_network_config(&tx, network)?;
        let remote = load_network_config(&tx, peer)?;
        if local.subnets.iter().any(|left| {
            remote
                .subnets
                .iter()
                .any(|right| ipnet_overlaps(left.cidr, right.cidr))
        }) {
            return Err(StoreError::PeerPrefixOverlap);
        }
        let (a, b, local_is_a) = ordered_pair(network, peer);
        let peering_exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM network_peerings WHERE network_a=?1 AND network_b=?2)",
            params![a, b],
            |row| row.get(0),
        )?;
        validate_peer_policy_subnets(&tx, &local, &remote, None, peering_exists)?;
        validate_peer_policy_subnets(&tx, &remote, &local, None, peering_exists)?;
        tx.execute(
            "INSERT INTO network_peerings(network_a,network_b,approved_a,approved_b) VALUES(?1,?2,?3,?4) ON CONFLICT(network_a,network_b) DO UPDATE SET approved_a=CASE WHEN ?5 THEN 1 ELSE network_peerings.approved_a END, approved_b=CASE WHEN ?5 THEN network_peerings.approved_b ELSE 1 END",
            params![a, b, local_is_a, !local_is_a, local_is_a],
        )?;
        let local_revision: i64 = tx.query_row(
            "UPDATE networks SET revision=revision+1,updated_at=CURRENT_TIMESTAMP WHERE name=?1 RETURNING revision",
            [network],
            |row| row.get(0),
        )?;
        let peer_revision: i64 = tx.query_row(
            "UPDATE networks SET revision=revision+1,updated_at=CURRENT_TIMESTAMP WHERE name=?1 RETURNING revision",
            [peer],
            |row| row.get(0),
        )?;
        let operation_id = create_operation_tx_for_targets(
            &tx,
            network,
            local_revision,
            "peering.approve",
            &[network.to_owned(), peer.to_owned()],
        )?;
        let public_operation_id: String = tx.query_row(
            "SELECT public_id FROM operations WHERE id=?1",
            [operation_id],
            |row| row.get(0),
        )?;
        let (approved_a, approved_b): (bool, bool) = tx.query_row(
            "SELECT approved_a,approved_b FROM network_peerings WHERE network_a=?1 AND network_b=?2",
            params![a,b],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        tx.commit()?;
        Ok((
            NetworkPeering {
                network: network.into(),
                peer: peer.into(),
                approved_by_network: if local_is_a { approved_a } else { approved_b },
                approved_by_peer: if local_is_a { approved_b } else { approved_a },
                active: approved_a && approved_b,
            },
            public_operation_id,
            local_revision,
            peer_revision,
        ))
    }

    pub fn network_peerings(&self, network: &str) -> Result<Vec<NetworkPeering>, StoreError> {
        self.get_network(network)?;
        let guard = self.0.lock().expect("database mutex poisoned");
        let mut stmt = guard.prepare(
            "SELECT network_a,network_b,approved_a,approved_b FROM network_peerings WHERE network_a=?1 OR network_b=?1 ORDER BY network_a,network_b",
        )?;
        let mut peerings = Vec::new();
        for row in stmt.query_map([network], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, bool>(2)?,
                row.get::<_, bool>(3)?,
            ))
        })? {
            let (a, b, approved_a, approved_b) = row?;
            let local_is_a = network == a;
            peerings.push(NetworkPeering {
                network: network.into(),
                peer: if local_is_a { b } else { a },
                approved_by_network: if local_is_a { approved_a } else { approved_b },
                approved_by_peer: if local_is_a { approved_b } else { approved_a },
                active: approved_a && approved_b,
            });
        }
        Ok(peerings)
    }

    /// Either network can revoke the whole peering relationship immediately.
    pub fn revoke_network_peering(&self, network: &str, peer: &str) -> Result<(), StoreError> {
        self.revoke_network_peering_with_operation(network, peer)
            .map(|_| ())
    }

    pub fn revoke_network_peering_with_operation(
        &self,
        network: &str,
        peer: &str,
    ) -> Result<(String, i64, i64), StoreError> {
        let (a, b, _) = ordered_pair(network, peer);
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let local_revision: i64 = tx.query_row(
            "UPDATE networks SET revision=revision+1,updated_at=CURRENT_TIMESTAMP WHERE name=?1 RETURNING revision",
            [network],
            |row| row.get(0),
        )?;
        let peer_revision: i64 = tx.query_row(
            "UPDATE networks SET revision=revision+1,updated_at=CURRENT_TIMESTAMP WHERE name=?1 RETURNING revision",
            [peer],
            |row| row.get(0),
        )?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM network_peerings WHERE network_a=?1 AND network_b=?2)",
            params![a, b],
            |row| row.get(0),
        )?;
        if !exists {
            return Err(StoreError::PeeringNotFound {
                network: network.into(),
                peer: peer.into(),
            });
        }
        let operation_id = create_operation_tx_for_targets(
            &tx,
            network,
            local_revision,
            "peering.revoke",
            &[network.to_owned(), peer.to_owned()],
        )?;
        let public_operation_id: String = tx.query_row(
            "SELECT public_id FROM operations WHERE id=?1",
            [operation_id],
            |row| row.get(0),
        )?;
        tx.execute(
            "DELETE FROM network_peerings WHERE network_a=?1 AND network_b=?2",
            params![a, b],
        )?;
        tx.commit()?;
        Ok((public_operation_id, local_revision, peer_revision))
    }

    pub fn create_endpoint(
        &self,
        network: &str,
        subnet_name: &str,
        name: &str,
    ) -> Result<Endpoint, StoreError> {
        self.create_endpoint_with_acceptance(network, subnet_name, name)
            .map(|(endpoint, _)| endpoint)
    }

    /// Create an endpoint and return the monotonic instant immediately before its first write.
    pub fn create_endpoint_with_acceptance(
        &self,
        network: &str,
        subnet_name: &str,
        name: &str,
    ) -> Result<(Endpoint, Instant), StoreError> {
        self.create_endpoint_inner(network, subnet_name, name, None, random_endpoint_id)
    }

    /// Creates an endpoint only if the owning network still has `expected_revision`.
    pub fn create_endpoint_if_revision(
        &self,
        network: &str,
        subnet_name: &str,
        name: &str,
        expected_revision: i64,
    ) -> Result<Endpoint, StoreError> {
        self.create_endpoint_inner(
            network,
            subnet_name,
            name,
            Some(expected_revision),
            random_endpoint_id,
        )
        .map(|(endpoint, _)| endpoint)
    }

    fn create_endpoint_inner(
        &self,
        network: &str,
        subnet_name: &str,
        name: &str,
        expected_revision: Option<i64>,
        next_id: impl FnMut(&Connection) -> Result<String, StoreError>,
    ) -> Result<(Endpoint, Instant), StoreError> {
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let allocation = Self::allocate_endpoint(
            &tx,
            network,
            subnet_name,
            name,
            expected_revision,
            next_id,
            None,
        )?;
        tx.commit()?;
        Ok(allocation)
    }

    /// Neither the endpoint allocation nor its revision can commit without a durable cleanup intent.
    pub fn create_endpoint_for_run(
        &self,
        network: &str,
        subnet: &str,
        name: &str,
        invocation_id: String,
    ) -> Result<RunSession, StoreError> {
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (endpoint, _) =
            Self::allocate_endpoint(&tx, network, subnet, name, None, random_endpoint_id, None)?;
        let session = RunSession {
            invocation_id,
            endpoint,
            process: None,
        };
        Self::insert_run_session(&tx, &session)?;
        tx.commit()?;
        Ok(session)
    }

    /// Persist one libvirt network interface and its address in the same transaction.
    pub fn create_vm_endpoint(
        &self,
        network: &str,
        subnet: &str,
        name: &str,
        domain_uuid: &str,
        mac: &str,
        requested_address: Option<IpAddr>,
    ) -> Result<Endpoint, StoreError> {
        let vm = VmEndpointIdentity {
            domain_uuid: normalize_hex_groups(domain_uuid, '-', &[8, 4, 4, 4, 12])
                .ok_or(StoreError::InvalidVmDomainUuid)?,
            mac: normalize_hex_groups(mac, ':', &[2; 6]).ok_or(StoreError::InvalidVmMac)?,
            requested_address,
        };
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (endpoint, _) = Self::allocate_endpoint(
            &tx,
            network,
            subnet,
            name,
            None,
            random_endpoint_id,
            Some(&vm),
        )?;
        tx.commit()?;
        Ok(endpoint)
    }

    fn allocate_endpoint(
        tx: &rusqlite::Transaction<'_>,
        network: &str,
        subnet_name: &str,
        name: &str,
        expected_revision: Option<i64>,
        mut next_id: impl FnMut(&Connection) -> Result<String, StoreError>,
        vm: Option<&VmEndpointIdentity>,
    ) -> Result<(Endpoint, Instant), StoreError> {
        vnet_core::validate_name(name)?;
        let row: Option<(i64, String)> = tx
            .query_row(
                "SELECT revision,config FROM networks WHERE name=?1",
                [network],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (current, cfg_raw) = row.ok_or_else(|| StoreError::NotFound(network.into()))?;
        check_revision(network, current, expected_revision)?;
        let cfg: NetworkConfig =
            serde_json::from_str(&cfg_raw).map_err(|e| StoreError::Stored(e.to_string()))?;
        let subnet: IpNet = cfg
            .subnets
            .iter()
            .find(|s| s.name == subnet_name)
            .map(|s| s.cidr)
            .ok_or_else(|| StoreError::SubnetNotFound {
                network: network.into(),
                subnet: subnet_name.into(),
            })?;
        let existing: Option<(Endpoint, bool)> = tx
            .query_row(
                "SELECT id,network,subnet,name,address,attachment,mac,domain_uuid,address_requested
                 FROM endpoints WHERE network=?1 AND name=?2",
                params![network, name],
                |r| Ok((map_endpoint(r)?, r.get(8)?)),
            )
            .optional()?;
        if let Some((endpoint, address_requested)) = existing {
            if let Some(vm) = vm
                && endpoint.attachment == EndpointAttachment::VmTap
                && endpoint.subnet == subnet_name
                && endpoint.mac.as_deref() == Some(&vm.mac)
                && endpoint.domain_uuid.as_deref() == Some(&vm.domain_uuid)
                && address_requested.then_some(endpoint.address) == vm.requested_address
            {
                return Ok((endpoint, Instant::now()));
            }
            return Err(StoreError::EndpointExists(name.into()));
        }
        if pending_endpoint(tx, network, name)?.is_some() {
            return Err(StoreError::EndpointDeletionPending(name.to_owned()));
        }
        if let Some(vm) = vm
            && (vm_identity_reserved(tx, network, &vm.mac, Some(&vm.domain_uuid))?
                || tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM docker_address_leases WHERE network=?1 AND endpoint_mac=?2)",
                    params![network, vm.mac],
                    |r| r.get::<_, bool>(0),
                )?)
        {
            return Err(StoreError::VmEndpointIdentityConflict {
                network: network.into(),
                domain_uuid: vm.domain_uuid.clone(),
                mac: vm.mac.clone(),
            });
        }
        ensure_endpoint_capacity(tx, network)?;
        let mut used = std::collections::HashSet::new();
        let mut stmt = tx.prepare(
            "SELECT address FROM endpoints WHERE network=?1 AND subnet=?2
             UNION SELECT address FROM docker_address_leases WHERE network=?1 AND subnet=?2",
        )?;
        for row in stmt.query_map(params![network, subnet_name], |r| r.get::<_, String>(0))? {
            used.insert(IpAddr::from_str(&row?).map_err(|e| StoreError::Stored(e.to_string()))?);
        }
        drop(stmt);
        let vm_gateway = vm.map(|_| docker_gateway_address(subnet));
        let is_available = |address: &IpAddr| {
            !used.contains(address)
                && vm_gateway.is_none_or(|gateway| {
                    *address != gateway && is_assignable_host(*address, subnet)
                })
        };
        let requested_address = vm.and_then(|vm| vm.requested_address);
        let address = match requested_address {
            Some(address) if is_available(&address) => address,
            Some(address) => {
                return Err(StoreError::VmEndpointAddressUnavailable {
                    address,
                    subnet: subnet_name.into(),
                });
            }
            // Reserve the first usable address for the network's isolated router.
            None => subnet
                .hosts()
                .skip(1)
                .find(is_available)
                .ok_or_else(|| StoreError::Exhausted(subnet_name.into()))?,
        };
        // A fresh identity also distinguishes workloads that reuse a deleted name.
        let id = if address.is_ipv4() {
            let used_slots = used_ipv4_transit_slots(tx, network)?;
            select_ipv4_endpoint_id(network, &used_slots, || next_id(tx))?
        } else {
            next_id(tx)?
        };
        let (attachment, stored_attachment, mac, domain_uuid) = match vm {
            Some(vm) => (
                EndpointAttachment::VmTap,
                "vm_tap",
                Some(vm.mac.clone()),
                Some(vm.domain_uuid.clone()),
            ),
            None => (EndpointAttachment::Namespace, "namespace", None, None),
        };
        let accepted_at = Instant::now();
        tx.execute(
            "INSERT INTO endpoints(id,network,subnet,name,address,attachment,mac,domain_uuid,address_requested)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![id, network, subnet_name, name, address.to_string(), stored_attachment, mac, domain_uuid, requested_address.is_some()],
        )?;
        let revision: i64 = tx.query_row(
            "UPDATE networks SET revision=revision+1,updated_at=CURRENT_TIMESTAMP WHERE name=?1 RETURNING revision",
            [network],
            |row| row.get(0),
        )?;
        create_operation_tx(tx, network, revision, "endpoint.create")?;
        Ok((
            Endpoint {
                id,
                network: network.into(),
                subnet: subnet_name.into(),
                name: name.into(),
                address,
                attachment,
                mac,
                domain_uuid,
            },
            accepted_at,
        ))
    }

    pub fn endpoints(&self, network: Option<&str>) -> Result<Vec<Endpoint>, StoreError> {
        let guard = self.0.lock().expect("database mutex poisoned");
        let mut out = Vec::new();
        if let Some(network) = network {
            let mut stmt = guard.prepare("SELECT id,network,subnet,name,address,attachment,mac,domain_uuid FROM endpoints WHERE network=?1 ORDER BY name")?;
            for r in stmt.query_map([network], map_endpoint)? {
                out.push(r?);
            }
        } else {
            let mut stmt = guard.prepare(
                "SELECT id,network,subnet,name,address,attachment,mac,domain_uuid FROM endpoints ORDER BY network,name",
            )?;
            for r in stmt.query_map([], map_endpoint)? {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn bind_docker_network_mapping(
        &self,
        docker_network_id: &str,
        network: &str,
        subnet: &str,
    ) -> Result<(), StoreError> {
        validate_docker_id(docker_network_id, "network")?;
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        configured_subnet(&tx, network, subnet)?;
        tx.execute(
            "INSERT INTO docker_network_mappings(docker_network_id,network,subnet,pool_id) VALUES(?1,?2,?3,NULL)
             ON CONFLICT(docker_network_id) DO NOTHING",
            params![docker_network_id, network, subnet],
        )?;
        let existing: (String, String) = tx.query_row(
            "SELECT network,subnet FROM docker_network_mappings WHERE docker_network_id=?1",
            [docker_network_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if existing.0 != network || existing.1 != subnet {
            return Err(StoreError::DockerIpam(
                "Docker network ID is already bound to a different vNET subnet".into(),
            ));
        }
        tx.commit()?;
        Ok(())
    }

    /// A new token is returned for every Docker RequestPool invocation. Tokens
    /// are durable because Docker may retry later with the exact pool ID.
    pub fn request_docker_pool(
        &self,
        network: &str,
        subnet_name: &str,
        family: i32,
    ) -> Result<DockerPool, StoreError> {
        if family != 4 && family != 6 {
            return Err(StoreError::DockerIpam(
                "address family must be 4 or 6".into(),
            ));
        }
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let cidr = configured_subnet(&tx, network, subnet_name)?;
        if (family == 4) != matches!(cidr, IpNet::V4(_)) {
            return Err(StoreError::DockerIpam(
                "requested address family does not match subnet".into(),
            ));
        }
        let pool_id = format!("vnet-{}", random_endpoint_id(&tx)?);
        tx.execute(
            "INSERT INTO docker_ipam_pools(pool_id,network,subnet,family) VALUES(?1,?2,?3,?4)",
            params![pool_id, network, subnet_name, family],
        )?;
        tx.commit()?;
        Ok(DockerPool {
            pool_id,
            network: network.into(),
            subnet: subnet_name.into(),
            family,
        })
    }

    pub fn release_docker_pool(&self, pool_id: &str) -> Result<(), StoreError> {
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM docker_ipam_pools WHERE pool_id=?1)",
            [pool_id],
            |r| r.get(0),
        )?;
        if !exists {
            tx.commit()?;
            return Ok(());
        }
        let leases: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM docker_address_leases WHERE pool_id=?1)",
            [pool_id],
            |r| r.get(0),
        )?;
        if leases {
            return Err(StoreError::DockerPoolInUse(pool_id.into()));
        }
        tx.execute(
            "UPDATE docker_network_mappings SET pool_id=NULL WHERE pool_id=?1",
            [pool_id],
        )?;
        tx.execute("DELETE FROM docker_ipam_pools WHERE pool_id=?1", [pool_id])?;
        tx.commit()?;
        Ok(())
    }

    pub fn docker_pool(&self, pool_id: &str) -> Result<DockerPool, StoreError> {
        let guard = self.0.lock().expect("database mutex poisoned");
        docker_pool_in_tx(&guard, pool_id)
    }

    pub fn docker_network_pool(&self, docker_network_id: &str) -> Result<DockerPool, StoreError> {
        validate_docker_id(docker_network_id, "network")?;
        let guard = self.0.lock().expect("database mutex poisoned");
        let pool_id: Option<String> = guard
            .query_row(
                "SELECT pool_id FROM docker_network_mappings WHERE docker_network_id=?1",
                [docker_network_id],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        docker_pool_in_tx(
            &guard,
            &pool_id
                .ok_or_else(|| StoreError::DockerIpam("Docker network has no bound pool".into()))?,
        )
    }

    pub fn delete_docker_network_mapping(&self, docker_network_id: &str) -> Result<(), StoreError> {
        validate_docker_id(docker_network_id, "network")?;
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mapped: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM docker_network_mappings WHERE docker_network_id=?1)",
            [docker_network_id],
            |r| r.get(0),
        )?;
        if mapped {
            let active: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM docker_endpoint_mappings d JOIN endpoints e ON e.id=d.endpoint_id WHERE d.docker_network_id=?1)
                 OR EXISTS(SELECT 1 FROM docker_endpoint_mappings d JOIN removed_endpoints r ON r.id=d.endpoint_id WHERE d.docker_network_id=?1)
                 OR EXISTS(SELECT 1 FROM docker_network_mappings m JOIN docker_address_leases l ON l.network=m.network AND l.subnet=m.subnet WHERE m.docker_network_id=?1)",
                [docker_network_id],
                |r| r.get(0),
            )?;
            if active {
                return Err(StoreError::DockerIpam(
                    "Docker network mapping still has endpoint cleanup state".into(),
                ));
            }
        }
        tx.execute(
            "DELETE FROM docker_network_mappings WHERE docker_network_id=?1",
            [docker_network_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn request_docker_address(
        &self,
        pool_id: &str,
        requested: Option<IpAddr>,
        endpoint_mac: &str,
    ) -> Result<DockerAddressLease, StoreError> {
        let endpoint_mac = normalize_mac(endpoint_mac)?;
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (network, subnet_name, family): (String, String, i32) = tx
            .query_row(
                "SELECT network,subnet,family FROM docker_ipam_pools WHERE pool_id=?1",
                [pool_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .ok_or_else(|| StoreError::DockerIpam("unknown pool token".into()))?;
        let cidr = configured_subnet(&tx, &network, &subnet_name)?;
        let existing: Option<(String, Option<String>, bool)> = tx
            .query_row(
                "SELECT address,endpoint_id,release_requested FROM docker_address_leases WHERE pool_id=?1 AND endpoint_mac=?2",
                params![pool_id, endpoint_mac],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((address, endpoint_id, release_requested)) = existing {
            if release_requested {
                return Err(StoreError::DockerIpam(
                    "endpoint MAC lease is pending release".into(),
                ));
            }
            let address =
                IpAddr::from_str(&address).map_err(|e| StoreError::Stored(e.to_string()))?;
            if requested.is_some_and(|requested| requested != address) {
                return Err(StoreError::DockerIpam(
                    "MAC retry requested a different address".into(),
                ));
            }
            tx.commit()?;
            return Ok(DockerAddressLease {
                pool_id: pool_id.into(),
                network,
                subnet: subnet_name,
                address,
                endpoint_mac,
                endpoint_id,
            });
        }
        if vm_identity_reserved(&tx, &network, &endpoint_mac, None)? {
            return Err(StoreError::DockerIpam(
                "endpoint MAC is reserved by a VM endpoint".into(),
            ));
        }
        let router = Some(docker_gateway_address(cidr));
        let address = if let Some(address) = requested {
            if (family == 4) != address.is_ipv4()
                || vnet_core::address_in_subnet(address, cidr).is_err()
                || Some(address) == router
                || !is_assignable_host(address, cidr)
            {
                return Err(StoreError::DockerIpam(
                    "requested address is outside the pool or reserved".into(),
                ));
            }
            address
        } else {
            let hosts = docker_address_hosts(cidr);
            let mut selected = None;
            for candidate in hosts {
                if !docker_address_in_use(&tx, &network, candidate)? {
                    selected = Some(candidate);
                    break;
                }
            }
            selected.ok_or_else(|| StoreError::Exhausted(subnet_name.clone()))?
        };
        if docker_address_in_use(&tx, &network, address)? {
            return Err(StoreError::DockerIpam(
                "address is already allocated".into(),
            ));
        }
        tx.execute(
            "INSERT INTO docker_address_leases(pool_id,network,subnet,address,endpoint_mac) VALUES(?1,?2,?3,?4,?5)",
            params![pool_id, network, subnet_name, address.to_string(), endpoint_mac],
        )?;
        tx.commit()?;
        Ok(DockerAddressLease {
            pool_id: pool_id.into(),
            network,
            subnet: subnet_name,
            address,
            endpoint_mac,
            endpoint_id: None,
        })
    }

    pub fn release_docker_address(&self, pool_id: &str, address: IpAddr) -> Result<(), StoreError> {
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let lease: Option<Option<String>> = tx
            .query_row(
                "SELECT endpoint_id FROM docker_address_leases WHERE pool_id=?1 AND address=?2",
                params![pool_id, address.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        if matches!(lease, Some(Some(_))) {
            tx.execute(
                "UPDATE docker_address_leases SET release_requested=1 WHERE pool_id=?1 AND address=?2",
                params![pool_id, address.to_string()],
            )?;
            tx.commit()?;
            return Ok(());
        }
        tx.execute(
            "DELETE FROM docker_address_leases WHERE pool_id=?1 AND address=?2",
            params![pool_id, address.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn create_docker_endpoint(
        &self,
        docker_network_id: &str,
        docker_endpoint_id: &str,
        endpoint_mac: &str,
        address: IpAddr,
    ) -> Result<Endpoint, StoreError> {
        validate_docker_id(docker_network_id, "network")?;
        validate_docker_id(docker_endpoint_id, "endpoint")?;
        let endpoint_mac = normalize_mac(endpoint_mac)?;
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing_id: Option<String> = tx
            .query_row(
                "SELECT endpoint_id FROM docker_endpoint_mappings WHERE docker_network_id=?1 AND docker_endpoint_id=?2",
                params![docker_network_id, docker_endpoint_id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(existing_id) = existing_id {
            let active = tx
                .query_row(
                    "SELECT id,network,subnet,name,address,attachment,mac,domain_uuid FROM endpoints WHERE id=?1",
                    [&existing_id],
                    map_endpoint,
                )
                .optional()?;
            let Some(endpoint) = active else {
                return Err(StoreError::DockerIpam(
                    "Docker endpoint cleanup is pending for this identity".into(),
                ));
            };
            let existing_lease: Option<(String, bool)> = tx
                .query_row(
                    "SELECT endpoint_mac,release_requested FROM docker_address_leases WHERE endpoint_id=?1",
                    [&existing_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if endpoint.address != address
                || existing_lease
                    .as_ref()
                    .is_none_or(|(mac, release_requested)| {
                        mac != &endpoint_mac || *release_requested
                    })
            {
                return Err(StoreError::DockerEndpointMappingConflict {
                    network: docker_network_id.into(),
                    endpoint: docker_endpoint_id.into(),
                });
            }
            tx.commit()?;
            return Ok(endpoint);
        }
        let (network, subnet): (String, String) = tx
            .query_row(
                "SELECT network,subnet FROM docker_network_mappings WHERE docker_network_id=?1",
                [docker_network_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| StoreError::DockerIpam("unknown Docker network mapping".into()))?;
        let leases: Vec<(String, String, bool)> = {
            let mut stmt = tx.prepare(
                "SELECT subnet,endpoint_mac,release_requested FROM docker_address_leases WHERE network=?1 AND address=?2 AND endpoint_id IS NULL",
            )?;
            stmt.query_map(params![network, address.to_string()], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<Result<_, _>>()?
        };
        let lease = leases
            .into_iter()
            .find(|(lease_subnet, lease_mac, release_requested)| {
                lease_subnet == &subnet && lease_mac == &endpoint_mac && !release_requested
            });
        let Some((lease_subnet, lease_mac, release_requested)) = lease else {
            return Err(StoreError::DockerIpam(
                "address has no pending lease".into(),
            ));
        };
        if lease_subnet != subnet || lease_mac != endpoint_mac || release_requested {
            return Err(StoreError::DockerIpam(
                "address lease subnet or MAC does not match".into(),
            ));
        }
        let (revision, raw): (i64, String) = tx
            .query_row(
                "SELECT revision,config FROM networks WHERE name=?1",
                [&network],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(network.clone()))?;
        let cfg: NetworkConfig =
            serde_json::from_str(&raw).map_err(|e| StoreError::Stored(e.to_string()))?;
        let cidr = cfg
            .subnets
            .iter()
            .find(|s| s.name == subnet)
            .map(|s| s.cidr)
            .ok_or_else(|| StoreError::SubnetNotFound {
                network: network.clone(),
                subnet: subnet.clone(),
            })?;
        if vnet_core::address_in_subnet(address, cidr).is_err() {
            return Err(StoreError::DockerIpam(
                "leased address is outside configured subnet".into(),
            ));
        }
        ensure_endpoint_capacity(&tx, &network)?;
        let id = if address.is_ipv4() {
            let used_slots = used_ipv4_transit_slots(&tx, &network)?;
            select_ipv4_endpoint_id(&network, &used_slots, || random_endpoint_id(&tx))?
        } else {
            random_endpoint_id(&tx)?
        };
        let name = format!("docker-{id}");
        tx.execute("INSERT INTO endpoints(id,network,subnet,name,address,attachment) VALUES(?1,?2,?3,?4,?5,'docker')", params![id,network,subnet,name,address.to_string()])?;
        tx.execute("INSERT INTO docker_endpoint_mappings(docker_network_id,docker_endpoint_id,endpoint_id) VALUES(?1,?2,?3)", params![docker_network_id,docker_endpoint_id,id])?;
        tx.execute("UPDATE docker_address_leases SET endpoint_id=?1 WHERE network=?2 AND address=?3 AND endpoint_id IS NULL", params![id,network,address.to_string()])?;
        tx.execute(
            "UPDATE networks SET revision=?2,updated_at=CURRENT_TIMESTAMP WHERE name=?1",
            params![network, revision + 1],
        )?;
        create_operation_tx(&tx, &network, revision + 1, "endpoint.create")?;
        tx.commit()?;
        Ok(Endpoint {
            id,
            network,
            subnet,
            name,
            address,
            attachment: vnet_core::EndpointAttachment::Docker,
            mac: None,
            domain_uuid: None,
        })
    }

    /// Retire Docker identity and its bound address lease after exact dataplane cleanup.
    pub fn acknowledge_docker_endpoint_cleanup(
        &self,
        docker_network_id: &str,
        docker_endpoint_id: &str,
        endpoint_id: &str,
    ) -> Result<(), StoreError> {
        validate_docker_id(docker_network_id, "network")?;
        validate_docker_id(docker_endpoint_id, "endpoint")?;
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mapped: Option<String> = tx
            .query_row(
                "SELECT endpoint_id FROM docker_endpoint_mappings WHERE docker_network_id=?1 AND docker_endpoint_id=?2",
                params![docker_network_id, docker_endpoint_id],
                |r| r.get(0),
            )
            .optional()?;
        match mapped {
            None => {
                tx.commit()?;
                return Ok(());
            }
            Some(mapped_id) if mapped_id != endpoint_id => {
                return Err(StoreError::DockerEndpointMappingConflict {
                    network: docker_network_id.into(),
                    endpoint: docker_endpoint_id.into(),
                });
            }
            Some(_) => {}
        }
        let active: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM endpoints WHERE id=?1)",
            [endpoint_id],
            |r| r.get(0),
        )?;
        if active {
            return Err(StoreError::DockerIpam(
                "endpoint cleanup cannot be acknowledged while the exact endpoint remains active"
                    .into(),
            ));
        }
        tx.execute(
            "DELETE FROM docker_endpoint_mappings WHERE docker_network_id=?1 AND docker_endpoint_id=?2 AND endpoint_id=?3",
            params![docker_network_id, docker_endpoint_id, endpoint_id],
        )?;
        let release_requested: Option<bool> = tx
            .query_row(
                "SELECT release_requested FROM docker_address_leases WHERE endpoint_id=?1",
                [endpoint_id],
                |r| r.get(0),
            )
            .optional()?;
        if release_requested == Some(true) {
            tx.execute(
                "DELETE FROM docker_address_leases WHERE endpoint_id=?1",
                [endpoint_id],
            )?;
        } else {
            tx.execute(
                "UPDATE docker_address_leases SET endpoint_id=NULL WHERE endpoint_id=?1",
                [endpoint_id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Bind Docker's opaque endpoint identity to one active Docker-attached vNET endpoint.
    /// Replaying the same binding is idempotent; a Docker ID cannot be rebound to a
    /// different vNET incarnation.
    pub fn bind_docker_endpoint_mapping(
        &self,
        docker_network_id: &str,
        docker_endpoint_id: &str,
        endpoint_id: &str,
    ) -> Result<Endpoint, StoreError> {
        validate_docker_id(docker_network_id, "network")?;
        validate_docker_id(docker_endpoint_id, "endpoint")?;
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let endpoint = tx
            .query_row(
                "SELECT id,network,subnet,name,address,attachment,mac,domain_uuid FROM endpoints WHERE id=?1",
                [endpoint_id],
                map_endpoint,
            )
            .optional()?
            .ok_or_else(|| StoreError::DockerEndpointNotFound {
                network: docker_network_id.into(),
                endpoint: docker_endpoint_id.into(),
            })?;
        if endpoint.attachment != vnet_core::EndpointAttachment::Docker {
            return Err(StoreError::DockerEndpointMappingConflict {
                network: docker_network_id.into(),
                endpoint: docker_endpoint_id.into(),
            });
        }
        tx.execute(
            "INSERT INTO docker_endpoint_mappings(docker_network_id,docker_endpoint_id,endpoint_id) VALUES(?1,?2,?3) ON CONFLICT(docker_network_id,docker_endpoint_id) DO NOTHING",
            params![docker_network_id, docker_endpoint_id, endpoint_id],
        )?;
        let bound_id: String = tx.query_row(
            "SELECT endpoint_id FROM docker_endpoint_mappings WHERE docker_network_id=?1 AND docker_endpoint_id=?2",
            params![docker_network_id, docker_endpoint_id],
            |row| row.get(0),
        )?;
        if bound_id != endpoint_id {
            return Err(StoreError::DockerEndpointMappingConflict {
                network: docker_network_id.into(),
                endpoint: docker_endpoint_id.into(),
            });
        }
        tx.commit()?;
        Ok(endpoint)
    }

    /// Resolve an endpoint by Docker's durable IDs, including a pending removal snapshot.
    pub fn docker_endpoint(
        &self,
        docker_network_id: &str,
        docker_endpoint_id: &str,
    ) -> Result<Endpoint, StoreError> {
        validate_docker_id(docker_network_id, "network")?;
        validate_docker_id(docker_endpoint_id, "endpoint")?;
        let guard = self.0.lock().expect("database mutex poisoned");
        guard
            .query_row(
                "SELECT e.id,e.network,e.subnet,e.name,e.address,e.attachment,e.mac,e.domain_uuid
                 FROM docker_endpoint_mappings d JOIN endpoints e ON e.id=d.endpoint_id
                 WHERE d.docker_network_id=?1 AND d.docker_endpoint_id=?2
                 UNION ALL
                 SELECT json_extract(r.endpoint,'$.id'),json_extract(r.endpoint,'$.network'),
                        json_extract(r.endpoint,'$.subnet'),json_extract(r.endpoint,'$.name'),
                        json_extract(r.endpoint,'$.address'),json_extract(r.endpoint,'$.attachment'),
                        json_extract(r.endpoint,'$.mac'),json_extract(r.endpoint,'$.domain_uuid')
                 FROM docker_endpoint_mappings d JOIN removed_endpoints r ON r.id=d.endpoint_id
                 WHERE d.docker_network_id=?1 AND d.docker_endpoint_id=?2
                   AND NOT EXISTS (SELECT 1 FROM endpoints e WHERE e.id=d.endpoint_id)
                 LIMIT 1",
                params![docker_network_id, docker_endpoint_id],
                map_endpoint,
            )
            .optional()?
            .ok_or_else(|| StoreError::DockerEndpointNotFound {
                network: docker_network_id.into(),
                endpoint: docker_endpoint_id.into(),
            })
    }

    pub fn remove_endpoint(&self, network: &str, name: &str) -> Result<Endpoint, StoreError> {
        self.remove_endpoint_inner(network, name, None, false)
    }

    /// Retry a pending teardown using its persisted endpoint snapshot.
    pub fn request_endpoint_removal(
        &self,
        network: &str,
        name: &str,
    ) -> Result<Endpoint, StoreError> {
        self.remove_endpoint_inner(network, name, None, true)
    }

    pub fn remove_endpoint_if_revision(
        &self,
        network: &str,
        name: &str,
        expected_revision: i64,
    ) -> Result<Endpoint, StoreError> {
        self.remove_endpoint_inner(network, name, Some(expected_revision), false)
    }

    fn remove_endpoint_inner(
        &self,
        network: &str,
        name: &str,
        expected_revision: Option<i64>,
        resume_pending: bool,
    ) -> Result<Endpoint, StoreError> {
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let endpoint =
            Self::remove_endpoint_tx(&tx, network, name, expected_revision, resume_pending)?;
        tx.commit()?;
        Ok(endpoint)
    }

    /// Remove only this particular allocation. A replacement using the old
    /// network/name is never included in an earlier workload's cleanup.
    pub fn request_removal_if_incarnation(&self, endpoint: &Endpoint) -> Result<bool, StoreError> {
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: Option<String> = tx
            .query_row(
                "SELECT id FROM endpoints WHERE network=?1 AND name=?2",
                params![endpoint.network, endpoint.name],
                |r| r.get(0),
            )
            .optional()?;
        if current.as_deref() == Some(&endpoint.id) {
            Self::remove_endpoint_tx(&tx, &endpoint.network, &endpoint.name, None, false)?;
            tx.commit()?;
            return Ok(true);
        }
        Ok(current.is_none()
            && pending_endpoint(&tx, &endpoint.network, &endpoint.name)?
                .is_some_and(|removed| removed.id == endpoint.id))
    }

    fn remove_endpoint_tx(
        tx: &rusqlite::Transaction<'_>,
        network: &str,
        name: &str,
        expected_revision: Option<i64>,
        resume_pending: bool,
    ) -> Result<Endpoint, StoreError> {
        let current: Option<i64> = tx
            .query_row(
                "SELECT revision FROM networks WHERE name=?1",
                [network],
                |r| r.get(0),
            )
            .optional()?;
        let current = current.ok_or_else(|| StoreError::NotFound(network.into()))?;
        check_revision(network, current, expected_revision)?;
        let endpoint = tx
            .query_row(
                "SELECT id,network,subnet,name,address,attachment,mac,domain_uuid FROM endpoints WHERE network=?1 AND name=?2",
                params![network, name],
                map_endpoint,
            )
            .optional()?;
        let Some(endpoint) = endpoint else {
            if resume_pending && let Some(removed) = pending_endpoint(tx, network, name)? {
                return Ok(removed);
            }
            return Err(StoreError::EndpointNotFound {
                network: network.into(),
                name: name.into(),
            });
        };
        compact_acknowledged_retirements(tx, network, None)?;
        tx.execute(
            "UPDATE authority_assignments SET dirty=1,generation=generation+1
             WHERE network=?1",
            [network],
        )?;
        let revision: i64 = tx.query_row(
            "UPDATE networks SET revision=revision+1,updated_at=CURRENT_TIMESTAMP WHERE name=?1 RETURNING revision",
            [network],
            |row| row.get(0),
        )?;
        create_operation_tx(tx, network, revision, "endpoint.delete")?;
        let encoded =
            serde_json::to_string(&endpoint).map_err(|e| StoreError::Stored(e.to_string()))?;
        tx.execute(
            "INSERT OR REPLACE INTO agent_endpoint_retirements(node,network,id,endpoint)
            SELECT node,network,?2,?3 FROM authority_assignments WHERE network=?1",
            params![network, endpoint.id, encoded],
        )?;
        tx.execute(
            "INSERT INTO removed_endpoints(network,id,revision,endpoint) VALUES(?1,?2,?3,?4) ON CONFLICT(network,id) DO UPDATE SET revision=excluded.revision,endpoint=excluded.endpoint",
            params![network, endpoint.id, revision, encoded],
        )?;
        tx.execute(
            "DELETE FROM endpoints WHERE network=?1 AND name=?2",
            params![network, endpoint.name],
        )?;
        Ok(endpoint)
    }

    pub fn remove_network(&self, network: &str) -> Result<(), StoreError> {
        self.remove_network_inner(network, None, false).map(drop)
    }

    pub fn remove_network_if_revision(
        &self,
        network: &str,
        expected_revision: i64,
    ) -> Result<(), StoreError> {
        self.remove_network_inner(network, Some(expected_revision), false)
            .map(drop)
    }

    /// Persist deletion before touching the dataplane. A retry receives the same
    /// endpoint snapshot until the agent acknowledges this removal.
    pub fn request_network_removal(&self, network: &str) -> Result<RemovedState, StoreError> {
        self.remove_network_inner(network, None, true)
    }

    fn remove_network_inner(
        &self,
        network: &str,
        expected_revision: Option<i64>,
        resume_pending: bool,
    ) -> Result<RemovedState, StoreError> {
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let revision: Option<i64> = tx
            .query_row(
                "SELECT revision+1 FROM networks WHERE name=?1",
                [network],
                |row| row.get(0),
            )
            .optional()?;
        let Some(revision) = revision else {
            if resume_pending
                && let Some((revision, encoded)) = tx
                    .query_row(
                        "SELECT revision,endpoints FROM removed_networks WHERE name=?1",
                        [network],
                        |row| Ok((row.get(0)?, row.get::<_, String>(1)?)),
                    )
                    .optional()?
            {
                return Ok(RemovedState {
                    name: network.into(),
                    revision,
                    endpoints: serde_json::from_str(&encoded)
                        .map_err(|e| StoreError::Stored(e.to_string()))?,
                });
            }
            return Err(StoreError::NotFound(network.into()));
        };
        check_revision(network, revision - 1, expected_revision)?;
        compact_acknowledged_retirements(&tx, network, None)?;
        tx.execute(
            "UPDATE authority_assignments SET dirty=1,generation=generation+1 WHERE network=?1",
            [network],
        )?;
        let mut endpoints = Vec::new();
        {
            let mut stmt = tx.prepare("SELECT id,network,subnet,name,address,attachment,mac,domain_uuid FROM endpoints WHERE network=?1 ORDER BY name")?;
            for row in stmt.query_map([network], map_endpoint)? {
                endpoints.push(row?);
            }
        }
        {
            // Include endpoint teardowns still awaiting acknowledgment.
            let mut stmt =
                tx.prepare("SELECT endpoint FROM removed_endpoints WHERE network=?1 ORDER BY id")?;
            for row in stmt.query_map([network], |row| row.get::<_, String>(0))? {
                endpoints.push(
                    serde_json::from_str(&row?).map_err(|e| StoreError::Stored(e.to_string()))?,
                );
            }
        }
        let encoded =
            serde_json::to_string(&endpoints).map_err(|e| StoreError::Stored(e.to_string()))?;
        tx.execute(
            "INSERT OR REPLACE INTO agent_endpoint_retirements(node,network,id,endpoint)
            SELECT a.node,a.network,json_extract(e.value,'$.id'),e.value
            FROM authority_assignments a,json_each(?2) e WHERE a.network=?1",
            params![network, encoded],
        )?;
        tx.execute(
            "INSERT INTO removed_networks(name,revision,endpoints) VALUES(?1,?2,?3) ON CONFLICT(name) DO UPDATE SET revision=excluded.revision,endpoints=excluded.endpoints,updated_at=CURRENT_TIMESTAMP",
            params![network, revision, encoded],
        )?;
        create_operation_tx(&tx, network, revision, "network.delete")?;
        tx.execute(
            "DELETE FROM network_peerings WHERE network_a=?1 OR network_b=?1",
            [network],
        )?;
        tx.execute("DELETE FROM removed_endpoints WHERE network=?1", [network])?;
        tx.execute("DELETE FROM networks WHERE name=?1", [network])?;
        tx.commit()?;
        Ok(RemovedState {
            name: network.into(),
            revision,
            endpoints,
        })
    }

    pub fn desired_network_names(&self) -> Result<Vec<String>, StoreError> {
        let guard = self.0.lock().expect("database mutex poisoned");
        desired_names(&guard)
    }

    /// A single SQLite read transaction keeps config, endpoints and tombstones at one revision.
    pub fn desired_state(&self, network: &str) -> Result<Option<DesiredState>, StoreError> {
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction()?;
        let state = read_desired(&tx, network)?;
        tx.commit()?;
        Ok(state)
    }

    pub fn desired_states(&self) -> Result<Vec<DesiredState>, StoreError> {
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction()?;
        let mut states = Vec::new();
        for network in desired_names(&tx)? {
            if let Some(state) = read_desired(&tx, &network)? {
                states.push(state);
            }
        }
        tx.commit()?;
        Ok(states)
    }

    /// Record a lock acquisition failure against the revision still pending at
    /// the time of the write. An already-acknowledged deletion has no row.
    pub fn record_writer_failure(&self, network: &str, error: &str) -> Result<(), StoreError> {
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO reconciliation_status(network,desired_revision,observed_revision,status,error)
             SELECT name,revision,revision,'error',?2 FROM (
                SELECT name,revision FROM networks WHERE name=?1 UNION ALL
                SELECT name,revision FROM removed_networks WHERE name=?1
             ) WHERE true ON CONFLICT(network) DO UPDATE SET
                desired_revision=excluded.desired_revision, observed_revision=excluded.observed_revision,
                status=excluded.status, error=excluded.error, updated_at=CURRENT_TIMESTAMP",
            params![network,error],
        )?;
        let revision: Option<i64> = tx
            .query_row(
                "SELECT revision FROM networks WHERE name=?1 UNION ALL SELECT revision FROM removed_networks WHERE name=?1 LIMIT 1",
                [network],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(revision) = revision {
            let mut stmt = tx.prepare(
                "SELECT operation_id FROM operation_targets WHERE kind='local' AND network=?1 AND revision=?2 AND status IN ('pending','running','failed')",
            )?;
            let operation_ids = stmt
                .query_map(params![network, revision], |row| row.get::<_, i64>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            drop(stmt);
            tx.execute(
                "UPDATE operation_targets SET observed_revision=?3,status='failed',error=?4,updated_at=CURRENT_TIMESTAMP WHERE kind='local' AND network=?1 AND revision=?2 AND status IN ('pending','running','failed')",
                params![network, revision, revision, error],
            )?;
            for operation_id in operation_ids {
                refresh_operation_status(&tx, operation_id)?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn record_reconciliation(
        &self,
        network: &str,
        desired_revision: i64,
        observed_revision: i64,
        applied_revision: Option<i64>,
        status: &str,
        error: Option<&str>,
    ) -> Result<(), StoreError> {
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO reconciliation_status(network,desired_revision,observed_revision,applied_revision,status,error) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(network) DO UPDATE SET desired_revision=excluded.desired_revision,observed_revision=excluded.observed_revision,applied_revision=excluded.applied_revision,status=excluded.status,error=excluded.error,updated_at=CURRENT_TIMESTAMP",
            params![network, desired_revision, observed_revision, applied_revision, status, error],
        )?;
        let target_status = if matches!(status, "applied" | "removed")
            && applied_revision == Some(desired_revision)
        {
            "succeeded"
        } else if error.is_some() || matches!(status, "error" | "failed" | "degraded") {
            "failed"
        } else {
            "running"
        };
        let mut stmt = tx.prepare(
            "SELECT t.operation_id FROM operation_targets t WHERE t.network=?1 AND t.revision=?2 AND t.kind='local' AND t.status IN ('pending','running','failed')",
        )?;
        let operation_ids = stmt
            .query_map(params![network, desired_revision], |row| {
                row.get::<_, i64>(0)
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        tx.execute(
            "UPDATE operation_targets SET observed_revision=?3,applied_revision=?4,status=?5,error=?6,updated_at=CURRENT_TIMESTAMP WHERE kind='local' AND network=?1 AND revision=?2 AND status IN ('pending','running','failed')",
            params![network, desired_revision, observed_revision, applied_revision, target_status, error],
        )?;
        for operation_id in operation_ids {
            refresh_operation_status(&tx, operation_id)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn reconciliation_status(
        &self,
        network: &str,
    ) -> Result<Option<ReconciliationStatus>, StoreError> {
        let guard = self.0.lock().expect("database mutex poisoned");
        guard
            .query_row(
                "SELECT network,desired_revision,observed_revision,applied_revision,status,error FROM reconciliation_status WHERE network=?1",
                [network],
                |row| {
                    Ok(ReconciliationStatus {
                        network: row.get(0)?,
                        desired_revision: row.get(1)?,
                        observed_revision: row.get(2)?,
                        applied_revision: row.get(3)?,
                        status: row.get(4)?,
                        error: row.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Read the durable operation log newest-first. `before_id` is the opaque
    /// database cursor returned by the preceding page, not a public operation ID.
    pub fn operations(
        &self,
        network: Option<&str>,
        before_id: Option<i64>,
        limit: u16,
    ) -> Result<(Vec<Operation>, Option<i64>), StoreError> {
        if !(1..=200).contains(&limit) || before_id.is_some_and(|id| id <= 0) {
            return Err(StoreError::Stored("invalid operation pagination".into()));
        }
        if let Some(network) = network {
            validate_authority_text(network, "network")?;
        }
        let guard = self.0.lock().expect("database mutex poisoned");
        let mut stmt = guard.prepare(
            "SELECT id FROM operations WHERE (?1 IS NULL OR network=?1) AND (?2 IS NULL OR id<?2) ORDER BY id DESC LIMIT ?3",
        )?;
        let ids = stmt
            .query_map(params![network, before_id, i64::from(limit) + 1], |row| {
                row.get::<_, i64>(0)
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let has_more = ids.len() > usize::from(limit);
        let ids = ids.into_iter().take(usize::from(limit)).collect::<Vec<_>>();
        let next_cursor = if has_more { ids.last().copied() } else { None };
        let mut operations = Vec::with_capacity(ids.len());
        for id in ids {
            operations.push(read_operation(&guard, id)?);
        }
        Ok((operations, next_cursor))
    }

    pub fn operation(&self, public_id: &str) -> Result<Option<Operation>, StoreError> {
        if public_id.len() != 67
            || !public_id.starts_with("op_")
            || !public_id[3..].bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Ok(None);
        }
        let guard = self.0.lock().expect("database mutex poisoned");
        let id = guard
            .query_row(
                "SELECT id FROM operations WHERE public_id=?1",
                [public_id],
                |row| row.get::<_, i64>(0),
            )
            .optional()?;
        id.map(|id| read_operation(&guard, id)).transpose()
    }

    pub fn operation_id_for_revision(
        &self,
        network: &str,
        revision: i64,
    ) -> Result<Option<String>, StoreError> {
        let guard = self.0.lock().expect("database mutex poisoned");
        Ok(guard
            .query_row(
                "SELECT public_id FROM operations WHERE network=?1 AND revision=?2 ORDER BY id DESC LIMIT 1",
                params![network, revision],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn latest_operation_id(
        &self,
        network: &str,
        kind: &str,
    ) -> Result<Option<String>, StoreError> {
        let guard = self.0.lock().expect("database mutex poisoned");
        Ok(guard
            .query_row(
                "SELECT public_id FROM operations WHERE network=?1 AND kind=?2 ORDER BY id DESC LIMIT 1",
                params![network, kind],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn acknowledge_present(&self, network: &str, revision: i64) -> Result<(), StoreError> {
        let guard = self.0.lock().expect("database mutex poisoned");
        guard.execute(
            "DELETE FROM removed_endpoints WHERE network=?1 AND revision<=?2",
            params![network, revision],
        )?;
        Ok(())
    }

    pub fn acknowledge_removed(&self, network: &str, revision: i64) -> Result<(), StoreError> {
        let guard = self.0.lock().expect("database mutex poisoned");
        guard.execute(
            "DELETE FROM removed_networks WHERE name=?1 AND revision=?2",
            params![network, revision],
        )?;
        Ok(())
    }
}

fn create_operation_tx(
    tx: &Transaction<'_>,
    network: &str,
    revision: i64,
    kind: &str,
) -> Result<i64, StoreError> {
    create_operation_tx_with_targets(tx, network, revision, kind, None)
}

fn create_operation_tx_for_targets(
    tx: &Transaction<'_>,
    network: &str,
    revision: i64,
    kind: &str,
    targets: &[String],
) -> Result<i64, StoreError> {
    create_operation_tx_with_targets(tx, network, revision, kind, Some(targets))
}

fn create_operation_tx_with_targets(
    tx: &Transaction<'_>,
    network: &str,
    revision: i64,
    kind: &str,
    explicit_targets: Option<&[String]>,
) -> Result<i64, StoreError> {
    let mut random = [0u8; 32];
    OsRng.try_fill_bytes(&mut random)?;
    let public_id = format!(
        "op_{}",
        random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    tx.execute(
        "INSERT INTO operations(public_id,network,revision,kind) VALUES(?1,?2,?3,?4)",
        params![public_id, network, revision, kind],
    )?;
    let id = tx.last_insert_rowid();
    let mut affected_networks = std::collections::BTreeSet::from([network.to_owned()]);
    if let Some(explicit_targets) = explicit_targets {
        affected_networks.extend(explicit_targets.iter().cloned());
    } else {
        let mut stmt = tx.prepare(
            "SELECT CASE WHEN network_a=?1 THEN network_b ELSE network_a END FROM network_peerings WHERE (network_a=?1 OR network_b=?1) AND approved_a=1 AND approved_b=1",
        )?;
        for peer in stmt.query_map([network], |row| row.get::<_, String>(0))? {
            affected_networks.insert(peer?);
        }
    }
    for target_network in affected_networks {
        let target_revision = if target_network == network {
            revision
        } else {
            tx.query_row(
                "SELECT revision FROM networks WHERE name=?1",
                [&target_network],
                |row| row.get::<_, i64>(0),
            )?
        };
        tx.execute(
            "INSERT INTO operation_targets(operation_id,target_id,kind,network,revision,status) VALUES(?1,?2,'local',?3,?4,'pending')",
            params![id, format!("local:{target_network}"), target_network, target_revision],
        )?;
        supersede_older_operation_targets_tx(
            tx,
            id,
            &target_network,
            target_revision,
            "local",
            None,
        )?;
        let mut stmt = tx.prepare(
            "SELECT node,generation FROM authority_assignments WHERE network=?1 ORDER BY node",
        )?;
        let assignments = stmt
            .query_map([&target_network], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        for (node, generation) in assignments {
            tx.execute(
                "INSERT INTO operation_targets(operation_id,target_id,kind,network,revision,node,authority_generation,status) VALUES(?1,?2,'agent',?3,?4,?5,?6,'pending')",
                params![id, format!("agent:{target_network}:{node}"), target_network, target_revision, node, generation],
            )?;
            supersede_older_operation_targets_tx(
                tx,
                id,
                &target_network,
                target_revision,
                "agent",
                Some(&node),
            )?;
        }
    }
    tx.execute(
        "DELETE FROM operations WHERE id NOT IN (SELECT id FROM operations ORDER BY id DESC LIMIT ?1)",
        [MAX_RETAINED_OPERATIONS],
    )?;
    Ok(id)
}

fn supersede_older_operation_targets_tx(
    tx: &Transaction<'_>,
    current_operation: i64,
    network: &str,
    revision: i64,
    kind: &str,
    node: Option<&str>,
) -> Result<(), StoreError> {
    let mut stmt = tx.prepare(
        "SELECT operation_id FROM operation_targets WHERE operation_id<>?1 AND network=?2 AND revision<?3 AND kind=?4 AND node IS ?5 AND status IN ('pending','running')",
    )?;
    let operation_ids = stmt
        .query_map(
            params![current_operation, network, revision, kind, node],
            |row| row.get::<_, i64>(0),
        )?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    tx.execute(
        "UPDATE operation_targets SET status='superseded',error=NULL,updated_at=CURRENT_TIMESTAMP WHERE operation_id<>?1 AND network=?2 AND revision<?3 AND kind=?4 AND node IS ?5 AND status IN ('pending','running')",
        params![current_operation, network, revision, kind, node],
    )?;
    for operation_id in operation_ids {
        refresh_operation_status(tx, operation_id)?;
    }
    Ok(())
}

fn bind_operation_authority_revision(
    tx: &Transaction<'_>,
    node: &str,
    network: &str,
    generation: i64,
    revision: i64,
) -> Result<(), StoreError> {
    let mut stmt = tx.prepare(
        "SELECT t.operation_id FROM operation_targets t WHERE t.network=?1 AND t.kind='agent' AND t.node=?2 AND t.authority_generation=?3 AND t.authority_revision IS NULL",
    )?;
    let operation_ids = stmt
        .query_map(params![network, node, generation], |row| {
            row.get::<_, i64>(0)
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    tx.execute(
        "UPDATE operation_targets SET authority_revision=?4,updated_at=CURRENT_TIMESTAMP WHERE kind='agent' AND network=?1 AND node=?2 AND authority_generation=?3 AND authority_revision IS NULL",
        params![network, node, generation, revision],
    )?;
    for operation_id in operation_ids {
        refresh_operation_status(tx, operation_id)?;
    }
    Ok(())
}

fn read_operation(conn: &Connection, id: i64) -> Result<Operation, StoreError> {
    let mut operation = conn.query_row(
        "SELECT public_id,network,revision,kind,status,strftime('%Y-%m-%dT%H:%M:%SZ',created_at),strftime('%Y-%m-%dT%H:%M:%SZ',completed_at) FROM operations WHERE id=?1",
        [id],
        |row| {
            Ok(Operation {
                id: row.get(0)?,
                network: row.get(1)?,
                revision: row.get(2)?,
                kind: row.get(3)?,
                status: row.get(4)?,
                created_at: row.get(5)?,
                completed_at: row.get(6)?,
                targets: Vec::new(),
            })
        },
    )?;
    let mut stmt = conn.prepare(
        "SELECT kind,network,revision,node,authority_generation,authority_revision,observed_revision,applied_revision,status,error,strftime('%Y-%m-%dT%H:%M:%SZ',updated_at) FROM operation_targets WHERE operation_id=?1 ORDER BY kind,network,node",
    )?;
    operation.targets = stmt
        .query_map([id], |row| {
            Ok(OperationTarget {
                kind: row.get(0)?,
                network: row.get(1)?,
                revision: row.get(2)?,
                node: row.get(3)?,
                authority_generation: row.get(4)?,
                authority_revision: row.get(5)?,
                observed_revision: row.get(6)?,
                applied_revision: row.get(7)?,
                status: row.get(8)?,
                error: row.get(9)?,
                updated_at: row.get(10)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(operation)
}

fn refresh_operation_status(tx: &Transaction<'_>, operation_id: i64) -> Result<(), StoreError> {
    let (total, succeeded, failed, superseded, active): (i64, i64, i64, i64, i64) = tx.query_row(
        "SELECT COUNT(*),SUM(status='succeeded'),SUM(status='failed'),SUM(status='superseded'),SUM(status IN ('pending','running')) FROM operation_targets WHERE operation_id=?1",
        [operation_id],
        |row| Ok((row.get(0)?, row.get::<_, Option<i64>>(1)?.unwrap_or(0), row.get::<_, Option<i64>>(2)?.unwrap_or(0), row.get::<_, Option<i64>>(3)?.unwrap_or(0), row.get::<_, Option<i64>>(4)?.unwrap_or(0))),
    )?;
    let status = if total > 0 && succeeded == total {
        "succeeded"
    } else if active > 0 {
        if succeeded > 0 || failed > 0 {
            "running"
        } else {
            "pending"
        }
    } else if active == 0 && superseded > 0 && failed == 0 {
        "superseded"
    } else if succeeded > 0 && failed > 0 {
        "partially_succeeded"
    } else {
        "failed"
    };
    tx.execute(
        "UPDATE operations SET status=?2,completed_at=CASE WHEN ?2 IN ('succeeded','partially_succeeded','failed','superseded') THEN CASE WHEN status<>?2 THEN CURRENT_TIMESTAMP ELSE COALESCE(completed_at,CURRENT_TIMESTAMP) END ELSE NULL END WHERE id=?1",
        params![operation_id, status],
    )?;
    Ok(())
}

fn validate_authority_text(value: &str, field: &str) -> Result<(), StoreError> {
    if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
        return Err(StoreError::Stored(format!("invalid authority {field}")));
    }
    Ok(())
}

fn authority_snapshot(
    conn: &Connection,
    node: &str,
    network: &str,
    revision: i64,
) -> Result<Option<AuthoritySnapshot>, StoreError> {
    let row: Option<(String, String, String)> = conn.query_row(
        "SELECT controller,payload,digest FROM authority_snapshots WHERE node=?1 AND network=?2 AND revision=?3",
        params![node,network,revision],
        |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
    ).optional()?;
    row.map(|(controller, payload, digest)| {
        let actual = format!("{:x}", Sha256::digest(payload.as_bytes()));
        if actual != digest {
            return Err(StoreError::Stored(
                "authority snapshot digest mismatch".into(),
            ));
        }
        Ok(AuthoritySnapshot {
            controller,
            node: node.into(),
            network: network.into(),
            revision,
            payload,
            digest,
        })
    })
    .transpose()
}

/// Keep the current snapshot and every snapshot still needed to validate an
/// outstanding grant or the latest agent status. All other revisions are
/// historical and can be removed after publication or grant pruning.
fn prune_unreferenced_authority_snapshots(
    tx: &rusqlite::Transaction<'_>,
    node: &str,
    network: &str,
) -> Result<(), StoreError> {
    tx.execute(
        "DELETE FROM authority_snapshots
         WHERE node=?1 AND network=?2
           AND revision != COALESCE((
               SELECT revision FROM authority_assignments WHERE node=?1 AND network=?2
           ), -1)
           AND NOT EXISTS (
               SELECT 1 FROM authority_grants g
               WHERE g.node=authority_snapshots.node
                 AND g.network=authority_snapshots.network
                 AND g.revision=authority_snapshots.revision
           )
           AND NOT EXISTS (
               SELECT 1 FROM authority_status s
               WHERE s.node=authority_snapshots.node
                 AND s.network=authority_snapshots.network
                 AND s.observed_revision=authority_snapshots.revision
           )",
        params![node, network],
    )?;
    Ok(())
}

fn migrate_authority_status(tx: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
    let legacy: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_list('authority_status') WHERE \"table\"='authority_grants')",
        [], |row| row.get(0),
    )?;
    if legacy {
        tx.execute(
            "ALTER TABLE authority_status RENAME TO authority_status_legacy",
            [],
        )?;
    }
    tx.execute_batch("CREATE TABLE IF NOT EXISTS authority_status(
        node TEXT NOT NULL, network TEXT NOT NULL, grant_id INTEGER NOT NULL, report_sequence INTEGER NOT NULL,
        observed_revision INTEGER NOT NULL, applied_revision INTEGER, status TEXT NOT NULL,
        received_at INTEGER NOT NULL, grant_expires_at INTEGER NOT NULL, PRIMARY KEY(node,network),
        FOREIGN KEY(node,network,observed_revision) REFERENCES authority_snapshots(node,network,revision))")?;
    if legacy {
        tx.execute_batch("INSERT INTO authority_status(node,network,grant_id,report_sequence,observed_revision,applied_revision,status,received_at,grant_expires_at)
            SELECT s.node,s.network,s.grant_id,s.report_sequence,s.observed_revision,s.applied_revision,s.status,s.received_at,g.issued_at+g.duration_seconds
            FROM authority_status_legacy s JOIN authority_grants g ON g.grant_id=s.grant_id;
            DROP TABLE authority_status_legacy")?;
    }
    Ok(())
}

fn compact_acknowledged_retirements(
    tx: &rusqlite::Transaction<'_>,
    network: &str,
    node: Option<&str>,
) -> Result<(), StoreError> {
    tx.execute(
        "DELETE FROM agent_endpoint_retirements WHERE network=?1 AND (?2 IS NULL OR node=?2)
         AND node IN (
             SELECT a.node FROM authority_assignments a JOIN authority_status s ON s.node=a.node AND s.network=a.network
             WHERE a.network=?1 AND a.dirty=0 AND s.observed_revision=a.revision
             AND ((s.status='applied' AND s.applied_revision=a.revision) OR s.status='withdrawn'))",
        params![network,node],
    )?;
    Ok(())
}

/// Retain endpoint tombstones until every assigned agent has applied a current
/// snapshot that contains the tombstone (or a withdrawal snapshot that contains
/// the endpoint cleanup). Remote agents acknowledge through authority status;
/// local reconcilers continue to use `acknowledge_present`.
fn compact_acknowledged_endpoint_tombstones(
    tx: &rusqlite::Transaction<'_>,
    network: &str,
) -> Result<(), StoreError> {
    tx.execute(
        "DELETE FROM removed_endpoints AS removed
         WHERE removed.network=?1
           AND EXISTS (SELECT 1 FROM authority_assignments a WHERE a.network=removed.network)
           AND NOT EXISTS (
             SELECT 1 FROM authority_assignments a
             LEFT JOIN authority_status s ON s.node=a.node AND s.network=a.network
             LEFT JOIN authority_snapshots p ON p.node=s.node AND p.network=s.network
                  AND p.revision=s.observed_revision
             WHERE a.network=removed.network AND (
               a.dirty!=0 OR a.revision IS NULL OR s.node IS NULL OR
               NOT (
                 (s.status='applied' AND s.applied_revision=a.revision AND EXISTS (
                   SELECT 1 FROM json_each(p.payload,'$.removedEndpoints') tombstone
                   WHERE json_extract(tombstone.value,'$.id')=removed.id
                 )) OR
                 (s.status='withdrawn' AND EXISTS (
                   SELECT 1 FROM json_each(p.payload,'$.endpoints') endpoint
                   WHERE json_extract(endpoint.value,'$.id')=removed.id
                 ))
               )
             )
           )",
        [network],
    )?;
    Ok(())
}

fn migrate_endpoint_retirements(tx: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
    let exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='agent_endpoint_retirements')",
        [], |row| row.get(0),
    )?;
    if exists {
        return Ok(());
    }
    tx.execute_batch("CREATE TABLE agent_endpoint_retirements(
        node TEXT NOT NULL, network TEXT NOT NULL, id TEXT NOT NULL, endpoint TEXT NOT NULL,
        PRIMARY KEY(node,network,id), FOREIGN KEY(node,network) REFERENCES authority_assignments(node,network));
        -- Recover pending cleanup from the last durable snapshot, including an
        -- older daemon which committed an unassignment but never published it.
        WITH current AS (
            SELECT s.node,s.network,s.payload FROM authority_assignments a JOIN authority_snapshots s
            ON (s.node,s.network,s.revision)=(a.node,a.network,a.revision)
            WHERE json_extract(s.payload,'$.schemaVersion')=1 AND json_extract(s.payload,'$.state') IN ('present','withdrawn')
        ), old_endpoints AS (
            SELECT c.node,c.network,e.value AS endpoint FROM current c,json_each(c.payload,'$.endpoints') e
            UNION ALL
            SELECT c.node,c.network,e.value FROM current c,json_each(c.payload,'$.removedEndpoints') e
        )
        INSERT OR IGNORE INTO agent_endpoint_retirements(node,network,id,endpoint)
        SELECT o.node,o.network,json_extract(o.endpoint,'$.id'),o.endpoint FROM old_endpoints o
        WHERE NOT EXISTS(SELECT 1 FROM agent_endpoint_assignments a WHERE a.node=o.node AND a.network=o.network
            AND a.endpoint_id=json_extract(o.endpoint,'$.id'));
        INSERT OR IGNORE INTO agent_endpoint_retirements(node,network,id,endpoint)
        SELECT a.node,a.network,r.id,r.endpoint FROM removed_endpoints r
        JOIN authority_assignments a ON a.network=r.network;
        INSERT OR IGNORE INTO agent_endpoint_retirements(node,network,id,endpoint)
        SELECT a.node,a.network,json_extract(e.value,'$.id'),e.value FROM removed_networks r
        JOIN authority_assignments a ON a.network=r.name,json_each(r.endpoints) e")?;
    Ok(())
}

fn ensure_endpoint_capacity(tx: &Transaction<'_>, network: &str) -> Result<(), StoreError> {
    let count: i64 = tx.query_row(
        "SELECT (SELECT COUNT(*) FROM endpoints WHERE network=?1) +
                (SELECT COUNT(*) FROM removed_endpoints WHERE network=?1)",
        [network],
        |row| row.get(0),
    )?;
    if count >= MAX_ENDPOINTS_PER_NETWORK as i64 {
        return Err(StoreError::EndpointLimitExceeded {
            network: network.to_owned(),
            limit: MAX_ENDPOINTS_PER_NETWORK,
        });
    }
    Ok(())
}

fn random_endpoint_id(conn: &Connection) -> Result<String, StoreError> {
    Ok(conn
        .prepare_cached("SELECT lower(hex(randomblob(16)))")?
        .query_row([], |r| r.get(0))?)
}

fn used_ipv4_transit_slots(
    conn: &Connection,
    network: &str,
) -> Result<std::collections::HashSet<u16>, StoreError> {
    // Namespace-local slots are shared across all subnets. Obsolete links may
    // keep their slots until their endpoint tombstones have been acknowledged.
    let mut stmt = conn.prepare(
        "SELECT id,address FROM endpoints WHERE network=?1
         UNION ALL SELECT json_extract(endpoint,'$.id'),json_extract(endpoint,'$.address')
         FROM removed_endpoints WHERE network=?1",
    )?;
    let mut slots = std::collections::HashSet::new();
    for row in stmt.query_map([network], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })? {
        let (id, address) = row?;
        if IpAddr::from_str(&address)
            .map_err(|e| StoreError::Stored(e.to_string()))?
            .is_ipv4()
        {
            slots.insert(vnet_core::ipv4_transit_slot(&id));
        }
    }
    Ok(slots)
}

fn select_ipv4_endpoint_id(
    network: &str,
    used: &std::collections::HashSet<u16>,
    mut next: impl FnMut() -> Result<String, StoreError>,
) -> Result<String, StoreError> {
    if used.len() == usize::from(vnet_core::IPV4_TRANSIT_SLOTS) {
        return Err(StoreError::TransitSlotsExhausted(network.to_owned()));
    }
    loop {
        let id = next()?;
        if !used.contains(&vnet_core::ipv4_transit_slot(&id)) {
            return Ok(id);
        }
    }
}

fn pending_endpoint(
    conn: &Connection,
    network: &str,
    name: &str,
) -> Result<Option<Endpoint>, StoreError> {
    let encoded = conn.query_row("SELECT endpoint FROM removed_endpoints WHERE network=?1 AND json_extract(endpoint,'$.name')=?2",
        params![network,name], |r| r.get::<_,String>(0)).optional()?;
    encoded
        .map(|raw| serde_json::from_str(&raw).map_err(|e| StoreError::Stored(e.to_string())))
        .transpose()
}

fn desired_names(conn: &Connection) -> Result<Vec<String>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT name FROM networks UNION SELECT name FROM removed_networks ORDER BY name",
    )?;
    Ok(stmt
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?)
}

fn read_desired(conn: &Connection, network: &str) -> Result<Option<DesiredState>, StoreError> {
    let present = conn
        .query_row(
            "SELECT revision, config FROM networks WHERE name=?1",
            [network],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()?;
    if let Some((revision, config)) = present {
        let config =
            serde_json::from_str(&config).map_err(|e| StoreError::Stored(e.to_string()))?;
        let mut stmt = conn.prepare(
            "SELECT id,network,subnet,name,address,attachment,mac,domain_uuid FROM endpoints WHERE network=?1 ORDER BY name",
        )?;
        let endpoints = stmt
            .query_map([network], map_endpoint)?
            .collect::<Result<_, _>>()?;
        let mut stmt = conn.prepare(
            "SELECT endpoint FROM removed_endpoints WHERE network=?1 AND revision<=?2 ORDER BY id",
        )?;
        let mut removed_endpoints = Vec::new();
        for row in stmt.query_map(params![network, revision], |row| row.get::<_, String>(0))? {
            removed_endpoints
                .push(serde_json::from_str(&row?).map_err(|e| StoreError::Stored(e.to_string()))?);
        }
        return Ok(Some(DesiredState::Present(Box::new(PresentState {
            name: network.into(),
            revision,
            config,
            endpoints,
            removed_endpoints,
        }))));
    }
    let removed = conn
        .query_row(
            "SELECT revision,endpoints FROM removed_networks WHERE name=?1",
            [network],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()?;
    removed
        .map(|(revision, encoded)| {
            let endpoints =
                serde_json::from_str(&encoded).map_err(|e| StoreError::Stored(e.to_string()))?;
            Ok(DesiredState::Removed(RemovedState {
                name: network.into(),
                revision,
                endpoints,
            }))
        })
        .transpose()
}

#[cfg(unix)]
fn secure_database_file(path: &Path) -> Result<(), std::io::Error> {
    use std::fs::{self, OpenOptions, Permissions};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "database path must not be a symbolic link",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .mode(0o600)
                .open(path)?;
        }
        Err(error) => return Err(error),
    }
    fs::set_permissions(path, Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn secure_database_file(_: &Path) -> Result<(), std::io::Error> {
    Ok(())
}

fn migrate_endpoints(conn: &mut Connection) -> Result<(), StoreError> {
    // Rebuild the attachment CHECK without cascading deletion to existing agent assignments.
    conn.pragma_update(None, "foreign_keys", "OFF")?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (exists, has_attachment, has_vm_metadata): (bool, bool, bool) = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('endpoints')),
                EXISTS(SELECT 1 FROM pragma_table_info('endpoints') WHERE name='attachment'),
                EXISTS(SELECT 1 FROM pragma_table_info('endpoints') WHERE name='domain_uuid')",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    if !has_vm_metadata {
        tx.execute_batch("CREATE TABLE new_endpoints(
            id TEXT PRIMARY KEY,
            network TEXT NOT NULL REFERENCES networks(name) ON DELETE CASCADE,
            subnet TEXT NOT NULL,
            name TEXT NOT NULL,
            address TEXT NOT NULL,
            attachment TEXT NOT NULL DEFAULT 'namespace' CHECK(attachment IN ('namespace','docker','vm_tap')),
            mac TEXT,
            domain_uuid TEXT,
            address_requested INTEGER NOT NULL DEFAULT 0 CHECK(address_requested IN (0,1)),
            CHECK((attachment='vm_tap' AND mac IS NOT NULL AND domain_uuid IS NOT NULL)
               OR (attachment!='vm_tap' AND mac IS NULL AND domain_uuid IS NULL AND address_requested=0)),
            UNIQUE(network,name), UNIQUE(network,address), UNIQUE(network,mac), UNIQUE(domain_uuid,mac)
        );")?;
        if exists {
            if has_attachment {
                tx.execute_batch(
                    "INSERT INTO new_endpoints(id,network,subnet,name,address,attachment)
                    SELECT id,network,subnet,name,address,attachment FROM endpoints;",
                )?;
            } else {
                tx.execute_batch(
                    "INSERT INTO new_endpoints(id,network,subnet,name,address)
                    SELECT id,network,subnet,name,address FROM endpoints;",
                )?;
            }
            tx.execute_batch("DROP TABLE endpoints")?;
        }
        tx.execute_batch("ALTER TABLE new_endpoints RENAME TO endpoints")?;
        if exists
            && tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check WHERE \"table\"='endpoints' OR parent='endpoints')",
                [],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Err(StoreError::Stored("invalid endpoint foreign key".into()));
        }
    }
    tx.commit()?;
    Ok(())
}

fn parse_endpoint_attachment(value: &str) -> Result<EndpointAttachment, StoreError> {
    match value {
        "namespace" => Ok(EndpointAttachment::Namespace),
        "docker" => Ok(EndpointAttachment::Docker),
        "vm_tap" => Ok(EndpointAttachment::VmTap),
        _ => Err(StoreError::Stored("invalid endpoint attachment".into())),
    }
}

fn validate_docker_id(value: &str, label: &'static str) -> Result<(), StoreError> {
    if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
        return Err(StoreError::InvalidDockerId(label));
    }
    Ok(())
}

fn normalize_mac(value: &str) -> Result<String, StoreError> {
    normalize_hex_groups(value, ':', &[2; 6]).ok_or(StoreError::InvalidDockerMac)
}

fn normalize_hex_groups(value: &str, separator: char, lengths: &[usize]) -> Option<String> {
    let mut groups = value.split(separator);
    for &length in lengths {
        let group = groups.next()?;
        if group.len() != length || !group.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
    }
    groups.next().is_none().then(|| value.to_ascii_lowercase())
}

fn configured_subnet(
    conn: &Connection,
    network: &str,
    subnet_name: &str,
) -> Result<IpNet, StoreError> {
    let raw: String = conn
        .query_row(
            "SELECT config FROM networks WHERE name=?1",
            [network],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| StoreError::NotFound(network.into()))?;
    let config: NetworkConfig =
        serde_json::from_str(&raw).map_err(|e| StoreError::Stored(e.to_string()))?;
    config
        .subnets
        .iter()
        .find(|subnet| subnet.name == subnet_name)
        .map(|subnet| subnet.cidr)
        .ok_or_else(|| StoreError::SubnetNotFound {
            network: network.into(),
            subnet: subnet_name.into(),
        })
}

fn vm_identity_reserved(
    conn: &Connection,
    network: &str,
    mac: &str,
    domain_uuid: Option<&str>,
) -> Result<bool, StoreError> {
    // Network removal carries forward any outstanding endpoint cleanup records.
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM endpoints WHERE network=?1 AND mac=?2)
             OR EXISTS(SELECT 1 FROM endpoints WHERE domain_uuid=?3 AND mac=?2)
             OR EXISTS(SELECT 1 FROM removed_endpoints
                       WHERE json_extract(endpoint,'$.attachment')='vm_tap'
                         AND json_extract(endpoint,'$.mac')=?2
                         AND (network=?1 OR json_extract(endpoint,'$.domain_uuid')=?3))
             OR EXISTS(SELECT 1 FROM removed_networks r, json_each(r.endpoints) e
                       WHERE json_extract(e.value,'$.attachment')='vm_tap'
                         AND json_extract(e.value,'$.mac')=?2
                         AND (r.name=?1 OR json_extract(e.value,'$.domain_uuid')=?3))",
        params![network, mac, domain_uuid],
        |r| r.get(0),
    )?)
}

fn docker_address_in_use(
    conn: &Connection,
    network: &str,
    address: IpAddr,
) -> Result<bool, StoreError> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM endpoints WHERE network=?1 AND address=?2)
         OR EXISTS(SELECT 1 FROM docker_address_leases WHERE network=?1 AND address=?2)",
        params![network, address.to_string()],
        |r| r.get(0),
    )?)
}

fn is_assignable_host(address: IpAddr, subnet: IpNet) -> bool {
    if !subnet.contains(&address) || address == subnet.network() {
        return false;
    }
    match (address, subnet) {
        (IpAddr::V4(address), IpNet::V4(subnet)) => address != subnet.broadcast(),
        (IpAddr::V6(address), IpNet::V6(_)) => address != docker_gateway_address(subnet),
        _ => false,
    }
}

fn docker_gateway_address(subnet: IpNet) -> IpAddr {
    match subnet {
        IpNet::V4(_) => subnet.hosts().next().unwrap_or(subnet.network()),
        IpNet::V6(subnet) => {
            let mut octets = subnet.network().octets();
            for byte in octets.iter_mut().rev() {
                let (next, overflow) = byte.overflowing_add(1);
                *byte = next;
                if !overflow {
                    break;
                }
            }
            IpAddr::V6(octets.into())
        }
    }
}

fn docker_address_hosts(subnet: IpNet) -> Box<dyn Iterator<Item = IpAddr>> {
    match subnet {
        IpNet::V4(_) => Box::new(subnet.hosts().skip(1)),
        IpNet::V6(subnet) => {
            let gateway = docker_gateway_address(IpNet::V6(subnet));
            let mut next = match gateway {
                IpAddr::V6(address) => address.octets(),
                IpAddr::V4(_) => unreachable!(),
            };
            for byte in next.iter_mut().rev() {
                let (value, overflow) = byte.overflowing_add(1);
                *byte = value;
                if !overflow {
                    break;
                }
            }
            let start = std::net::Ipv6Addr::from(next);
            Box::new(
                IpNet::V6(subnet)
                    .hosts()
                    .filter(move |address| *address >= IpAddr::V6(start)),
            )
        }
    }
}

fn docker_pool_in_tx(conn: &Connection, pool_id: &str) -> Result<DockerPool, StoreError> {
    conn.query_row(
        "SELECT pool_id,network,subnet,family FROM docker_ipam_pools WHERE pool_id=?1",
        [pool_id],
        |r| {
            Ok(DockerPool {
                pool_id: r.get(0)?,
                network: r.get(1)?,
                subnet: r.get(2)?,
                family: r.get(3)?,
            })
        },
    )
    .optional()?
    .ok_or_else(|| StoreError::DockerIpam("unknown pool token".into()))
}

fn map_endpoint(r: &rusqlite::Row<'_>) -> rusqlite::Result<Endpoint> {
    let address: String = r.get(4)?;
    let raw_attachment: String = r.get(5)?;
    let attachment = parse_endpoint_attachment(&raw_attachment).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, Box::new(error))
    })?;
    Ok(Endpoint {
        id: r.get(0)?,
        network: r.get(1)?,
        subnet: r.get(2)?,
        name: r.get(3)?,
        address: IpAddr::from_str(&address).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(e))
        })?,
        attachment,
        mac: r.get(6)?,
        domain_uuid: r.get(7)?,
    })
}

fn check_revision(network: &str, current: i64, expected: Option<i64>) -> Result<(), StoreError> {
    if let Some(expected) = expected
        && expected != current
    {
        return Err(StoreError::RevisionMismatch {
            network: network.into(),
            expected,
            current,
        });
    }
    Ok(())
}

fn ordered_pair<'a>(left: &'a str, right: &'a str) -> (&'a str, &'a str, bool) {
    if left < right {
        (left, right, true)
    } else {
        (right, left, false)
    }
}

fn load_network_config(
    tx: &rusqlite::Transaction<'_>,
    name: &str,
) -> Result<NetworkConfig, StoreError> {
    let encoded: Option<String> = tx
        .query_row("SELECT config FROM networks WHERE name=?1", [name], |row| {
            row.get(0)
        })
        .optional()?;
    let Some(encoded) = encoded else {
        return Err(StoreError::NotFound(name.into()));
    };
    serde_json::from_str(&encoded).map_err(|error| StoreError::Stored(error.to_string()))
}

fn ensure_network_peer_prefixes(
    tx: &rusqlite::Transaction<'_>,
    network: &str,
    config: &NetworkConfig,
    prior_config: Option<&NetworkConfig>,
) -> Result<(), StoreError> {
    let mut stmt = tx.prepare(
        "SELECT CASE WHEN network_a=?1 THEN network_b ELSE network_a END FROM network_peerings WHERE network_a=?1 OR network_b=?1",
    )?;
    let peers = stmt
        .query_map([network], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    for peer in peers {
        let other = load_network_config(tx, &peer)?;
        if config.subnets.iter().any(|left| {
            other
                .subnets
                .iter()
                .any(|right| ipnet_overlaps(left.cidr, right.cidr))
        }) {
            return Err(StoreError::PeerPrefixOverlap);
        }
        validate_peer_policy_subnets(tx, config, &other, prior_config, true)?;
    }
    Ok(())
}

fn validate_peer_policy_subnets(
    tx: &Transaction<'_>,
    local: &NetworkConfig,
    peer: &NetworkConfig,
    prior_config: Option<&NetworkConfig>,
    allow_existing_missing: bool,
) -> Result<(), StoreError> {
    for policy in &local.peering_policies {
        let local_side = local.network.name.as_str();
        if !((policy.source_network == local_side
            && policy.destination_network == peer.network.name)
            || (policy.destination_network == local_side
                && policy.source_network == peer.network.name))
        {
            continue;
        }
        for (network, subnet_name, endpoint_id) in [
            (
                policy.source_network.as_str(),
                policy.source_subnet.as_str(),
                policy.source_endpoint_id.as_deref(),
            ),
            (
                policy.destination_network.as_str(),
                policy.destination_subnet.as_str(),
                policy.destination_endpoint_id.as_deref(),
            ),
        ] {
            let network_config = if network == local.network.name {
                local
            } else {
                peer
            };
            if !network_config
                .subnets
                .iter()
                .any(|subnet| subnet.name == subnet_name)
            {
                return Err(StoreError::PeerSubnetNotFound {
                    network: local.network.name.clone(),
                    peer: network.to_owned(),
                    subnet: subnet_name.to_owned(),
                });
            }
            if let Some(endpoint_id) = endpoint_id {
                let endpoint_subnet: Option<String> = tx
                    .query_row(
                        "SELECT subnet FROM endpoints WHERE network=?1 AND id=?2",
                        params![network, endpoint_id],
                        |row| row.get(0),
                    )
                    .optional()?;
                let Some(endpoint_subnet) = endpoint_subnet else {
                    let unchanged_selector = allow_existing_missing
                        && prior_config.is_some_and(|prior| {
                            prior.peering_policies.iter().any(|old| {
                                old.name == policy.name
                                    && old.source_network == policy.source_network
                                    && old.source_subnet == policy.source_subnet
                                    && old.source_endpoint_id == policy.source_endpoint_id
                                    && old.destination_network == policy.destination_network
                                    && old.destination_subnet == policy.destination_subnet
                                    && old.destination_endpoint_id == policy.destination_endpoint_id
                            })
                        });
                    if unchanged_selector {
                        continue;
                    }
                    return Err(StoreError::PeerEndpointNotFound {
                        network: local.network.name.clone(),
                        peer: network.to_owned(),
                        endpoint: endpoint_id.to_owned(),
                    });
                };
                if endpoint_subnet != subnet_name {
                    return Err(StoreError::PeerEndpointSubnetMismatch {
                        network: local.network.name.clone(),
                        endpoint: endpoint_id.to_owned(),
                        subnet: subnet_name.to_owned(),
                    });
                }
            }
        }
    }
    Ok(())
}

fn ipnet_overlaps(left: IpNet, right: IpNet) -> bool {
    match (left, right) {
        (IpNet::V4(left), IpNet::V4(right)) => {
            left.contains(&right.network()) || right.contains(&left.network())
        }
        (IpNet::V6(left), IpNet::V6(right)) => {
            left.contains(&right.network()) || right.contains(&left.network())
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;
    use vnet_core::{NetworkSpec, PolicyAction, PolicySpec, Protocol, SubnetSpec};

    fn storage_test_connection() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "page_size", 1024).unwrap();
        conn.execute_batch("CREATE TABLE storage_fill(payload BLOB);")
            .unwrap();
        conn
    }

    fn sqlite_page_pragma(conn: &Connection, pragma: &str) -> u64 {
        let value: i64 = conn
            .pragma_query_value(None, pragma, |row| row.get(0))
            .unwrap();
        u64::try_from(value).unwrap()
    }

    fn storage_test_path(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "vnet-controller-storage-{name}-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        path
    }

    fn exported_event(
        source_store_id: &str,
        source_event_id: i64,
        payload: &str,
    ) -> ExportedDecisionEvent {
        ExportedDecisionEvent {
            node: "node-a".into(),
            network: "blue".into(),
            source_store_id: source_store_id.into(),
            source_event_id,
            timestamp_micros: 1_000_000,
            event_json: payload.into(),
            received_at: 2,
        }
    }

    #[test]
    fn exported_decisions_deduplicate_by_store_and_reject_payload_conflicts() {
        let store = Store::from_connection(Connection::open_in_memory().unwrap()).unwrap();
        let first = exported_event("store-a", 1, "{\"verdict\":\"deny\"}");
        store
            .record_exported_decisions(std::slice::from_ref(&first))
            .unwrap();
        store
            .record_exported_decisions(std::slice::from_ref(&first))
            .unwrap();
        assert_eq!(store.exported_decision_event_count().unwrap(), 1);

        let second_store = exported_event("store-b", 1, "{\"verdict\":\"deny\"}");
        store
            .record_exported_decisions(std::slice::from_ref(&second_store))
            .unwrap();
        assert_eq!(store.exported_decision_event_count().unwrap(), 2);

        let conflict = exported_event("store-a", 1, "{\"verdict\":\"allow\"}");
        assert!(matches!(
            store.record_exported_decisions(&[conflict]),
            Err(StoreError::DecisionEventConflict)
        ));
        assert_eq!(store.exported_decision_event_count().unwrap(), 2);
    }

    #[test]
    fn exported_decision_schema_migration_preserves_rows_under_legacy_identity() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE exported_decision_events(id INTEGER PRIMARY KEY AUTOINCREMENT,node TEXT NOT NULL,network TEXT NOT NULL,source_event_id INTEGER NOT NULL CHECK(source_event_id>0),timestamp_micros INTEGER NOT NULL CHECK(timestamp_micros>=0),event_json TEXT NOT NULL,received_at INTEGER NOT NULL,UNIQUE(node,network,source_event_id)); CREATE INDEX exported_decisions_scope ON exported_decision_events(network,node,id DESC); INSERT INTO exported_decision_events(id,node,network,source_event_id,timestamp_micros,event_json,received_at) VALUES(7,'node-a','blue',3,100,'{\"verdict\":\"deny\"}',9);") .unwrap();
        let tx = conn.unchecked_transaction().unwrap();
        migrate_exported_decision_events(&tx).unwrap();
        tx.commit().unwrap();
        let row: (i64, String, i64, String, i64) = conn.query_row(
            "SELECT id,source_store_id,source_event_id,event_json,received_at FROM exported_decision_events WHERE node='node-a' AND network='blue'",
            [],
            |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?)),
        ).unwrap();
        assert_eq!(
            row,
            (7, "legacy".into(), 3, "{\"verdict\":\"deny\"}".into(), 9)
        );
    }

    #[test]
    fn storage_ceiling_error_names_the_database_limit_and_filesystem_capacity() {
        let message = StoreError::StorageExhausted { limit_bytes: 1024 }.to_string();
        assert!(
            message.contains("configured main database limit"),
            "{message}"
        );
        assert!(message.contains("1024 bytes"), "{message}");
        assert!(message.contains("filesystem capacity"), "{message}");
    }

    #[test]
    fn storage_ceiling_rounds_down_using_the_actual_page_size() {
        let store = Store::from_connection_with_limit(storage_test_connection(), 131_999).unwrap();
        let conn = store.0.lock().unwrap();
        assert_eq!(sqlite_page_pragma(&conn, "page_size"), 1024);
        assert_eq!(sqlite_page_pragma(&conn, "max_page_count"), 128);
    }

    #[test]
    fn storage_ceiling_allows_the_last_page_and_rejects_the_next_write() {
        let store = Store::from_connection(storage_test_connection()).unwrap();
        let conn = Arc::try_unwrap(store.0).unwrap().into_inner().unwrap();
        let cap = sqlite_page_pragma(&conn, "page_count") + 1;
        let store = Store::from_connection_with_limit(conn, cap * 1024).unwrap();
        let conn = store.0.lock().unwrap();
        let insert = "INSERT INTO storage_fill VALUES (zeroblob(1024));";
        conn.execute(insert, []).unwrap();
        assert_eq!(sqlite_page_pragma(&conn, "page_count"), cap);
        let error = conn.execute(insert, []).unwrap_err();
        assert_eq!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DiskFull)
        );
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM storage_fill", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn storage_ceiling_rolls_back_a_failed_network_apply() {
        let store = Store::from_connection(storage_test_connection()).unwrap();
        assert_eq!(store.apply(&config()).unwrap().revision, 1);
        store
            .record_reconciliation("next", 1, 1, None, "error", Some("prior failure"))
            .unwrap();
        let conn = Arc::try_unwrap(store.0).unwrap().into_inner().unwrap();
        // The insert runs after apply deletes the old reconciliation status.
        conn.execute_batch(
            "CREATE TRIGGER fill_on_apply AFTER INSERT ON networks BEGIN
                 INSERT INTO storage_fill VALUES (zeroblob(4096));
             END;",
        )
        .unwrap();
        let cap = sqlite_page_pragma(&conn, "page_count");
        let store = Store::from_connection_with_limit(conn, cap * 1024).unwrap();
        let next = second_config("next", "10.101.0.0/16", "10.101.1.0/24");
        assert!(matches!(
            store.apply(&next),
            Err(StoreError::StorageExhausted { .. })
        ));
        assert!(matches!(
            store.get_network("next"),
            Err(StoreError::NotFound(_))
        ));
        assert_eq!(store.get_network("production").unwrap().0, 1);
        assert_eq!(
            store
                .reconciliation_status("next")
                .unwrap()
                .unwrap()
                .error
                .as_deref(),
            Some("prior failure")
        );
    }

    #[test]
    fn storage_ceiling_is_reapplied_when_reopening_a_database() {
        let path = storage_test_path("reopen");
        let conn = Connection::open(&path).unwrap();
        conn.pragma_update(None, "page_size", 1024).unwrap();
        conn.execute_batch("CREATE TABLE storage_fill(payload BLOB);")
            .unwrap();
        let store = Store::from_connection(conn).unwrap();
        let cap = sqlite_page_pragma(&store.0.lock().unwrap(), "page_count");
        drop(store);

        let reopened = Store::open_existing(&path).unwrap();
        assert_eq!(
            sqlite_page_pragma(&reopened.0.lock().unwrap(), "max_page_count"),
            1_048_576
        );
        drop(reopened);

        let reopened =
            Store::from_connection_with_limit(Connection::open(&path).unwrap(), cap * 1024)
                .unwrap();
        let conn = reopened.0.lock().unwrap();
        assert_eq!(sqlite_page_pragma(&conn, "max_page_count"), cap);
        let error = conn
            .execute("INSERT INTO storage_fill VALUES (zeroblob(1024));", [])
            .unwrap_err();
        assert_eq!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DiskFull)
        );
        drop(conn);
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn storage_ceiling_rejects_an_oversized_database_before_wal_or_migrations() {
        let path = storage_test_path("oversized");
        let conn = Connection::open(&path).unwrap();
        conn.pragma_update(None, "page_size", 1024).unwrap();
        conn.execute_batch("CREATE TABLE storage_fill(payload BLOB);")
            .unwrap();
        assert_eq!(sqlite_page_pragma(&conn, "page_count"), 2);
        drop(conn);
        let original = std::fs::read(&path).unwrap();

        let result = Store::from_connection_with_limit(Connection::open(&path).unwrap(), 2047);
        assert!(matches!(
            result,
            Err(StoreError::DatabaseLimitExceeded {
                current_bytes: 2048,
                limit_bytes: 2047,
            })
        ));
        assert_eq!(std::fs::read(&path).unwrap(), original);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn storage_ceiling_is_applied_when_opening_a_restored_database() {
        let backup_path = storage_test_path("backup");
        let restored_path = storage_test_path("restored");
        let store = Store::from_connection(storage_test_connection()).unwrap();
        store.apply(&config()).unwrap();
        store
            .0
            .lock()
            .unwrap()
            .backup("main", &backup_path, rusqlite::backup::NO_PROGRESS)
            .unwrap();
        let mut restored = Connection::open(&restored_path).unwrap();
        restored
            .restore("main", &backup_path, rusqlite::backup::NO_PROGRESS)
            .unwrap();
        drop(restored);

        let reopened = Store::open_existing(&restored_path).unwrap();
        assert_eq!(reopened.get_network("production").unwrap().0, 1);
        let conn = reopened.0.lock().unwrap();
        assert_eq!(sqlite_page_pragma(&conn, "page_size"), 1024);
        assert_eq!(sqlite_page_pragma(&conn, "max_page_count"), 1_048_576);
        drop(conn);
        drop(reopened);
        std::fs::remove_file(restored_path).unwrap();
        std::fs::remove_file(backup_path).unwrap();
    }

    fn run_endpoint(id: &str) -> Endpoint {
        Endpoint {
            id: id.into(),
            network: "local".into(),
            subnet: "workers".into(),
            name: "same-name".into(),
            address: "10.1.1.5".parse().unwrap(),
            attachment: EndpointAttachment::Namespace,
            mac: None,
            domain_uuid: None,
        }
    }

    #[test]
    fn vm_endpoint_migration_defaults_legacy_rows_to_namespace() {
        let path = std::env::temp_dir().join(format!(
            "vnet-legacy-endpoint-attachment-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let config = config();
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE networks(name TEXT PRIMARY KEY, revision INTEGER NOT NULL, config TEXT NOT NULL);
             CREATE TABLE endpoints(id TEXT PRIMARY KEY, network TEXT NOT NULL, subnet TEXT NOT NULL, name TEXT NOT NULL, address TEXT NOT NULL, UNIQUE(network,name), UNIQUE(network,address));",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO networks(name,revision,config) VALUES(?1,17,?2)",
            params!["production", serde_json::to_string(&config).unwrap()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO endpoints(id,network,subnet,name,address) VALUES('legacy-id','production','frontend','worker','10.100.1.5')",
            [],
        )
        .unwrap();
        drop(conn);

        let store = Store::open_existing(&path).unwrap();
        let endpoint = store.endpoints(Some("production")).unwrap().remove(0);
        assert_eq!(endpoint.id, "legacy-id");
        assert_eq!(endpoint.address, "10.100.1.5".parse::<IpAddr>().unwrap());
        assert_eq!(endpoint.attachment, EndpointAttachment::Namespace);
        assert_eq!(endpoint.mac, None);
        assert_eq!(endpoint.domain_uuid, None);
        assert_eq!(store.get_network("production").unwrap().0, 17);
        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn vm_endpoint_migration_keeps_docker_rows_and_existing_assignments() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE networks(name TEXT PRIMARY KEY, revision INTEGER NOT NULL, config TEXT NOT NULL);
             CREATE TABLE endpoints(id TEXT PRIMARY KEY, network TEXT NOT NULL REFERENCES networks(name) ON DELETE CASCADE, subnet TEXT NOT NULL, name TEXT NOT NULL, address TEXT NOT NULL, attachment TEXT NOT NULL DEFAULT 'namespace' CHECK(attachment IN ('namespace','docker')), UNIQUE(network,name), UNIQUE(network,address));
             CREATE TABLE authority_assignments(node TEXT NOT NULL, network TEXT NOT NULL, revision INTEGER, dirty INTEGER NOT NULL, PRIMARY KEY(node,network));
             CREATE TABLE agent_endpoint_assignments(network TEXT NOT NULL, node TEXT NOT NULL, endpoint_id TEXT NOT NULL UNIQUE REFERENCES endpoints(id) ON DELETE CASCADE, PRIMARY KEY(network,node,endpoint_id), FOREIGN KEY(node,network) REFERENCES authority_assignments(node,network) ON DELETE CASCADE);
             INSERT INTO networks VALUES('production',2,'{}');
             INSERT INTO endpoints VALUES('docker-id','production','frontend','worker','10.100.1.5','docker');
             INSERT INTO authority_assignments VALUES('node','production',NULL,1);
             INSERT INTO agent_endpoint_assignments VALUES('production','node','docker-id');",
        )
        .unwrap();
        let store = Store::from_connection(conn).unwrap();
        let endpoint = store.endpoints(Some("production")).unwrap().remove(0);
        assert_eq!(endpoint.attachment, EndpointAttachment::Docker);
        assert_eq!(endpoint.mac, None);
        assert_eq!(endpoint.domain_uuid, None);
        assert_eq!(
            store.assigned_endpoints("node", "production").unwrap(),
            [endpoint]
        );
    }

    const VM_DOMAIN: &str = "efc93dd5-0abf-4d2a-b804-52759b238932";
    const SECOND_VM_DOMAIN: &str = "16b2b048-ef25-4867-867e-2422c27b6ea6";
    const VM_MAC: &str = "52:54:00:aa:bb:01";
    const SECOND_VM_MAC: &str = "52:54:00:aa:bb:02";

    #[test]
    fn vm_endpoint_remote_assignment_preserves_existing_assignment() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let native = store
            .create_endpoint("production", "frontend", "worker")
            .unwrap();
        let vm = store
            .create_vm_endpoint("production", "frontend", "guest", VM_DOMAIN, VM_MAC, None)
            .unwrap();
        store
            .set_agent_endpoints("node", "production", std::slice::from_ref(&native.id))
            .unwrap();
        let before = store
            .authority_assignment("node", "production")
            .unwrap()
            .unwrap();

        assert!(matches!(
            store.set_agent_endpoints("node", "production", std::slice::from_ref(&vm.id)),
            Err(StoreError::VmEndpointAssignmentUnsupported { endpoint }) if endpoint == vm.id
        ));
        assert_eq!(
            store.assigned_endpoints("node", "production").unwrap(),
            [native]
        );
        assert!(
            store
                .retired_agent_endpoints("node", "production")
                .unwrap()
                .is_empty()
        );
        let after = store
            .authority_assignment("node", "production")
            .unwrap()
            .unwrap();
        assert_eq!(after.generation, before.generation);
    }

    #[test]
    fn vm_endpoint_identity_survives_reopen_and_removal() {
        let path =
            std::env::temp_dir().join(format!("vnet-vm-endpoint-{}.sqlite", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).unwrap();
        store.apply(&config()).unwrap();
        let address = "10.100.1.40".parse().unwrap();
        let endpoint = store
            .create_vm_endpoint(
                "production",
                "frontend",
                "guest",
                VM_DOMAIN,
                VM_MAC,
                Some(address),
            )
            .unwrap();
        assert_eq!(endpoint.attachment, EndpointAttachment::VmTap);
        assert_eq!(endpoint.domain_uuid.as_deref(), Some(VM_DOMAIN));
        assert_eq!(endpoint.mac.as_deref(), Some(VM_MAC));
        assert_eq!(endpoint.address, address);
        assert_eq!(
            serde_json::to_value(&endpoint).unwrap()["attachment"],
            "vm_tap"
        );
        let revision = store.get_network("production").unwrap().0;
        drop(store);

        let store = Store::open_existing(&path).unwrap();
        let expected = std::slice::from_ref(&endpoint);
        assert_eq!(store.endpoints(None).unwrap().as_slice(), expected);
        assert_eq!(
            store.endpoints(Some("production")).unwrap().as_slice(),
            expected
        );
        let Some(DesiredState::Present(desired)) = store.desired_state("production").unwrap()
        else {
            panic!("network should be present");
        };
        assert_eq!(desired.endpoints.as_slice(), expected);
        assert_eq!(
            store
                .create_vm_endpoint(
                    "production",
                    "frontend",
                    "guest",
                    &VM_DOMAIN.to_ascii_uppercase(),
                    &VM_MAC.to_ascii_uppercase(),
                    Some(address)
                )
                .unwrap(),
            endpoint,
        );
        for (domain, mac, address) in [
            (SECOND_VM_DOMAIN, VM_MAC, Some(address)),
            (VM_DOMAIN, SECOND_VM_MAC, Some(address)),
            (VM_DOMAIN, VM_MAC, Some("10.100.1.41".parse().unwrap())),
            (VM_DOMAIN, VM_MAC, None),
        ] {
            assert!(
                store
                    .create_vm_endpoint("production", "frontend", "guest", domain, mac, address)
                    .is_err()
            );
        }
        assert_eq!(store.get_network("production").unwrap().0, revision);
        assert_eq!(
            store.remove_endpoint("production", "guest").unwrap(),
            endpoint
        );
        assert_eq!(
            store
                .request_endpoint_removal("production", "guest")
                .unwrap(),
            endpoint
        );
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn vm_endpoint_ipv6_allocation_reserves_the_router_address() {
        let store = Store::in_memory().unwrap();
        let mut config = config();
        config.network.cidr = "fd00:100::/32".parse().unwrap();
        config.subnets.truncate(1);
        config.subnets[0].cidr = "fd00:100:1::/64".parse().unwrap();
        config.policies.clear();
        store.apply(&config).unwrap();

        for address in [
            "fd00:100:1::",
            "fd00:100:1::1",
            "fd00:100:2::2",
            "10.100.1.2",
        ] {
            assert!(
                store
                    .create_vm_endpoint(
                        "production",
                        "frontend",
                        "guest",
                        VM_DOMAIN,
                        VM_MAC,
                        Some(address.parse().unwrap())
                    )
                    .is_err()
            );
        }
        let endpoint = store
            .create_vm_endpoint("production", "frontend", "guest", VM_DOMAIN, VM_MAC, None)
            .unwrap();
        assert_eq!(endpoint.address, "fd00:100:1::2".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn vm_endpoint_mac_conflicts_leave_addresses_available() {
        let store = Store::in_memory().unwrap();
        let mut config = config();
        config.subnets.push(SubnetSpec {
            name: "backend".into(),
            cidr: "10.100.2.0/24".parse().unwrap(),
        });
        store.apply(&config).unwrap();
        config.network.name = "green".into();
        store.apply(&config).unwrap();
        let first = store
            .create_vm_endpoint("production", "frontend", "first", VM_DOMAIN, VM_MAC, None)
            .unwrap();
        assert_eq!(first.address, "10.100.1.2".parse::<IpAddr>().unwrap());
        assert_eq!(
            store
                .create_vm_endpoint("production", "frontend", "first", VM_DOMAIN, VM_MAC, None)
                .unwrap(),
            first
        );
        assert!(
            store
                .create_vm_endpoint(
                    "production",
                    "frontend",
                    "first",
                    VM_DOMAIN,
                    VM_MAC,
                    Some(first.address)
                )
                .is_err()
        );

        let revision = store.get_network("production").unwrap().0;
        assert!(matches!(
            store.create_vm_endpoint("production", "backend", "first", VM_DOMAIN, VM_MAC, None),
            Err(StoreError::EndpointExists(_))
        ));
        assert!(
            store
                .create_vm_endpoint(
                    "production",
                    "frontend",
                    "second",
                    SECOND_VM_DOMAIN,
                    VM_MAC,
                    None
                )
                .is_err()
        );
        assert_eq!(store.get_network("production").unwrap().0, revision);
        let second = store
            .create_vm_endpoint(
                "production",
                "frontend",
                "second",
                VM_DOMAIN,
                SECOND_VM_MAC,
                None,
            )
            .unwrap();
        assert_eq!(second.address, "10.100.1.3".parse::<IpAddr>().unwrap());
        let backend = store
            .create_vm_endpoint(
                "production",
                "backend",
                "third",
                VM_DOMAIN,
                "52:54:00:aa:bb:03",
                None,
            )
            .unwrap();
        assert_eq!(backend.address, "10.100.2.2".parse::<IpAddr>().unwrap());

        let revision = store.get_network("green").unwrap().0;
        let address = "10.100.1.34".parse().unwrap();
        assert!(
            store
                .create_vm_endpoint(
                    "green",
                    "frontend",
                    "guest",
                    VM_DOMAIN,
                    VM_MAC,
                    Some(address)
                )
                .is_err()
        );
        assert_eq!(store.get_network("green").unwrap().0, revision);
        let other_domain = store
            .create_vm_endpoint(
                "green",
                "frontend",
                "guest",
                SECOND_VM_DOMAIN,
                VM_MAC,
                Some(address),
            )
            .unwrap();
        assert_eq!(other_domain.address, address);
    }

    #[test]
    fn vm_endpoint_mac_stays_reserved_until_endpoint_cleanup() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        store
            .apply(&second_config("green", "10.200.0.0/16", "10.200.1.0/24"))
            .unwrap();
        store
            .create_vm_endpoint("production", "frontend", "guest", VM_DOMAIN, VM_MAC, None)
            .unwrap();
        store.remove_endpoint("production", "guest").unwrap();
        let revision = store.get_network("production").unwrap().0;

        for (network, domain) in [("production", SECOND_VM_DOMAIN), ("green", VM_DOMAIN)] {
            assert!(matches!(
                store.create_vm_endpoint(network, "frontend", "replacement", domain, VM_MAC, None),
                Err(StoreError::VmEndpointIdentityConflict { .. })
            ));
        }
        store
            .acknowledge_present("production", revision - 1)
            .unwrap();
        assert!(
            store
                .create_vm_endpoint("green", "frontend", "replacement", VM_DOMAIN, VM_MAC, None)
                .is_err()
        );
        store.acknowledge_present("production", revision).unwrap();
        store
            .create_vm_endpoint(
                "production",
                "frontend",
                "replacement",
                SECOND_VM_DOMAIN,
                VM_MAC,
                None,
            )
            .unwrap();
        store
            .create_vm_endpoint("green", "frontend", "replacement", VM_DOMAIN, VM_MAC, None)
            .unwrap();
    }

    #[test]
    fn vm_endpoint_mac_stays_reserved_until_network_cleanup() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        store
            .apply(&second_config("green", "10.200.0.0/16", "10.200.1.0/24"))
            .unwrap();
        store
            .create_vm_endpoint("production", "frontend", "guest", VM_DOMAIN, VM_MAC, None)
            .unwrap();
        let removed = store.request_network_removal("production").unwrap();

        assert!(matches!(
            store.create_vm_endpoint("green", "frontend", "replacement", VM_DOMAIN, VM_MAC, None),
            Err(StoreError::VmEndpointIdentityConflict { .. })
        ));
        store
            .acknowledge_removed("production", removed.revision)
            .unwrap();
        store
            .create_vm_endpoint("green", "frontend", "replacement", VM_DOMAIN, VM_MAC, None)
            .unwrap();
    }

    #[test]
    fn vm_endpoint_mac_cannot_use_a_docker_lease() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let pool = store
            .request_docker_pool("production", "frontend", 4)
            .unwrap();
        let lease = store
            .request_docker_address(&pool.pool_id, None, VM_MAC)
            .unwrap();

        assert!(matches!(
            store.create_vm_endpoint("production", "frontend", "guest", VM_DOMAIN, VM_MAC, None),
            Err(StoreError::VmEndpointIdentityConflict { .. })
        ));
        assert_eq!(
            store
                .request_docker_address(
                    &pool.pool_id,
                    Some(lease.address),
                    &VM_MAC.to_ascii_uppercase()
                )
                .unwrap(),
            lease
        );
        store
            .release_docker_address(&pool.pool_id, lease.address)
            .unwrap();
        assert_eq!(
            store
                .create_vm_endpoint("production", "frontend", "guest", VM_DOMAIN, VM_MAC, None)
                .unwrap()
                .address,
            lease.address
        );
    }

    #[test]
    fn vm_endpoint_mac_blocks_docker_leases_through_cleanup() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let pool = store
            .request_docker_pool("production", "frontend", 4)
            .unwrap();
        let vm = store
            .create_vm_endpoint("production", "frontend", "guest", VM_DOMAIN, VM_MAC, None)
            .unwrap();

        assert!(matches!(
            store.request_docker_address(&pool.pool_id, None, VM_MAC),
            Err(StoreError::DockerIpam(_))
        ));
        store.remove_endpoint("production", "guest").unwrap();
        assert!(matches!(
            store.request_docker_address(&pool.pool_id, None, VM_MAC),
            Err(StoreError::DockerIpam(_))
        ));
        store
            .acknowledge_present("production", store.get_network("production").unwrap().0)
            .unwrap();
        let lease = store
            .request_docker_address(&pool.pool_id, None, VM_MAC)
            .unwrap();
        assert_eq!(lease.address, vm.address);
    }

    #[test]
    fn docker_endpoint_mapping_survives_reopen() {
        let path = std::env::temp_dir().join(format!(
            "vnet-docker-endpoint-mapping-{}.sqlite",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).unwrap();
        store.apply(&config()).unwrap();
        let mut endpoint = store
            .create_endpoint("production", "frontend", "docker-ephemeral")
            .unwrap();
        endpoint.attachment = EndpointAttachment::Docker;
        store
            .0
            .lock()
            .unwrap()
            .execute(
                "UPDATE endpoints SET attachment='docker' WHERE id=?1",
                [&endpoint.id],
            )
            .unwrap();
        store
            .bind_docker_endpoint_mapping("docker-network-id", "docker-endpoint-id", &endpoint.id)
            .unwrap();
        drop(store);

        let reopened = Store::open_existing(&path).unwrap();
        assert_eq!(
            reopened
                .docker_endpoint("docker-network-id", "docker-endpoint-id")
                .unwrap(),
            endpoint
        );
        drop(reopened);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn docker_ipam_pool_tokens_leases_and_native_allocator_are_durable() {
        let path =
            std::env::temp_dir().join(format!("vnet-docker-ipam-{}.sqlite", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).unwrap();
        store.apply(&config()).unwrap();
        let pool_a = store
            .request_docker_pool("production", "frontend", 4)
            .unwrap();
        let pool_b = store
            .request_docker_pool("production", "frontend", 4)
            .unwrap();
        assert_ne!(pool_a.pool_id, pool_b.pool_id);
        let lease = store
            .request_docker_address(&pool_a.pool_id, None, "02:00:00:00:00:01")
            .unwrap();
        assert_eq!(lease.address, IpAddr::from_str("10.100.1.2").unwrap());
        assert_eq!(
            store
                .request_docker_address(&pool_a.pool_id, None, "02:00:00:00:00:01")
                .unwrap(),
            lease
        );
        assert!(
            store
                .request_docker_address(&pool_b.pool_id, Some(lease.address), "02:00:00:00:00:02")
                .is_err()
        );
        assert!(store.release_docker_pool(&pool_a.pool_id).is_err());
        let native = store
            .create_endpoint("production", "frontend", "native")
            .unwrap();
        assert_eq!(native.address, IpAddr::from_str("10.100.1.3").unwrap());
        drop(store);

        let reopened = Store::open_existing(&path).unwrap();
        assert_eq!(
            reopened
                .request_docker_address(&pool_a.pool_id, None, "02:00:00:00:00:01")
                .unwrap(),
            lease
        );
        reopened
            .release_docker_address(&pool_a.pool_id, lease.address)
            .unwrap();
        reopened
            .release_docker_address(&pool_a.pool_id, lease.address)
            .unwrap();
        reopened.release_docker_pool(&pool_a.pool_id).unwrap();
        reopened.release_docker_pool(&pool_a.pool_id).unwrap();
        drop(reopened);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn docker_ipv6_leases_reserve_the_first_usable_subnet_gateway() {
        let store = Store::in_memory().unwrap();
        let config = second_config("v6", "fd42:6b18:1::/48", "fd42:6b18:1:1::/64");
        store.apply(&config).unwrap();
        let pool = store.request_docker_pool("v6", "frontend", 6).unwrap();
        let gateway = IpAddr::from_str("fd42:6b18:1:1::1").unwrap();
        assert!(
            store
                .request_docker_address(&pool.pool_id, Some(gateway), "02:00:00:00:00:01")
                .is_err()
        );
        let lease = store
            .request_docker_address(&pool.pool_id, None, "02:00:00:00:00:02")
            .unwrap();
        assert_eq!(lease.address, IpAddr::from_str("fd42:6b18:1:1::2").unwrap());
    }

    #[test]
    fn docker_pool_preserves_subnet_cidr_but_allows_policy_updates() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let _pool = store
            .request_docker_pool("production", "frontend", 4)
            .unwrap();

        let mut changed_cidr = config();
        changed_cidr.subnets[0].cidr = IpNet::from_str("10.100.2.0/24").unwrap();
        assert!(matches!(
            store.apply(&changed_cidr),
            Err(StoreError::NetworkInUse(_))
        ));

        let mut policy_only = config();
        policy_only.policies.push(PolicySpec {
            name: "allow-https".into(),
            source: "frontend".into(),
            destination: "frontend".into(),
            source_endpoint_id: None,
            destination_endpoint_id: None,
            protocol: Protocol::Tcp,
            ports: vec![443],
            action: PolicyAction::Allow,
        });
        assert!(store.apply(&policy_only).is_ok());
    }

    #[test]
    fn create_docker_endpoint_atomically_binds_mapping_and_lease() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let pool = store
            .request_docker_pool("production", "frontend", 4)
            .unwrap();
        store
            .bind_docker_network_mapping("docker-net", "production", "frontend")
            .unwrap();
        let native = store
            .create_endpoint("production", "frontend", "native")
            .unwrap();
        let lease = store
            .request_docker_address(&pool.pool_id, None, "02:00:00:00:00:03")
            .unwrap();
        assert!(store.release_docker_pool(&pool.pool_id).is_err());
        assert!(store.delete_docker_network_mapping("docker-net").is_err());
        let endpoint = store
            .create_docker_endpoint(
                "docker-net",
                "docker-endpoint",
                "02:00:00:00:00:03",
                lease.address,
            )
            .unwrap();
        assert_eq!(endpoint.attachment, EndpointAttachment::Docker);
        assert_ne!(
            vnet_core::ipv4_transit_slot(&native.id),
            vnet_core::ipv4_transit_slot(&endpoint.id)
        );
        let native_after_docker = store
            .create_endpoint("production", "frontend", "native-after-docker")
            .unwrap();
        assert_ne!(
            vnet_core::ipv4_transit_slot(&native_after_docker.id),
            vnet_core::ipv4_transit_slot(&endpoint.id)
        );
        assert_eq!(
            store
                .docker_endpoint("docker-net", "docker-endpoint")
                .unwrap(),
            endpoint
        );
        assert_eq!(
            store
                .request_docker_address(&pool.pool_id, None, "02:00:00:00:00:03")
                .unwrap()
                .endpoint_id
                .as_deref(),
            Some(endpoint.id.as_str())
        );
        assert_eq!(
            store
                .create_docker_endpoint(
                    "docker-net",
                    "docker-endpoint",
                    "02:00:00:00:00:03",
                    lease.address
                )
                .unwrap(),
            endpoint
        );
        assert!(
            store
                .create_docker_endpoint(
                    "docker-net",
                    "other-endpoint",
                    "02:00:00:00:00:04",
                    lease.address
                )
                .is_err()
        );
        assert!(
            store
                .create_docker_endpoint(
                    "docker-net",
                    "docker-endpoint",
                    "02:00:00:00:00:ff",
                    lease.address,
                )
                .is_err()
        );
        store
            .release_docker_address(&pool.pool_id, lease.address)
            .unwrap();
        assert!(
            store
                .request_docker_address(&pool.pool_id, None, "02:00:00:00:00:03")
                .is_err()
        );
        assert!(
            store
                .create_docker_endpoint(
                    "docker-net",
                    "docker-endpoint",
                    "02:00:00:00:00:03",
                    lease.address,
                )
                .is_err()
        );
        assert!(
            store
                .bind_docker_network_mapping("docker-net", "production", "frontend")
                .is_ok()
        );
        assert!(
            store
                .bind_docker_network_mapping("docker-net", "production", "frontend-other")
                .is_err()
        );
        assert_eq!(store.docker_pool(&pool.pool_id).unwrap(), pool);
        assert!(store.docker_network_pool("docker-net").is_err());
        assert!(store.delete_docker_network_mapping("docker-net").is_err());
        store.remove_endpoint("production", &endpoint.name).unwrap();
        assert!(
            store
                .create_docker_endpoint(
                    "docker-net",
                    "docker-endpoint",
                    "02:00:00:00:00:03",
                    lease.address,
                )
                .is_err()
        );
        store
            .acknowledge_docker_endpoint_cleanup("docker-net", "docker-endpoint", &endpoint.id)
            .unwrap();
        assert!(
            store
                .docker_endpoint("docker-net", "docker-endpoint")
                .is_err()
        );
        store
            .release_docker_address(&pool.pool_id, lease.address)
            .unwrap();
        store.release_docker_pool(&pool.pool_id).unwrap();
        assert!(store.docker_network_pool("docker-net").is_err());
        store.delete_docker_network_mapping("docker-net").unwrap();
    }

    #[test]
    fn run_sessions_survive_reopen_until_the_exact_invocation_is_cleared() {
        let path =
            std::env::temp_dir().join(format!("vnet-run-session-{}.sqlite", std::process::id()));
        // A provisioned database predating run sessions must acquire the new table.
        drop(Connection::open(&path).unwrap());
        let store = Store::open_existing(&path).unwrap();
        assert!(store.active_run_sessions().unwrap().is_empty());
        let first = RunSession {
            invocation_id: "first".into(),
            endpoint: run_endpoint("endpoint-one"),
            process: Some(RunProcess {
                child_pid: 4312,
                child_start_time: 58_700,
                boot_id: "boot-one".into(),
            }),
        };
        let second = RunSession {
            invocation_id: "second".into(),
            endpoint: run_endpoint("endpoint-two"),
            process: Some(RunProcess {
                child_pid: 4312,
                child_start_time: u64::MAX,
                boot_id: "boot-two".into(),
            }),
        };
        store.record_run_session(&first).unwrap();
        store.record_run_session(&second).unwrap();
        drop(store);

        let store = Store::open_existing(&path).unwrap();
        assert_eq!(
            store.active_run_sessions().unwrap(),
            [first.clone(), second.clone()]
        );
        store.clear_run_session(&first.invocation_id).unwrap();
        store.clear_run_session(&first.invocation_id).unwrap();
        assert_eq!(
            store.active_run_sessions().unwrap(),
            std::slice::from_ref(&second)
        );
        store.clear_run_session(&second.invocation_id).unwrap();
        drop(store);
        let store = Store::open_existing(&path).unwrap();
        assert!(store.active_run_sessions().unwrap().is_empty());
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn duplicate_run_invocation_preserves_the_original_session() {
        let store = Store::in_memory().unwrap();
        let original = RunSession {
            invocation_id: "duplicate".into(),
            endpoint: run_endpoint("original-endpoint"),
            process: Some(RunProcess {
                child_pid: 4312,
                child_start_time: 58_700,
                boot_id: "boot-one".into(),
            }),
        };
        let replacement = RunSession {
            endpoint: run_endpoint("replacement-endpoint"),
            ..original.clone()
        };
        store.record_run_session(&original).unwrap();
        assert!(store.record_run_session(&replacement).is_err());
        assert_eq!(store.active_run_sessions().unwrap(), [original]);
    }

    #[test]
    fn allocating_a_run_commits_one_intent_then_attaches_the_verified_child_once() {
        let path =
            std::env::temp_dir().join(format!("vnet-run-intent-{}.sqlite", std::process::id()));
        let store = Store::open(&path).unwrap();
        store.apply(&config()).unwrap();
        let mut intent = store
            .create_endpoint_for_run("production", "frontend", "one", "invocation".into())
            .unwrap();
        assert!(intent.process.is_none());
        drop(store);
        let store = Store::open_existing(&path).unwrap();
        assert_eq!(store.active_run_sessions().unwrap(), [intent.clone()]);
        let revision = store.get_network("production").unwrap().0;
        assert!(
            store
                .create_endpoint_for_run("production", "frontend", "two", "invocation".into())
                .is_err()
        );
        assert_eq!(store.get_network("production").unwrap().0, revision);
        assert_eq!(
            store.endpoints(Some("production")).unwrap(),
            [intent.endpoint.clone()]
        );
        let process = RunProcess {
            child_pid: 1234,
            child_start_time: 789,
            boot_id: "this-boot".into(),
        };
        store.attach_run_process(&intent, &process).unwrap();
        assert!(store.attach_run_process(&intent, &process).is_err());
        intent.process = Some(process);
        assert_eq!(store.run_session("invocation").unwrap(), Some(intent));
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn legacy_id_only_session_recovers_its_endpoint_from_the_tombstone() {
        let path =
            std::env::temp_dir().join(format!("vnet-legacy-run-{}.sqlite", std::process::id()));
        let store = Store::open(&path).unwrap();
        store.apply(&config()).unwrap();
        let endpoint = store
            .create_endpoint("production", "frontend", "old")
            .unwrap();
        store.request_removal_if_incarnation(&endpoint).unwrap();
        drop(store);
        let db = Connection::open(&path).unwrap();
        db.execute_batch("DROP TABLE run_sessions;
            CREATE TABLE run_sessions(invocation_id TEXT NOT NULL PRIMARY KEY, endpoint_id TEXT NOT NULL,
                child_pid INTEGER NOT NULL, child_start_time BLOB NOT NULL, boot_id TEXT NOT NULL)").unwrap();
        db.execute(
            "INSERT INTO run_sessions(invocation_id,endpoint_id,child_pid,child_start_time,boot_id)
                    VALUES ('legacy',?1,100,zeroblob(8),'old-boot')",
            [&endpoint.id],
        )
        .unwrap();
        drop(db);
        let reopened = Store::open_existing(&path).unwrap();
        assert_eq!(
            reopened.active_run_sessions().unwrap()[0].endpoint,
            endpoint
        );
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn existing_database_open_preserves_operator_permissions_and_rejects_missing_path() {
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "vnet-open-existing-{}-{suffix}.sqlite",
            std::process::id()
        ));
        let store = Store::open(&path).unwrap();
        drop(store);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
            let opened = Store::open_existing(&path).unwrap();
            drop(opened);
            assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o660);
        }
        #[cfg(not(unix))]
        {
            let _ = Store::open_existing(&path).unwrap();
        }
        fs::remove_file(&path).unwrap();
        assert!(Store::open_existing(&path).is_err());
    }

    #[test]
    fn audit_events_survive_database_reopen_and_page_by_id() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("vnet-audit-{}-{suffix}.sqlite", std::process::id()));
        let store = Store::open(&path).unwrap();
        let actor = "a".repeat(64);
        let first = store
            .record_audit_start(100, "request-one", &actor, "POST", "/v1/networks")
            .unwrap();
        store.complete_audit_event(first, 101, 202).unwrap();
        let second = store
            .record_audit_start(102, "request-two", &actor, "DELETE", "/v1/networks/blue")
            .unwrap();
        store.complete_audit_event(second, 103, 204).unwrap();
        drop(store);

        let reopened = Store::open(&path).unwrap();
        let newest = reopened.audit_events(None, 1).unwrap();
        assert_eq!(newest[0].id, second);
        assert_eq!(newest[0].response_status, Some(204));
        let older = reopened.audit_events(Some(newest[0].id), 1).unwrap();
        assert_eq!(older[0].id, first);
        assert_eq!(older[0].request_id, "request-one");
        drop(reopened);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn identity_audit_context_is_bounded_and_migrated_additively() {
        let store = Store::in_memory().unwrap();
        let id = store
            .record_audit_start(
                100,
                "identity-event",
                &"a".repeat(64),
                "POST",
                "/v1/identity/enrollments",
            )
            .unwrap();
        store
            .record_identity_audit_context(
                id,
                &IdentityAuditContext {
                    operation: IdentityAuditOperation::EnrollmentIssue,
                    network: Some("blue".into()),
                    identity: Some("node-a".into()),
                },
            )
            .unwrap();
        let event = store.audit_events(None, 10).unwrap().remove(0);
        assert_eq!(
            event.identity_operation,
            Some(IdentityAuditOperation::EnrollmentIssue)
        );
        assert_eq!(event.identity_network.as_deref(), Some("blue"));
        assert_eq!(event.identity.as_deref(), Some("node-a"));
        assert!(
            store
                .record_identity_audit_context(
                    id,
                    &IdentityAuditContext {
                        operation: IdentityAuditOperation::EnrollmentIssue,
                        network: Some("blue".into()),
                        identity: Some("bad\nidentity".into()),
                    }
                )
                .is_err()
        );
    }

    #[test]
    fn local_audit_events_record_unix_actor_operation_revision_and_outcome() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "vnet-local-audit-{}-{suffix}.sqlite",
            std::process::id()
        ));
        let store = Store::open(&path).unwrap();
        let event = LocalAuditEvent {
            occurred_at: 200,
            request_id: "local-request-1".into(),
            actor_uid: 1001,
            operation: LocalAuditOperation::NetworkApply,
            target: "blue".into(),
        };
        let id = store.record_local_audit_start(&event).unwrap();
        store
            .complete_local_audit_event(id, 201, LocalAuditOutcome::Accepted, Some(7))
            .unwrap();

        let events = store.audit_events(None, 10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].id, id);
        assert_eq!(events[0].source, AuditSource::Cli);
        assert_eq!(events[0].actor_uid, Some(1001));
        assert_eq!(events[0].operation, Some(LocalAuditOperation::NetworkApply));
        assert_eq!(events[0].revision, Some(7));
        assert_eq!(events[0].outcome, Some(LocalAuditOutcome::Accepted));
        assert_eq!(events[0].actor_fingerprint, None);
        assert_eq!(events[0].method, None);
        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn local_identity_audit_records_safe_subject_and_preserves_old_schema_rows() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE audit_events(
            id INTEGER PRIMARY KEY AUTOINCREMENT,occurred_at INTEGER NOT NULL,completed_at INTEGER,
            request_id TEXT NOT NULL,actor_fingerprint TEXT,method TEXT,target TEXT NOT NULL,
            response_status INTEGER,source TEXT NOT NULL DEFAULT 'http' CHECK(source IN ('http','cli','helper')),
            actor_uid INTEGER CHECK(actor_uid BETWEEN 0 AND 4294967295),
            operation TEXT CHECK(operation IN ('network.apply','network.delete','endpoint.create','endpoint.delete','endpoint.cleanup','network.reconcile','overlay.reconcile')),
            revision INTEGER CHECK(revision >= 0),outcome TEXT CHECK(outcome IN ('accepted','rejected','applied','failed')),
            identity_operation TEXT CHECK(identity_operation IN ('enrollment.issue','enrollment.consume','membership.endpoint.set','membership.key.rotate','membership.revoke','agent_credential.provision','agent_credential.replace','agent_credential.revoke','agent_endpoint.assignments.set')),
            identity_network TEXT,identity TEXT,
            CHECK((source='http' AND actor_fingerprint IS NOT NULL AND method IS NOT NULL AND actor_uid IS NULL AND operation IS NULL AND revision IS NULL AND outcome IS NULL)
            OR (source IN ('cli','helper') AND actor_uid IS NOT NULL AND operation IS NOT NULL AND actor_fingerprint IS NULL AND method IS NULL AND response_status IS NULL AND ((completed_at IS NULL AND outcome IS NULL AND revision IS NULL) OR (completed_at IS NOT NULL AND outcome IS NOT NULL))))
        );
        INSERT INTO audit_events(id,occurred_at,completed_at,request_id,actor_fingerprint,method,target,response_status) VALUES(9,10,11,'old','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','POST','/v1/networks',202);
        INSERT INTO audit_events(id,occurred_at,completed_at,request_id,actor_fingerprint,method,target,response_status) VALUES(21,12,13,'deleted','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','POST','/v1/networks',202);
        DELETE FROM audit_events WHERE id=21;")
        .unwrap();
        let store = Store::from_connection(conn).unwrap();
        let id = store
            .record_local_identity_audit_start(
                &LocalAuditEvent {
                    occurred_at: 20,
                    request_id: "identity-local".into(),
                    actor_uid: 1000,
                    operation: LocalAuditOperation::IdentityEndpointSet,
                    target: "identity/endpoint".into(),
                },
                &IdentityAuditContext {
                    operation: IdentityAuditOperation::MembershipEndpointSet,
                    network: Some("blue".into()),
                    identity: Some("node-a".into()),
                },
            )
            .unwrap();
        assert_eq!(id, 22);
        store
            .complete_local_audit_event(id, 21, LocalAuditOutcome::Accepted, None)
            .unwrap();
        let events = store.audit_events(None, 10).unwrap();
        assert_eq!(events[1].id, 9);
        assert_eq!(events[0].identity, Some("node-a".into()));
        assert_eq!(events[0].identity_network.as_deref(), Some("blue"));
        assert_eq!(
            events[0].identity_operation,
            Some(IdentityAuditOperation::MembershipEndpointSet)
        );
        let serialized = serde_json::to_string(&events).unwrap();
        assert!(!serialized.contains("198.51.100.20:51820"));
        assert!(!serialized.contains("private-key"));
    }

    #[test]
    fn legacy_audit_migration_preserves_pending_rows_and_deleted_id_watermark() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE audit_events(id INTEGER PRIMARY KEY AUTOINCREMENT, occurred_at INTEGER NOT NULL, completed_at INTEGER, request_id TEXT NOT NULL, actor_fingerprint TEXT NOT NULL, method TEXT NOT NULL, target TEXT NOT NULL, response_status INTEGER);
            INSERT INTO audit_events VALUES(4,100,101,'complete','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','POST','/v1/networks',202);
            INSERT INTO audit_events VALUES(10,102,NULL,'pending','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','DELETE','/v1/networks/blue',NULL);
            INSERT INTO audit_events VALUES(41,103,NULL,'deleted','cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc','POST','/v1/networks',NULL);
            DELETE FROM audit_events WHERE id=41;").unwrap();
        let store = Store::from_connection(conn).unwrap();
        let events = store.audit_events(None, 10).unwrap();
        assert_eq!(
            events.iter().map(|event| event.id).collect::<Vec<_>>(),
            [10, 4]
        );
        assert_eq!(events[0].source, AuditSource::Http);
        assert_eq!(events[0].completed_at, None);
        assert_eq!(events[0].method.as_deref(), Some("DELETE"));
        assert_eq!(events[1].response_status, Some(202));
        assert_eq!(events[1].actor_uid, None);
        assert_eq!(events[1].operation, None);
        let id = store
            .record_local_audit_start(&LocalAuditEvent {
                occurred_at: 200,
                request_id: "new-local".into(),
                actor_uid: 0,
                operation: LocalAuditOperation::EndpointDelete,
                target: "blue/worker".into(),
            })
            .unwrap();
        assert_eq!(id, 42);
        store.complete_audit_event(10, 202, 204).unwrap();
        let conn = Arc::try_unwrap(store.0).unwrap().into_inner().unwrap();
        let reopened = Store::from_connection(conn).unwrap();
        assert_eq!(reopened.audit_events(None, 10).unwrap()[0].id, 42);
    }

    #[test]
    fn local_audit_validation_and_completion_preserve_event_kind_and_first_result() {
        let store = Store::in_memory().unwrap();
        let event = LocalAuditEvent {
            occurred_at: 200,
            request_id: "local-validation".into(),
            actor_uid: u32::MAX,
            operation: LocalAuditOperation::NetworkReconcile,
            target: "blue".into(),
        };
        for target in ["", "blue\nsecret", "/etc/private-key", "Invalid_Name"] {
            let invalid = LocalAuditEvent {
                target: target.into(),
                ..event.clone()
            };
            assert!(store.record_local_audit_start(&invalid).is_err());
        }
        for request_id in ["", "bad\nrequest"] {
            let invalid = LocalAuditEvent {
                request_id: request_id.into(),
                ..event.clone()
            };
            assert!(store.record_local_audit_start(&invalid).is_err());
        }
        assert!(
            store
                .record_local_audit_start(&LocalAuditEvent {
                    occurred_at: 0,
                    ..event.clone()
                })
                .is_err()
        );
        let local = store.record_helper_audit_start(&event).unwrap();
        let http = store
            .record_audit_start(
                200,
                "http-validation",
                &"a".repeat(64),
                "POST",
                "/v1/networks",
            )
            .unwrap();
        assert!(store.complete_audit_event(local, 201, 200).is_err());
        assert!(
            store
                .complete_local_audit_event(http, 201, LocalAuditOutcome::Applied, Some(1))
                .is_err()
        );
        assert!(
            store
                .complete_local_audit_event(local, 199, LocalAuditOutcome::Applied, Some(1))
                .is_err()
        );
        assert!(
            store
                .complete_local_audit_event(local, 201, LocalAuditOutcome::Applied, Some(-1))
                .is_err()
        );
        store
            .complete_local_audit_event(local, 201, LocalAuditOutcome::Applied, Some(1))
            .unwrap();
        assert!(
            store
                .complete_local_audit_event(local, 202, LocalAuditOutcome::Failed, None)
                .is_err()
        );
        let events = store.audit_events(None, 10).unwrap();
        assert_eq!(events[1].source, AuditSource::Helper);
        assert_eq!(events[1].actor_uid, Some(u32::MAX));
        assert_eq!(events[1].outcome, Some(LocalAuditOutcome::Applied));
        assert_eq!(events[1].response_status, None);
        assert_eq!(events[0].completed_at, None);
    }

    #[cfg(unix)]
    #[test]
    fn existing_database_open_rejects_symlink() {
        use std::os::unix::fs::symlink;
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "vnet-open-existing-{}-{suffix}.sqlite",
            std::process::id()
        ));
        let alias = path.with_extension("link");
        let store = Store::open(&path).unwrap();
        drop(store);
        symlink(&path, &alias).unwrap();
        assert!(Store::open_existing(&alias).is_err());
        fs::remove_file(alias).unwrap();
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn existing_database_open_rejects_non_regular_file() {
        let path = std::env::temp_dir().join(format!(
            "vnet-open-existing-directory-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        assert!(Store::open_existing(&path).is_err());
        std::fs::remove_dir(path).unwrap();
    }

    fn config() -> NetworkConfig {
        NetworkConfig {
            network: NetworkSpec {
                name: "production".into(),
                cidr: IpNet::from_str("10.100.0.0/16").unwrap(),
                default_policy: "deny".into(),
                encryption: "wireguard".into(),
            },
            subnets: vec![SubnetSpec {
                name: "frontend".into(),
                cidr: IpNet::from_str("10.100.1.0/24").unwrap(),
            }],
            policies: vec![],
            peering_policies: vec![],
            dns: None,
            gateway: None,
        }
    }

    fn second_config(name: &str, cidr: &str, subnet: &str) -> NetworkConfig {
        let mut config = config();
        config.network.name = name.into();
        config.network.cidr = cidr.parse().unwrap();
        config.subnets[0].cidr = subnet.parse().unwrap();
        config
    }

    #[test]
    fn network_limit_rejects_new_network_atomically_but_allows_replacement_at_limit() {
        let store = Store::in_memory().unwrap();
        for index in 0..MAX_NETWORKS {
            let first = index / 256;
            let second = index % 256;
            let network = format!("10.{first}.{second}.0/24");
            let subnet = format!("10.{first}.{second}.0/28");
            store
                .apply(&second_config(
                    &format!("network-{index}"),
                    &network,
                    &subnet,
                ))
                .unwrap();
        }

        let rejected = second_config("network-over", "10.4.0.0/24", "10.4.0.0/28");
        assert!(store.apply(&rejected).is_err());
        assert!(matches!(
            store.get_network("network-over"),
            Err(StoreError::NotFound(_))
        ));
        assert_eq!(store.networks().unwrap().len(), MAX_NETWORKS);

        let replacement = second_config("network-0", "10.0.0.0/24", "10.0.0.0/28");
        assert_eq!(store.apply(&replacement).unwrap().revision, 2);

        let removed = store.request_network_removal("network-1").unwrap();
        assert!(matches!(
            store.apply(&second_config("network-over", "10.4.0.0/24", "10.4.0.0/28")),
            Err(StoreError::NetworkLimitExceeded {
                limit: MAX_NETWORKS
            })
        ));
        store
            .acknowledge_removed("network-1", removed.revision)
            .unwrap();
        assert!(
            store
                .apply(&second_config("network-over", "10.4.0.0/24", "10.4.0.0/28"))
                .is_ok()
        );
    }

    #[test]
    fn agent_assignment_limit_rejects_new_assignment_atomically_but_allows_update_at_limit() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let first = store
            .create_endpoint("production", "frontend", "first")
            .unwrap();
        let second = store
            .create_endpoint("production", "frontend", "second")
            .unwrap();
        store
            .set_agent_endpoints("node-0", "production", std::slice::from_ref(&first.id))
            .unwrap();
        for index in 1..MAX_AGENT_ASSIGNMENTS_PER_NETWORK {
            store
                .set_agent_endpoints(&format!("node-{index}"), "production", &[])
                .unwrap();
        }

        let count: i64 = store
            .0
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM authority_assignments WHERE network='production'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, MAX_AGENT_ASSIGNMENTS_PER_NETWORK as i64);
        assert!(matches!(
            store.set_agent_endpoints("node-over", "production", &[]),
            Err(StoreError::AgentAssignmentLimitExceeded {
                limit: MAX_AGENT_ASSIGNMENTS_PER_NETWORK
            })
        ));
        let after_rejection: i64 = store
            .0
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM authority_assignments WHERE network='production'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(after_rejection, count, "rejected assignment leaves no row");

        store
            .set_agent_endpoints("node-0", "production", std::slice::from_ref(&second.id))
            .unwrap();
    }

    #[test]
    fn network_peering_requires_bilateral_approval_and_revokes_immediately() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        store
            .apply(&second_config(
                "analytics",
                "10.200.0.0/16",
                "10.200.1.0/24",
            ))
            .unwrap();

        let pending = store
            .approve_network_peering("production", "analytics")
            .unwrap();
        assert!(pending.approved_by_network);
        assert!(!pending.approved_by_peer);
        assert!(!pending.active);
        assert_eq!(
            store.network_peerings("analytics").unwrap()[0],
            NetworkPeering {
                network: "analytics".into(),
                peer: "production".into(),
                approved_by_network: false,
                approved_by_peer: true,
                active: false,
            }
        );

        let active = store
            .approve_network_peering("analytics", "production")
            .unwrap();
        assert!(active.active);
        assert!(
            store
                .approve_network_peering("analytics", "production")
                .unwrap()
                .active
        );

        store
            .revoke_network_peering("production", "analytics")
            .unwrap();
        assert!(store.network_peerings("production").unwrap().is_empty());
        assert!(matches!(
            store.revoke_network_peering("production", "analytics"),
            Err(StoreError::PeeringNotFound { .. })
        ));
    }

    #[test]
    fn network_peering_rejects_overlaps_and_network_updates_that_create_them() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        store
            .apply(&second_config(
                "analytics",
                "10.100.0.0/16",
                "10.100.1.128/25",
            ))
            .unwrap();
        assert!(matches!(
            store.approve_network_peering("production", "analytics"),
            Err(StoreError::PeerPrefixOverlap)
        ));

        store
            .apply(&second_config("isolated", "10.201.0.0/16", "10.201.1.0/24"))
            .unwrap();
        store
            .approve_network_peering("production", "isolated")
            .unwrap();
        store
            .approve_network_peering("isolated", "production")
            .unwrap();
        let mut changed = second_config("production", "10.0.0.0/8", "10.201.1.0/24");
        assert!(matches!(
            store.apply_if_revision(&changed, Some(3)),
            Err(StoreError::PeerPrefixOverlap)
        ));
        changed.subnets[0].cidr = "10.100.1.0/24".parse().unwrap();
        assert!(store.apply_if_revision(&changed, Some(3)).is_ok());
    }

    #[test]
    fn network_peering_rejects_policy_references_to_missing_peer_subnets() {
        let store = Store::in_memory().unwrap();
        let mut production = config();
        production.peering_policies = vec![vnet_core::PeeringPolicySpec {
            name: "frontend-to-database".into(),
            source_network: "production".into(),
            source_subnet: "frontend".into(),
            source_endpoint_id: None,
            destination_network: "analytics".into(),
            destination_subnet: "missing".into(),
            destination_endpoint_id: None,
            protocol: vnet_core::Protocol::Tcp,
            ports: vec![5432],
            action: vnet_core::PolicyAction::Allow,
        }];
        store.apply(&production).unwrap();
        store
            .apply(&second_config(
                "analytics",
                "10.200.0.0/16",
                "10.200.1.0/24",
            ))
            .unwrap();
        assert!(matches!(
            store.approve_network_peering("production", "analytics"),
            Err(StoreError::PeerSubnetNotFound { .. })
        ));
    }

    #[test]
    fn network_peering_requires_selected_peer_endpoint_in_policy_subnet() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        store
            .apply(&second_config(
                "analytics",
                "10.200.0.0/16",
                "10.200.1.0/24",
            ))
            .unwrap();
        let endpoint = store
            .create_endpoint("analytics", "frontend", "db")
            .unwrap();
        let local_endpoint = store
            .create_endpoint("production", "frontend", "web")
            .unwrap();
        let mut production = config();
        production.peering_policies = vec![vnet_core::PeeringPolicySpec {
            name: "frontend-to-database".into(),
            source_network: "production".into(),
            source_subnet: "frontend".into(),
            source_endpoint_id: Some(local_endpoint.id.clone()),
            destination_network: "analytics".into(),
            destination_subnet: "frontend".into(),
            destination_endpoint_id: Some(endpoint.id.clone()),
            protocol: vnet_core::Protocol::Tcp,
            ports: vec![5432],
            action: vnet_core::PolicyAction::Allow,
        }];
        store.apply(&production).unwrap();
        store
            .approve_network_peering("production", "analytics")
            .unwrap();

        production.peering_policies[0].source_endpoint_id = Some("f".repeat(32));
        assert!(matches!(
            store.apply_if_revision(&production, Some(4)),
            Err(StoreError::PeerEndpointNotFound { .. })
        ));

        production.peering_policies[0].source_endpoint_id = Some(local_endpoint.id);
        production.peering_policies[0].destination_endpoint_id = Some("0".repeat(32));
        assert!(matches!(
            store.apply_if_revision(&production, Some(4)),
            Err(StoreError::PeerEndpointNotFound { .. })
        ));

        production.peering_policies[0].destination_endpoint_id = Some(endpoint.id);
        assert!(store.apply_if_revision(&production, Some(4)).is_ok());
    }

    #[test]
    fn unchanged_stale_peering_selector_does_not_block_config_updates() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        store
            .apply(&second_config(
                "analytics",
                "10.200.0.0/16",
                "10.200.1.0/24",
            ))
            .unwrap();
        let endpoint = store
            .create_endpoint("analytics", "frontend", "db")
            .unwrap();
        let local_endpoint = store
            .create_endpoint("production", "frontend", "web")
            .unwrap();
        let mut production = config();
        production.peering_policies = vec![vnet_core::PeeringPolicySpec {
            name: "frontend-to-database".into(),
            source_network: "production".into(),
            source_subnet: "frontend".into(),
            source_endpoint_id: Some(local_endpoint.id),
            destination_network: "analytics".into(),
            destination_subnet: "frontend".into(),
            destination_endpoint_id: Some(endpoint.id),
            protocol: vnet_core::Protocol::Tcp,
            ports: vec![5432],
            action: vnet_core::PolicyAction::Allow,
        }];
        store.apply(&production).unwrap();
        store
            .approve_network_peering("production", "analytics")
            .unwrap();

        store.remove_endpoint("analytics", "db").unwrap();
        let (revision, mut updated) = store.get_network("production").unwrap();
        updated.peering_policies[0].ports.push(5433);
        assert!(store.apply_if_revision(&updated, Some(revision)).is_ok());

        let (revision, mut changed_selector) = store.get_network("production").unwrap();
        changed_selector.peering_policies[0].destination_endpoint_id = Some("f".repeat(32));
        assert!(matches!(
            store.apply_if_revision(&changed_selector, Some(revision)),
            Err(StoreError::PeerEndpointNotFound { .. })
        ));
    }

    #[test]
    fn network_peering_rejects_endpoint_id_from_another_peer_subnet() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let mut analytics = second_config("analytics", "10.200.0.0/16", "10.200.1.0/24");
        analytics.subnets.push(SubnetSpec {
            name: "backend".into(),
            cidr: "10.200.2.0/24".parse().unwrap(),
        });
        store.apply(&analytics).unwrap();
        let endpoint = store
            .create_endpoint("analytics", "frontend", "db")
            .unwrap();
        let mut production = config();
        production.peering_policies = vec![vnet_core::PeeringPolicySpec {
            name: "frontend-to-database".into(),
            source_network: "production".into(),
            source_subnet: "frontend".into(),
            source_endpoint_id: None,
            destination_network: "analytics".into(),
            destination_subnet: "backend".into(),
            destination_endpoint_id: Some(endpoint.id),
            protocol: vnet_core::Protocol::Tcp,
            ports: vec![5432],
            action: vnet_core::PolicyAction::Allow,
        }];
        store.apply(&production).unwrap();
        assert!(matches!(
            store.approve_network_peering("production", "analytics"),
            Err(StoreError::PeerEndpointSubnetMismatch { .. })
        ));
    }

    fn publish_current(
        store: &Store,
        node: &str,
        network: &str,
        payload: &serde_json::Value,
    ) -> Result<AuthoritySnapshot, StoreError> {
        let generation = store
            .authority_assignment(node, network)?
            .ok_or_else(|| StoreError::NotFound(network.into()))?
            .generation;
        store.publish_authority(node, network, generation, payload)
    }

    #[test]
    fn authority_publication_generation_fences_stale_writers() {
        let store = Store::in_memory().unwrap();
        store.set_authority_controller("controller-a").unwrap();
        let old_generation = store
            .begin_authority_publication("node-a", "production")
            .unwrap();
        let current_generation = store
            .begin_authority_publication("node-a", "production")
            .unwrap();
        assert!(current_generation > old_generation);

        assert!(matches!(
            store.publish_authority(
                "node-a",
                "production",
                old_generation,
                &serde_json::json!({"state":"stale"}),
            ),
            Err(StoreError::AuthorityGenerationMismatch { current, expected, .. })
                if current == current_generation && expected == old_generation
        ));
        let assignment = store
            .authority_assignment("node-a", "production")
            .unwrap()
            .unwrap();
        assert!(assignment.dirty);
        assert_eq!(assignment.generation, current_generation);

        let published = store
            .publish_authority(
                "node-a",
                "production",
                current_generation,
                &serde_json::json!({"state":"current"}),
            )
            .unwrap();
        assert!(
            !store
                .authority_assignment("node-a", "production")
                .unwrap()
                .unwrap()
                .dirty
        );

        let next_generation = store
            .begin_authority_publication("node-a", "production")
            .unwrap();
        assert!(matches!(
            store.publish_authority(
                "node-a",
                "production",
                current_generation,
                &serde_json::json!({"state":"late"}),
            ),
            Err(StoreError::AuthorityGenerationMismatch { .. })
        ));
        let latest = store
            .publish_authority(
                "node-a",
                "production",
                next_generation,
                &serde_json::json!({"state":"current"}),
            )
            .unwrap();
        assert_eq!(latest.revision, published.revision);
    }

    #[test]
    fn legacy_authority_assignments_migrate_with_generation_zero() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE authority_assignments(node TEXT NOT NULL,network TEXT NOT NULL,revision INTEGER,dirty INTEGER NOT NULL CHECK(dirty IN(0,1)),PRIMARY KEY(node,network));
             INSERT INTO authority_assignments(node,network,revision,dirty) VALUES('node-a','production',7,1);",
        )
        .unwrap();
        let store = Store::from_connection(conn).unwrap();
        let assignment = store
            .authority_assignment("node-a", "production")
            .unwrap()
            .unwrap();
        assert_eq!(assignment.generation, 0);
        assert!(assignment.dirty);
        assert_eq!(
            store
                .begin_authority_publication("node-a", "production")
                .unwrap(),
            1
        );
    }

    #[test]
    fn agent_endpoint_assignments_are_scoped_unique_and_close_dirty_leases() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let mut green_config = config();
        green_config.network.name = "green".into();
        store.apply(&green_config).unwrap();
        store.set_authority_controller("controller-a").unwrap();

        let first = store
            .create_endpoint("production", "frontend", "first")
            .unwrap();
        let second = store
            .create_endpoint("production", "frontend", "second")
            .unwrap();
        let foreign = store
            .create_endpoint("green", "frontend", "foreign")
            .unwrap();

        assert!(matches!(
            store.set_agent_endpoints("node-a", "production", std::slice::from_ref(&foreign.id)),
            Err(StoreError::EndpointNotFound { .. })
        ));

        store
            .set_agent_endpoints("node-a", "production", std::slice::from_ref(&first.id))
            .unwrap();
        assert_eq!(
            store
                .assigned_endpoints("node-a", "production")
                .unwrap()
                .into_iter()
                .map(|endpoint| endpoint.id)
                .collect::<Vec<_>>(),
            vec![first.id.clone()]
        );
        assert!(
            store
                .authority_assignment("node-a", "production")
                .unwrap()
                .unwrap()
                .dirty
        );
        assert!(
            store
                .issue_lease("node-a", "production", "challenge-a", 30, 10)
                .is_err()
        );

        publish_current(
            &store,
            "node-a",
            "production",
            &serde_json::json!({"state":"present","endpoints":[first.id]}),
        )
        .unwrap();
        store
            .set_agent_endpoints("node-a", "production", std::slice::from_ref(&first.id))
            .unwrap();
        assert!(
            !store
                .authority_assignment("node-a", "production")
                .unwrap()
                .unwrap()
                .dirty
        );
        store
            .issue_lease("node-a", "production", "challenge-b", 30, 11)
            .unwrap();

        assert!(matches!(
            store.set_agent_endpoints("node-b", "production", std::slice::from_ref(&first.id)),
            Err(StoreError::EndpointAssigned { node, .. }) if node == "node-a"
        ));

        store
            .set_agent_endpoints("node-a", "production", std::slice::from_ref(&second.id))
            .unwrap();
        assert_eq!(
            store
                .assigned_endpoints("node-a", "production")
                .unwrap()
                .into_iter()
                .map(|endpoint| endpoint.id)
                .collect::<Vec<_>>(),
            vec![second.id]
        );
        assert!(
            store
                .authority_assignment("node-a", "production")
                .unwrap()
                .unwrap()
                .dirty
        );
        assert!(store.current_authority("node-a", "production").is_err());
        assert!(
            store
                .issue_lease("node-a", "production", "challenge-c", 30, 12)
                .is_err()
        );
    }

    #[test]
    fn initial_empty_agent_endpoint_assignment_creates_dirty_authority_once() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();

        store
            .set_agent_endpoints("node-empty", "production", &[])
            .unwrap();
        let first = store
            .authority_assignment("node-empty", "production")
            .unwrap()
            .expect("empty assignment must create an authority row");
        assert_eq!(first.revision, None);
        assert!(first.dirty);
        assert!(
            store
                .assigned_endpoints("node-empty", "production")
                .unwrap()
                .is_empty()
        );

        store
            .set_agent_endpoints("node-empty", "production", &[])
            .unwrap();
        let second = store
            .authority_assignment("node-empty", "production")
            .unwrap()
            .expect("repeated empty assignment keeps authority row");
        assert_eq!(second, first);
    }

    #[test]
    fn endpoint_and_network_removal_dirty_remote_authorities_before_cascade() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        store.set_authority_controller("controller-a").unwrap();
        let endpoint = store
            .create_endpoint("production", "frontend", "worker")
            .unwrap();
        store
            .set_agent_endpoints("node-a", "production", std::slice::from_ref(&endpoint.id))
            .unwrap();
        publish_current(
            &store,
            "node-a",
            "production",
            &serde_json::json!({"state":"present"}),
        )
        .unwrap();
        let generation = store
            .begin_authority_publication("node-b", "production")
            .unwrap();
        store
            .publish_authority(
                "node-b",
                "production",
                generation,
                &serde_json::json!({"state":"present"}),
            )
            .unwrap();

        store.remove_endpoint("production", "worker").unwrap();
        assert!(
            store
                .authority_assignment("node-a", "production")
                .unwrap()
                .unwrap()
                .dirty
        );
        assert!(
            store
                .assigned_endpoints("node-a", "production")
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .issue_lease("node-a", "production", "challenge-endpoint-delete", 30, 20)
                .is_err()
        );
        assert!(
            store
                .authority_assignment("node-b", "production")
                .unwrap()
                .unwrap()
                .dirty
        );
        assert!(
            store
                .issue_lease(
                    "node-b",
                    "production",
                    "challenge-endpoint-delete-b",
                    30,
                    20
                )
                .is_err()
        );

        let replacement = store
            .create_endpoint("production", "frontend", "replacement")
            .unwrap();
        store
            .set_agent_endpoints("node-a", "production", &[replacement.id])
            .unwrap();
        publish_current(
            &store,
            "node-a",
            "production",
            &serde_json::json!({"state":"present"}),
        )
        .unwrap();
        store.remove_network("production").unwrap();
        assert!(
            store
                .authority_assignment("node-a", "production")
                .unwrap()
                .unwrap()
                .dirty
        );
        assert!(
            store
                .assigned_endpoints("node-a", "production")
                .unwrap()
                .is_empty()
        );
    }

    #[cfg(unix)]
    #[test]
    fn authority_revision_survives_withdrawal_recreation_and_restart() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "vnet-authority-{}-{suffix}.sqlite",
            std::process::id()
        ));
        let store = Store::open(&path).unwrap();
        store.set_authority_controller("controller-a").unwrap();
        store
            .begin_authority_publication("node-a", "production")
            .unwrap();
        let present = serde_json::json!({"state":"present","policy":{"default":"deny"}});
        let first = publish_current(&store, "node-a", "production", &present).unwrap();
        assert_eq!(
            publish_current(&store, "node-a", "production", &present).unwrap(),
            first
        );
        store
            .begin_authority_publication("node-a", "production")
            .unwrap();
        let withdrawn = publish_current(
            &store,
            "node-a",
            "production",
            &serde_json::json!({"state":"withdrawn"}),
        )
        .unwrap();
        assert!(withdrawn.revision > first.revision);
        drop(store);

        let reopened = Store::open(&path).unwrap();
        reopened.set_authority_controller("controller-a").unwrap();
        reopened
            .begin_authority_publication("node-a", "production")
            .unwrap();
        let recreated = publish_current(&reopened, "node-a", "production", &present).unwrap();
        assert!(recreated.revision > withdrawn.revision);
        assert!(matches!(
            reopened.set_authority_controller("controller-b"),
            Err(StoreError::Stored(_))
        ));
        drop(reopened);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn dirty_or_inconsistent_authority_cannot_issue_a_lease() {
        let store = Store::in_memory().unwrap();
        store.set_authority_controller("controller-a").unwrap();
        store
            .begin_authority_publication("node-a", "production")
            .unwrap();
        publish_current(
            &store,
            "node-a",
            "production",
            &serde_json::json!({"state":"present"}),
        )
        .unwrap();
        let grant = store
            .issue_lease("node-a", "production", "fresh-challenge", 60, 1000)
            .unwrap();
        assert_eq!(grant.snapshot.revision, 1);
        assert!(
            store
                .issue_lease("node-a", "production", "fresh-challenge", 60, 1000)
                .is_err()
        );
        store
            .begin_authority_publication("node-a", "production")
            .unwrap();
        assert!(store.current_authority("node-a", "production").is_err());
        assert!(
            store
                .issue_lease("node-a", "production", "another-challenge", 60, 1001)
                .is_err()
        );
        assert!(
            store
                .authority_assignment("node-a", "production")
                .unwrap()
                .unwrap()
                .dirty
        );
    }

    #[test]
    fn agent_status_is_scoped_to_issued_grants_and_rejects_old_reports() {
        let store = Store::in_memory().unwrap();
        store.set_authority_controller("controller-a").unwrap();
        for node in ["node-a", "node-b"] {
            store
                .begin_authority_publication(node, "production")
                .unwrap();
            publish_current(
                &store,
                node,
                "production",
                &serde_json::json!({"state":"present","node":node}),
            )
            .unwrap();
        }
        let a = store
            .issue_lease("node-a", "production", "challenge-a", 30, 10)
            .unwrap();
        let b = store
            .issue_lease("node-b", "production", "challenge-b", 30, 10)
            .unwrap();
        let report = AgentStatusReport {
            controller: "controller-a".into(),
            node: "node-a".into(),
            network: "production".into(),
            grant_id: a.grant_id,
            report_sequence: 1,
            observed_revision: a.snapshot.revision,
            applied_revision: Some(a.snapshot.revision),
            status: "applied".into(),
            received_at: 20,
        };
        store.record_agent_status(&report, 77).unwrap();
        let stored_report = store.agent_status("node-a", "production").unwrap().unwrap();
        assert_eq!(stored_report.received_at, 77);
        assert_eq!(stored_report.report_sequence, report.report_sequence);
        assert_eq!(store.agent_status("node-b", "production").unwrap(), None);
        assert_eq!(
            store
                .authority_assignments(Some("production"))
                .unwrap()
                .len(),
            2
        );
        store
            .begin_authority_publication("node-a", "production")
            .unwrap();
        assert!(
            store
                .authority_assignments(Some("production"))
                .unwrap()
                .iter()
                .any(|a| a.node == "node-a" && a.dirty)
        );
        let mut wrong_node = report.clone();
        wrong_node.node = "node-b".into();
        assert!(store.record_agent_status(&wrong_node, 78).is_err());
        let mut stale = report;
        stale.status = "degraded".into();
        assert!(store.record_agent_status(&stale, 79).is_err());
        let mut b_report = AgentStatusReport {
            controller: "controller-a".into(),
            node: "node-b".into(),
            network: "production".into(),
            grant_id: b.grant_id,
            report_sequence: 1,
            observed_revision: b.snapshot.revision,
            applied_revision: None,
            status: "pending".into(),
            received_at: 21,
        };
        store.record_agent_status(&b_report, 80).unwrap();
        assert_eq!(
            store
                .agent_status("node-b", "production")
                .unwrap()
                .unwrap()
                .status,
            "pending"
        );
        b_report.applied_revision = Some(b_report.observed_revision + 1);
        assert!(store.record_agent_status(&b_report, 81).is_err());
    }

    #[test]
    fn endpoint_tombstone_waits_for_every_assigned_agent_acknowledgment() {
        let store = Store::in_memory().unwrap();
        store.set_authority_controller("controller-a").unwrap();
        let endpoint = serde_json::json!({
            "id":"0123456789abcdef0123456789abcdef",
            "network":"production",
            "subnet":"frontend",
            "name":"frontend",
            "address":"10.0.0.2",
            "attachment":"namespace"
        });
        let payload = serde_json::json!({
            "schemaVersion":1,
            "state":"present",
            "endpoints":[],
            "removedEndpoints":[endpoint]
        });
        let mut grants = Vec::new();
        for node in ["node-a", "node-b"] {
            store
                .begin_authority_publication(node, "production")
                .unwrap();
            publish_current(&store, node, "production", &payload).unwrap();
            grants.push((
                node,
                store
                    .issue_lease(node, "production", &format!("challenge-{node}"), 60, 100)
                    .unwrap(),
            ));
        }
        {
            let guard = store.0.lock().unwrap();
            guard.execute(
                "INSERT INTO removed_endpoints(network,id,revision,endpoint) VALUES('production',?1,2,?2)",
                rusqlite::params![endpoint["id"].as_str().unwrap(),endpoint.to_string()],
            ).unwrap();
            for node in ["node-a", "node-b"] {
                guard.execute(
                    "INSERT INTO agent_endpoint_retirements(node,network,id,endpoint) VALUES(?1,'production',?2,?3)",
                    rusqlite::params![node,endpoint["id"].as_str().unwrap(),endpoint.to_string()],
                ).unwrap();
            }
        }
        let report_for = |node: &str, grant_id: i64, revision: i64| AgentStatusReport {
            controller: "controller-a".into(),
            node: node.into(),
            network: "production".into(),
            grant_id,
            report_sequence: 1,
            observed_revision: revision,
            applied_revision: Some(revision),
            status: "applied".into(),
            received_at: 101,
        };
        let (_, grant_a) = &grants[0];
        store
            .record_agent_status(
                &report_for("node-a", grant_a.grant_id, grant_a.snapshot.revision),
                101,
            )
            .unwrap();
        {
            let guard = store.0.lock().unwrap();
            let tombstones: i64 = guard
                .query_row("SELECT COUNT(*) FROM removed_endpoints", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(tombstones, 1, "node-b has not acknowledged the tombstone");
        }
        let (_, grant_b) = &grants[1];
        store
            .record_agent_status(
                &report_for("node-b", grant_b.grant_id, grant_b.snapshot.revision),
                102,
            )
            .unwrap();
        let guard = store.0.lock().unwrap();
        let tombstones: i64 = guard
            .query_row("SELECT COUNT(*) FROM removed_endpoints", [], |row| {
                row.get(0)
            })
            .unwrap();
        let retirements: i64 = guard
            .query_row(
                "SELECT COUNT(*) FROM agent_endpoint_retirements",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tombstones, 0);
        // Per-node cleanup remains part of its last published digest and is
        // compacted by the next assignment change, not by status reporting.
        assert_eq!(retirements, 2);
    }

    #[test]
    fn grant_history_is_bounded_and_pruned_grants_cannot_authorize_reports() {
        let store = Store::in_memory().unwrap();
        store.set_authority_controller("controller-a").unwrap();
        store
            .begin_authority_publication("node-a", "production")
            .unwrap();
        let snapshot = publish_current(
            &store,
            "node-a",
            "production",
            &serde_json::json!({"state":"present"}),
        )
        .unwrap();
        let oldest = store
            .issue_lease("node-a", "production", "challenge-0", 30, 0)
            .unwrap();
        let report = AgentStatusReport {
            controller: "controller-a".into(),
            node: "node-a".into(),
            network: "production".into(),
            grant_id: oldest.grant_id,
            report_sequence: 1,
            observed_revision: snapshot.revision,
            applied_revision: None,
            status: "pending".into(),
            received_at: 1,
        };
        store.record_agent_status(&report, 1).unwrap();
        for index in 1..=(AUTHORITY_GRANTS_PER_ASSIGNMENT as usize) {
            store
                .issue_lease("node-a", "production", &format!("challenge-{index}"), 30, 0)
                .unwrap();
        }
        let count: i64 = store.0.lock().unwrap().query_row(
            "SELECT COUNT(*) FROM authority_grants WHERE node='node-a' AND network='production'",
            [],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(count, AUTHORITY_GRANTS_PER_ASSIGNMENT);
        assert_eq!(
            store.agent_status("node-a", "production").unwrap().unwrap(),
            report
        );
        let replay = AgentStatusReport {
            report_sequence: 2,
            ..report
        };
        assert!(store.record_agent_status(&replay, 1).is_err());
    }

    #[test]
    fn authority_snapshots_retain_only_current_grant_and_status_revisions() {
        let store = Store::in_memory().unwrap();
        store.set_authority_controller("controller-a").unwrap();
        store
            .begin_authority_publication("node-a", "production")
            .unwrap();
        let first = publish_current(
            &store,
            "node-a",
            "production",
            &serde_json::json!({"revision": 0}),
        )
        .unwrap();
        let retained_grant = store
            .issue_lease("node-a", "production", "retained", 30, 0)
            .unwrap();
        let status = AgentStatusReport {
            controller: "controller-a".into(),
            node: "node-a".into(),
            network: "production".into(),
            grant_id: retained_grant.grant_id,
            report_sequence: 1,
            observed_revision: first.revision,
            applied_revision: Some(first.revision),
            status: "applied".into(),
            received_at: 1,
        };
        store.record_agent_status(&status, 1).unwrap();

        let mut prior = first;
        for index in 1..=300 {
            store
                .begin_authority_publication("node-a", "production")
                .unwrap();
            prior = publish_current(
                &store,
                "node-a",
                "production",
                &serde_json::json!({"revision": index}),
            )
            .unwrap();
        }
        let snapshots = store.0.lock().unwrap().query_row(
            "SELECT COUNT(*) FROM authority_snapshots WHERE node='node-a' AND network='production'",
            [], |row| row.get::<_, i64>(0),
        ).unwrap();
        assert_eq!(
            snapshots, 2,
            "current and grant/status referenced revisions remain"
        );
        assert!(
            store
                .current_authority("node-a", "production")
                .unwrap()
                .is_some()
        );
        let latest = store
            .issue_lease("node-a", "production", "latest", 30, 31)
            .unwrap();
        store
            .record_agent_status(
                &AgentStatusReport {
                    grant_id: latest.grant_id,
                    report_sequence: 2,
                    observed_revision: prior.revision,
                    applied_revision: Some(prior.revision),
                    received_at: 32,
                    ..status
                },
                32,
            )
            .unwrap();
        store
            .issue_lease("node-a", "production", "prune-status-history", 30, 32)
            .unwrap();
        let snapshots = store.0.lock().unwrap().query_row(
            "SELECT COUNT(*) FROM authority_snapshots WHERE node='node-a' AND network='production'",
            [], |row| row.get::<_, i64>(0),
        ).unwrap();
        assert_eq!(
            snapshots, 1,
            "expired grants and superseded statuses release old snapshots"
        );
        assert_eq!(prior.revision, 301);
    }

    #[test]
    fn legacy_dirty_assignment_migrates_last_published_endpoint_cleanup() {
        let path = std::env::temp_dir().join(format!(
            "vnet-retirement-migration-{}.sqlite",
            std::process::id()
        ));
        let store = Store::open(&path).unwrap();
        store.set_authority_controller("controller-a").unwrap();
        let config = config();
        let network = &config.network.name;
        store.apply(&config).unwrap();
        let endpoint = store
            .create_endpoint(network, &config.subnets[0].name, "web")
            .unwrap();
        store
            .set_agent_endpoints("node-a", network, std::slice::from_ref(&endpoint.id))
            .unwrap();
        publish_current(&store, "node-a", network,
            &serde_json::json!({"schemaVersion":1, "state":"present", "endpoints":[endpoint], "removedEndpoints":[]})).unwrap();
        store.set_agent_endpoints("node-a", network, &[]).unwrap();
        store
            .0
            .lock()
            .unwrap()
            .execute_batch("DROP TABLE agent_endpoint_retirements")
            .unwrap();
        drop(store);
        let reopened = Store::open(&path).unwrap();
        let retired = reopened.retired_agent_endpoints("node-a", network).unwrap();
        assert_eq!(retired.len(), 1);
        assert_eq!(retired[0].id, endpoint.id);
        assert!(
            reopened
                .assigned_endpoints("node-a", network)
                .unwrap()
                .is_empty()
        );
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn offline_report_survives_legacy_migration_restart_and_grant_expiration() {
        let path = std::env::temp_dir().join(format!(
            "vnet-status-migration-{}.sqlite",
            std::process::id()
        ));
        let store = Store::open(&path).unwrap();
        store.set_authority_controller("controller-a").unwrap();
        for node in ["offline", "online"] {
            store.begin_authority_publication(node, "blue").unwrap();
            publish_current(
                &store,
                node,
                "blue",
                &serde_json::json!({"state":"present"}),
            )
            .unwrap();
        }
        let grant = store
            .issue_lease("offline", "blue", "challenge", 10, 100)
            .unwrap();
        let report = AgentStatusReport {
            controller: "controller-a".into(),
            node: "offline".into(),
            network: "blue".into(),
            grant_id: grant.grant_id,
            report_sequence: 1,
            observed_revision: grant.snapshot.revision,
            applied_revision: Some(grant.snapshot.revision),
            status: "applied".into(),
            received_at: 101,
        };
        store.record_agent_status(&report, 101).unwrap();
        store.0.lock().unwrap().execute_batch("ALTER TABLE authority_status RENAME TO saved;
            CREATE TABLE authority_status(node TEXT NOT NULL, network TEXT NOT NULL, grant_id INTEGER NOT NULL,
                report_sequence INTEGER NOT NULL, observed_revision INTEGER NOT NULL, applied_revision INTEGER,
                status TEXT NOT NULL, received_at INTEGER NOT NULL, PRIMARY KEY(node,network),
                FOREIGN KEY(grant_id) REFERENCES authority_grants(grant_id));
            INSERT INTO authority_status SELECT node,network,grant_id,report_sequence,observed_revision,applied_revision,status,received_at FROM saved;
            DROP TABLE saved").unwrap();
        drop(store);
        let reopened = Store::open(&path).unwrap();
        reopened
            .issue_lease("online", "blue", "fresh", 10, 200)
            .unwrap();
        assert_eq!(
            reopened
                .node_authority_status("offline", "blue")
                .unwrap()
                .unwrap()
                .last_report,
            Some((report.clone(), 110))
        );
        assert!(
            reopened
                .record_agent_status(
                    &AgentStatusReport {
                        report_sequence: 2,
                        ..report
                    },
                    201
                )
                .is_err()
        );
        assert!(reopened.agent_status("online", "blue").unwrap().is_none());
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn revisions_increase_when_configuration_is_applied() {
        let store = Store::in_memory().unwrap();
        assert_eq!(store.apply(&config()).unwrap().revision, 1);
        assert_eq!(store.apply(&config()).unwrap().revision, 2);
    }

    #[test]
    fn checked_apply_rejects_missing_and_stale_revisions_without_mutating() {
        let store = Store::in_memory().unwrap();
        store.apply_if_revision(&config(), None).unwrap();

        assert!(matches!(
            store.apply_if_revision(&config(), None),
            Err(StoreError::PreconditionRequired(name)) if name == "production"
        ));
        assert!(matches!(
            store.apply_if_revision(&config(), Some(0)),
            Err(StoreError::RevisionMismatch {
                current: 1,
                expected: 0,
                ..
            })
        ));
        assert_eq!(store.get_network("production").unwrap().0, 1);
        assert_eq!(
            store
                .apply_if_revision(&config(), Some(1))
                .unwrap()
                .revision,
            2
        );
    }

    #[test]
    fn endpoint_revision_check_and_write_are_one_atomic_operation() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        store
            .create_endpoint_if_revision("production", "frontend", "first", 1)
            .unwrap();

        assert!(matches!(
            store.create_endpoint_if_revision("production", "frontend", "stale", 1),
            Err(StoreError::RevisionMismatch {
                current: 2,
                expected: 1,
                ..
            })
        ));
        assert_eq!(store.endpoints(Some("production")).unwrap().len(), 1);
        assert_eq!(store.get_network("production").unwrap().0, 2);
    }

    #[test]
    fn endpoint_allocations_are_unique_and_reserve_gateway_address() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let first = store
            .create_endpoint("production", "frontend", "web")
            .unwrap();
        let second = store
            .create_endpoint("production", "frontend", "api")
            .unwrap();
        assert_eq!(first.address.to_string(), "10.100.1.2");
        assert_eq!(second.address.to_string(), "10.100.1.3");
    }

    #[test]
    fn retries_tombstone_from_an_existing_deterministic_endpoint_id() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        store
            .create_endpoint("production", "frontend", "worker")
            .unwrap();
        let legacy = "n10:productione6:worker";
        store
            .0
            .lock()
            .unwrap()
            .execute(
                "UPDATE endpoints SET id=?1 WHERE network='production' AND name='worker'",
                [legacy],
            )
            .unwrap();
        store.remove_endpoint("production", "worker").unwrap();
        assert_eq!(
            store
                .request_endpoint_removal("production", "worker")
                .unwrap()
                .id,
            legacy
        );
    }

    #[test]
    fn endpoint_creation_retries_slots_of_live_and_pending_legacy_ids() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let live = "n10:productione4:live";
        let pending = "n10:productione7:pending";
        store
            .create_endpoint_inner("production", "frontend", "live", None, |_| Ok(live.into()))
            .unwrap();
        store
            .create_endpoint_inner("production", "frontend", "pending", None, |_| {
                Ok(pending.into())
            })
            .unwrap();
        store.remove_endpoint("production", "pending").unwrap();

        let hit_live = "0000000000000000000000000000a96a";
        let hit_pending = "00000000000000000000000000010803";
        let free = "ffffffffffffffffffffffffffffffff";
        assert_eq!(vnet_core::ipv4_transit_slot(live), 32164);
        assert_eq!(
            vnet_core::ipv4_transit_slot(hit_live),
            vnet_core::ipv4_transit_slot(live)
        );
        assert_eq!(
            vnet_core::ipv4_transit_slot(hit_pending),
            vnet_core::ipv4_transit_slot(pending)
        );
        let mut candidates = [hit_live, hit_pending, free].into_iter();
        let (allocated, _) = store
            .create_endpoint_inner("production", "frontend", "new", None, |_| {
                Ok(candidates.next().unwrap().into())
            })
            .unwrap();
        assert_eq!(allocated.id, free);
        let Some(DesiredState::Present(state)) = store.desired_state("production").unwrap() else {
            panic!("missing network")
        };
        let slots: std::collections::HashSet<_> = state
            .endpoints
            .iter()
            .chain(&state.removed_endpoints)
            .map(|endpoint| vnet_core::ipv4_transit_slot(&endpoint.id))
            .collect();
        assert_eq!(slots.len(), 3);
    }

    #[test]
    fn exhausted_ipv4_slots_fail_before_random_id_generation() {
        let used = (0..vnet_core::IPV4_TRANSIT_SLOTS).collect();
        assert!(
            matches!(select_ipv4_endpoint_id("full", &used, || panic!("no free slots")),
            Err(StoreError::TransitSlotsExhausted(network)) if network == "full")
        );
    }

    #[test]
    fn obsolete_incarnation_cannot_remove_replacement_and_pending_name_is_reserved() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let old = store
            .create_endpoint("production", "frontend", "worker")
            .unwrap();
        assert!(store.request_removal_if_incarnation(&old).unwrap());
        assert!(matches!(
            store.create_endpoint("production", "frontend", "worker"),
            Err(StoreError::EndpointDeletionPending(_))
        ));
        assert_eq!(
            store
                .request_endpoint_removal("production", "worker")
                .unwrap()
                .id,
            old.id
        );
        store
            .acknowledge_present("production", store.get_network("production").unwrap().0)
            .unwrap();
        let new = store
            .create_endpoint("production", "frontend", "worker")
            .unwrap();
        assert_ne!(new.id, old.id);
        assert!(!store.request_removal_if_incarnation(&old).unwrap());
        assert_eq!(store.endpoints(Some("production")).unwrap()[0].id, new.id);
    }

    #[test]
    fn duplicate_endpoint_names_are_rejected() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        store
            .create_endpoint("production", "frontend", "web")
            .unwrap();
        assert!(matches!(
            store.create_endpoint("production", "frontend", "web"),
            Err(StoreError::EndpointExists(_))
        ));
    }

    #[test]
    fn endpoint_limit_is_atomic_and_includes_pending_cleanup_but_not_unbound_docker_leases() {
        let store = Store::in_memory().unwrap();
        let mut cfg = config();
        cfg.network.cidr = IpNet::from_str("fd42:100:1::/48").unwrap();
        cfg.subnets[0].cidr = IpNet::from_str("fd42:100:1:1::/64").unwrap();
        store.apply(&cfg).unwrap();

        for index in 0..1023 {
            store
                .create_endpoint("production", "frontend", &format!("host-{index}"))
                .unwrap();
        }

        let pool = store
            .request_docker_pool("production", "frontend", 6)
            .unwrap();
        store
            .bind_docker_network_mapping("docker-network-limit", "production", "frontend")
            .unwrap();
        let lease = store
            .request_docker_address(&pool.pool_id, None, "02:00:00:ff:ff:01")
            .unwrap();

        let left = store.clone();
        let right = store.clone();
        let first =
            std::thread::spawn(move || left.create_endpoint("production", "frontend", "race-left"));
        let second = std::thread::spawn(move || {
            right.create_endpoint("production", "frontend", "race-right")
        });
        let results = [first.join().unwrap(), second.join().unwrap()];
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter_map(|result| result.as_ref().err())
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["network `production` has reached the endpoint limit of 1024"]
        );

        assert_eq!(store.endpoints(Some("production")).unwrap().len(), 1024);

        store.remove_endpoint("production", "host-0").unwrap();
        assert_eq!(
            store
                .create_endpoint("production", "frontend", "after-tombstone")
                .unwrap_err()
                .to_string(),
            "network `production` has reached the endpoint limit of 1024"
        );
        assert_eq!(
            store
                .create_endpoint_for_run(
                    "production",
                    "frontend",
                    "run-over-limit",
                    "over-limit-invocation".into(),
                )
                .unwrap_err()
                .to_string(),
            "network `production` has reached the endpoint limit of 1024"
        );
        assert_eq!(
            store
                .create_docker_endpoint(
                    "docker-network-limit",
                    "docker-endpoint-limit",
                    "02:00:00:ff:ff:01",
                    lease.address,
                )
                .unwrap_err()
                .to_string(),
            "network `production` has reached the endpoint limit of 1024"
        );
        let still_pending = store
            .request_docker_address(&pool.pool_id, None, "02:00:00:ff:ff:01")
            .unwrap();
        assert_eq!(still_pending.address, lease.address);
        assert_eq!(still_pending.endpoint_id, None);
    }

    #[test]
    fn endpoint_changes_advance_revision_and_leave_removal_tombstones() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        store
            .create_endpoint("production", "frontend", "web")
            .unwrap();
        assert_eq!(store.get_network("production").unwrap().0, 2);

        let removed = store.remove_endpoint("production", "web").unwrap();
        let desired = store.desired_states().unwrap();
        let DesiredState::Present(state) = &desired[0] else {
            panic!("network should still be present");
        };
        assert_eq!(state.revision, 3);
        assert_eq!(state.removed_endpoints.len(), 1);
        assert_eq!(state.removed_endpoints[0].id, removed.id);
    }

    #[test]
    fn retry_network_removal_preserves_pending_endpoint_cleanup() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let endpoint = store
            .create_endpoint("production", "frontend", "worker")
            .unwrap();
        store.remove_endpoint("production", "worker").unwrap();
        let initial = store.request_network_removal("production").unwrap();
        let retried = store.request_network_removal("production").unwrap();
        assert_eq!(initial.revision, retried.revision);
        assert_eq!(retried.endpoints.len(), 1);
        assert_eq!(retried.endpoints[0].id, endpoint.id);
    }

    #[test]
    fn network_deletion_preserves_a_revisioned_tombstone() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let endpoint = store
            .create_endpoint("production", "frontend", "web")
            .unwrap();
        store.remove_network("production").unwrap();

        let desired = store.desired_states().unwrap();
        let DesiredState::Removed(state) = &desired[0] else {
            panic!("deleted network should be a tombstone");
        };
        assert_eq!(state.revision, 3);
        assert_eq!(state.endpoints.len(), 1);
        assert_eq!(state.endpoints[0].id, endpoint.id);
    }

    #[test]
    fn network_cannot_be_recreated_until_deletion_is_acknowledged() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        store.remove_network("production").unwrap();

        assert!(matches!(
            store.apply(&config()),
            Err(StoreError::DeletionPending(name)) if name == "production"
        ));
    }

    #[test]
    fn reconciliation_status_preserves_last_success_and_clears_old_error() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        store
            .record_reconciliation("production", 1, 1, None, "error", Some("boom"))
            .unwrap();
        let failed = store.reconciliation_status("production").unwrap().unwrap();
        assert_eq!(failed.observed_revision, 1);
        assert_eq!(failed.applied_revision, None);
        assert_eq!(failed.error.as_deref(), Some("boom"));

        store
            .record_reconciliation("production", 1, 1, Some(1), "applied", None)
            .unwrap();
        let applied = store.reconciliation_status("production").unwrap().unwrap();
        assert_eq!(applied.applied_revision, Some(1));
        assert_eq!(applied.status, "applied");
        assert_eq!(applied.error, None);
    }

    #[test]
    fn operations_are_durable_revision_scoped_and_follow_local_reconciliation() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let (mut page, cursor) = store.operations(Some("production"), None, 10).unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(cursor, None);
        let id = page.remove(0).id;
        assert_eq!(
            store.operation(&id).unwrap().as_ref().unwrap().status,
            "pending"
        );

        store
            .record_reconciliation("production", 1, 1, None, "error", Some("dataplane failed"))
            .unwrap();
        assert_eq!(store.operation(&id).unwrap().unwrap().status, "failed");
        store
            .record_reconciliation("production", 1, 1, Some(1), "applied", None)
            .unwrap();
        assert_eq!(store.operation(&id).unwrap().unwrap().status, "succeeded");

        store
            .create_endpoint("production", "frontend", "worker")
            .unwrap();
        let (items, _) = store.operations(Some("production"), None, 10).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].kind, "endpoint.create");
        assert_eq!(items[0].revision, 2);
        assert_ne!(items[0].id, items[1].id);

        drop(store);
    }

    #[test]
    fn operation_tracks_generation_bound_partial_remote_deployment() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        store.set_authority_controller("controller-a").unwrap();
        for node in ["node-a", "node-b"] {
            store.set_agent_endpoints(node, "production", &[]).unwrap();
        }
        let (revision, updated) = store.get_network("production").unwrap();
        store.apply_if_revision(&updated, Some(revision)).unwrap();
        let (items, _) = store.operations(Some("production"), None, 10).unwrap();
        let operation = items
            .iter()
            .find(|operation| operation.revision == 2)
            .unwrap();
        let operation_id = operation.id.clone();
        let mut grants = Vec::new();
        for node in ["node-a", "node-b"] {
            let generation = store
                .authority_assignment(node, "production")
                .unwrap()
                .unwrap()
                .generation;
            let snapshot = store
                .publish_authority(
                    node,
                    "production",
                    generation,
                    &serde_json::json!({"revision": 2, "node": node}),
                )
                .unwrap();
            let target = store.operation(&operation_id).unwrap().unwrap();
            let target = target
                .targets
                .iter()
                .find(|target| target.kind == "agent" && target.node.as_deref() == Some(node))
                .unwrap();
            assert_eq!(target.authority_generation, Some(generation));
            assert_eq!(target.authority_revision, Some(snapshot.revision));
            grants.push((
                node,
                store
                    .issue_lease(node, "production", &format!("challenge-{node}"), 30, 10)
                    .unwrap(),
            ));
        }
        for (sequence, (node, grant)) in grants.into_iter().enumerate() {
            let (status, applied_revision) = if node == "node-a" {
                ("applied", Some(grant.snapshot.revision))
            } else {
                ("degraded", None)
            };
            store
                .record_agent_status(
                    &AgentStatusReport {
                        controller: "controller-a".into(),
                        node: node.into(),
                        network: "production".into(),
                        grant_id: grant.grant_id,
                        report_sequence: 1,
                        observed_revision: grant.snapshot.revision,
                        applied_revision,
                        status: status.into(),
                        received_at: 20 + sequence as i64,
                    },
                    30 + sequence as i64,
                )
                .unwrap();
        }
        assert_eq!(
            store.operation(&operation_id).unwrap().unwrap().status,
            "running"
        );
        let operation = store.operation(&operation_id).unwrap().unwrap();
        assert_eq!(
            operation
                .targets
                .iter()
                .filter(|t| t.status == "succeeded")
                .count(),
            1
        );
        assert_eq!(
            operation
                .targets
                .iter()
                .filter(|t| t.status == "failed")
                .count(),
            1
        );
        store
            .record_reconciliation("production", 2, 2, Some(2), "applied", None)
            .unwrap();
        assert_eq!(
            store.operation(&operation_id).unwrap().unwrap().status,
            "partially_succeeded"
        );
    }

    #[test]
    fn operation_survives_controller_database_reopen() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "vnet-controller-operations-{}-{suffix}.sqlite",
            std::process::id()
        ));
        let id = {
            let store = Store::open(&path).unwrap();
            store.apply(&config()).unwrap();
            store.operations(Some("production"), None, 10).unwrap().0[0]
                .id
                .clone()
        };
        {
            let reopened = Store::open_existing(&path).unwrap();
            let operation = reopened.operation(&id).unwrap().unwrap();
            assert_eq!(operation.kind, "network.apply");
            assert_eq!(operation.status, "pending");
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }

    #[test]
    fn operations_migrate_on_a_populated_database_without_operation_tables() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "vnet-controller-operations-migration-{}-{suffix}.sqlite",
            std::process::id()
        ));
        {
            let store = Store::open(&path).unwrap();
            store.apply(&config()).unwrap();
            store
                .0
                .lock()
                .unwrap()
                .execute_batch("DROP TABLE operation_targets; DROP TABLE operations;")
                .unwrap();
        }
        {
            let migrated = Store::open_existing(&path).unwrap();
            let (revision, existing) = migrated.get_network("production").unwrap();
            assert_eq!(revision, 1);
            migrated
                .apply_if_revision(&existing, Some(revision))
                .unwrap();
            let (operations, _) = migrated.operations(Some("production"), None, 10).unwrap();
            assert_eq!(operations.len(), 1);
            assert_eq!(operations[0].revision, 2);
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }

    #[test]
    fn a_new_revision_supersedes_only_unresolved_operation_targets() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let original_id = store.operations(Some("production"), None, 10).unwrap().0[0]
            .id
            .clone();
        let changed = config();
        store.apply_if_revision(&changed, Some(1)).unwrap();
        let original = store.operation(&original_id).unwrap().unwrap();
        assert_eq!(original.status, "superseded");
        assert_eq!(original.targets[0].status, "superseded");

        store
            .record_reconciliation("production", 1, 1, Some(1), "applied", None)
            .unwrap();
        assert_eq!(
            store.operation(&original_id).unwrap().unwrap().status,
            "superseded"
        );
        let latest = store
            .operations(Some("production"), None, 1)
            .unwrap()
            .0
            .remove(0);
        store
            .record_reconciliation("production", 2, 2, Some(2), "applied", None)
            .unwrap();
        assert_eq!(
            store.operation(&latest.id).unwrap().unwrap().status,
            "succeeded"
        );
    }

    #[test]
    fn deleted_network_keeps_its_operation_queryable() {
        let store = Store::in_memory().unwrap();
        store.apply(&config()).unwrap();
        let removed = store.request_network_removal("production").unwrap();
        let deletion_id = store
            .operation_id_for_revision("production", removed.revision)
            .unwrap()
            .unwrap();
        assert!(matches!(
            store.get_network("production"),
            Err(StoreError::NotFound(_))
        ));
        let operation = store.operation(&deletion_id).unwrap().unwrap();
        assert_eq!(operation.kind, "network.delete");
        assert_eq!(operation.revision, removed.revision);
        assert_eq!(operation.status, "pending");
        store
            .record_reconciliation(
                "production",
                removed.revision,
                removed.revision,
                Some(removed.revision),
                "removed",
                None,
            )
            .unwrap();
        let completed = store.operation(&deletion_id).unwrap().unwrap();
        assert_eq!(completed.status, "succeeded");
        assert_eq!(completed.targets.len(), 1);
        assert_eq!(completed.targets[0].status, "succeeded");
        assert_eq!(
            completed.targets[0].applied_revision,
            Some(removed.revision)
        );
        store
            .acknowledge_removed("production", removed.revision)
            .unwrap();
        store.apply(&config()).unwrap();
        let recreated = store
            .operations(Some("production"), None, 1)
            .unwrap()
            .0
            .remove(0);
        assert_eq!(recreated.kind, "network.apply");
        assert_ne!(recreated.id, deletion_id);
        let preserved_deletion = store.operation(&deletion_id).unwrap().unwrap();
        assert_eq!(preserved_deletion.kind, "network.delete");
        assert_eq!(preserved_deletion.revision, removed.revision);
        assert_eq!(preserved_deletion.status, "succeeded");
    }

    #[test]
    fn operation_retention_keeps_only_the_newest_bounded_history() {
        let store = Store::in_memory().unwrap();
        {
            let mut guard = store.0.lock().unwrap();
            let tx = guard.transaction().unwrap();
            for index in 0..MAX_RETAINED_OPERATIONS {
                tx.execute(
                    "INSERT INTO operations(public_id,network,revision,kind) VALUES(?1,'old',1,'network.apply')",
                    [format!("op_{index:064x}")],
                ).unwrap();
            }
            tx.commit().unwrap();
        }
        store.apply(&config()).unwrap();
        let guard = store.0.lock().unwrap();
        let count: i64 = guard
            .query_row("SELECT COUNT(*) FROM operations", [], |row| row.get(0))
            .unwrap();
        let oldest_retained: i64 = guard
            .query_row("SELECT MIN(id) FROM operations", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, MAX_RETAINED_OPERATIONS);
        assert_eq!(oldest_retained, 2);
        assert!(
            guard
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM operations WHERE network='production')",
                    [],
                    |row| row.get::<_, bool>(0)
                )
                .unwrap()
        );
    }

    #[cfg(unix)]
    #[test]
    fn database_and_sidecar_files_are_owner_only() {
        use std::fs;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        use std::time::{SystemTime, UNIX_EPOCH};

        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "vnet-controller-permissions-{}-{suffix}.sqlite",
            std::process::id()
        ));
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o666)
            .open(&path)
            .unwrap();

        let store = Store::open(&path).unwrap();
        store.apply(&config()).unwrap();
        store.networks().unwrap();

        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        for extension in ["sqlite-wal", "sqlite-shm"] {
            let sidecar = path.with_extension(extension);
            assert!(sidecar.exists(), "{} should exist", sidecar.display());
            assert_eq!(
                fs::metadata(&sidecar).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        drop(store);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = fs::remove_file(path.with_extension("sqlite-shm"));
    }
}

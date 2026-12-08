//! Durable desired-state store and transactional endpoint address allocation.

use ipnet::IpNet;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::{
    net::IpAddr,
    path::Path,
    str::FromStr,
    sync::{Arc, Mutex},
};
use thiserror::Error;
use vnet_core::{ApplyResult, Endpoint, NetworkConfig, validate_config};

#[derive(Debug, Error)]
pub enum StoreError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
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
    #[error("subnet `{0}` has no free addresses")]
    Exhausted(String),
    #[error("endpoint `{0}` already exists")]
    EndpointExists(String),
    #[error("endpoint `{name}` was not found in network `{network}`")]
    EndpointNotFound { network: String, name: String },
    #[error("a revision precondition is required for network `{0}`")]
    PreconditionRequired(String),
    #[error("network `{network}` is at revision {current}, not requested revision {expected}")]
    RevisionMismatch {
        network: String,
        expected: i64,
        current: i64,
    },
    #[error("invalid stored data: {0}")]
    Stored(String),
}

#[derive(Clone)]
pub struct Store(Arc<Mutex<Connection>>);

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

impl Store {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        secure_database_file(path)?;
        let conn = Connection::open(path)?;
        Self::from_connection(conn)
    }

    pub fn in_memory() -> Result<Self, StoreError> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(conn: Connection) -> Result<Self, StoreError> {
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.execute_batch("CREATE TABLE IF NOT EXISTS networks(name TEXT PRIMARY KEY, revision INTEGER NOT NULL, config TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS endpoints(id TEXT PRIMARY KEY, network TEXT NOT NULL REFERENCES networks(name) ON DELETE CASCADE, subnet TEXT NOT NULL, name TEXT NOT NULL, address TEXT NOT NULL, UNIQUE(network,name), UNIQUE(network,address));
            CREATE TABLE IF NOT EXISTS removed_endpoints(network TEXT NOT NULL, id TEXT NOT NULL, revision INTEGER NOT NULL, endpoint TEXT NOT NULL, PRIMARY KEY(network,id));
            CREATE TABLE IF NOT EXISTS removed_networks(name TEXT PRIMARY KEY, revision INTEGER NOT NULL, endpoints TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS reconciliation_status(network TEXT PRIMARY KEY, desired_revision INTEGER NOT NULL, observed_revision INTEGER NOT NULL, applied_revision INTEGER, status TEXT NOT NULL, error TEXT, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);")?;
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
        if old.is_some() {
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
        }
        let revision = old.unwrap_or(0) + 1;
        tx.execute("INSERT INTO networks(name,revision,config) VALUES(?1,?2,?3) ON CONFLICT(name) DO UPDATE SET revision=excluded.revision,config=excluded.config,updated_at=CURRENT_TIMESTAMP", params![config.network.name, revision, encoded])?;
        tx.commit()?;
        Ok(ApplyResult {
            network: config.network.name.clone(),
            revision,
            status: "accepted".into(),
        })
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

    pub fn create_endpoint(
        &self,
        network: &str,
        subnet_name: &str,
        name: &str,
    ) -> Result<Endpoint, StoreError> {
        self.create_endpoint_inner(network, subnet_name, name, None)
    }

    /// Creates an endpoint only if the owning network still has `expected_revision`.
    pub fn create_endpoint_if_revision(
        &self,
        network: &str,
        subnet_name: &str,
        name: &str,
        expected_revision: i64,
    ) -> Result<Endpoint, StoreError> {
        self.create_endpoint_inner(network, subnet_name, name, Some(expected_revision))
    }

    fn create_endpoint_inner(
        &self,
        network: &str,
        subnet_name: &str,
        name: &str,
        expected_revision: Option<i64>,
    ) -> Result<Endpoint, StoreError> {
        vnet_core::validate_name(name)?;
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
        let existing: Option<String> = tx
            .query_row(
                "SELECT address FROM endpoints WHERE network=?1 AND name=?2",
                params![network, name],
                |r| r.get(0),
            )
            .optional()?;
        if existing.is_some() {
            return Err(StoreError::EndpointExists(name.into()));
        }
        let mut used = std::collections::HashSet::new();
        let mut stmt =
            tx.prepare("SELECT address FROM endpoints WHERE network=?1 AND subnet=?2")?;
        for row in stmt.query_map(params![network, subnet_name], |r| r.get::<_, String>(0))? {
            used.insert(IpAddr::from_str(&row?).map_err(|e| StoreError::Stored(e.to_string()))?);
        }
        drop(stmt);
        // Reserve the first usable address for the network's isolated router.
        let address = subnet
            .hosts()
            .skip(1)
            .find(|ip| !used.contains(ip))
            .ok_or_else(|| StoreError::Exhausted(subnet_name.into()))?;
        let id = format!("n{}:{}e{}:{}", network.len(), network, name.len(), name);
        tx.execute(
            "INSERT INTO endpoints(id,network,subnet,name,address) VALUES(?1,?2,?3,?4,?5)",
            params![id, network, subnet_name, name, address.to_string()],
        )?;
        tx.execute(
            "UPDATE networks SET revision=revision+1,updated_at=CURRENT_TIMESTAMP WHERE name=?1",
            [network],
        )?;
        tx.commit()?;
        Ok(Endpoint {
            id,
            network: network.into(),
            subnet: subnet_name.into(),
            name: name.into(),
            address,
        })
    }

    pub fn endpoints(&self, network: Option<&str>) -> Result<Vec<Endpoint>, StoreError> {
        let guard = self.0.lock().expect("database mutex poisoned");
        let mut out = Vec::new();
        if let Some(network) = network {
            let mut stmt = guard.prepare("SELECT id,network,subnet,name,address FROM endpoints WHERE network=?1 ORDER BY name")?;
            for r in stmt.query_map([network], map_endpoint)? {
                out.push(r?);
            }
        } else {
            let mut stmt = guard.prepare(
                "SELECT id,network,subnet,name,address FROM endpoints ORDER BY network,name",
            )?;
            for r in stmt.query_map([], map_endpoint)? {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn remove_endpoint(&self, network: &str, name: &str) -> Result<Endpoint, StoreError> {
        self.remove_endpoint_inner(network, name, None)
    }

    pub fn remove_endpoint_if_revision(
        &self,
        network: &str,
        name: &str,
        expected_revision: i64,
    ) -> Result<Endpoint, StoreError> {
        self.remove_endpoint_inner(network, name, Some(expected_revision))
    }

    fn remove_endpoint_inner(
        &self,
        network: &str,
        name: &str,
        expected_revision: Option<i64>,
    ) -> Result<Endpoint, StoreError> {
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: Option<i64> = tx
            .query_row(
                "SELECT revision FROM networks WHERE name=?1",
                [network],
                |r| r.get(0),
            )
            .optional()?;
        let current = current.ok_or_else(|| StoreError::NotFound(network.into()))?;
        check_revision(network, current, expected_revision)?;
        let raw: Option<(String, String, String, String)> = tx
            .query_row(
                "SELECT id,subnet,name,address FROM endpoints WHERE network=?1 AND name=?2",
                params![network, name],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((id, subnet, name, address)) = raw else {
            return Err(StoreError::EndpointNotFound {
                network: network.into(),
                name: name.into(),
            });
        };
        let endpoint = Endpoint {
            id,
            network: network.into(),
            subnet,
            name,
            address: IpAddr::from_str(&address).map_err(|e| StoreError::Stored(e.to_string()))?,
        };
        let revision: i64 = tx.query_row(
            "UPDATE networks SET revision=revision+1,updated_at=CURRENT_TIMESTAMP WHERE name=?1 RETURNING revision",
            [network],
            |row| row.get(0),
        )?;
        let encoded =
            serde_json::to_string(&endpoint).map_err(|e| StoreError::Stored(e.to_string()))?;
        tx.execute(
            "INSERT INTO removed_endpoints(network,id,revision,endpoint) VALUES(?1,?2,?3,?4) ON CONFLICT(network,id) DO UPDATE SET revision=excluded.revision,endpoint=excluded.endpoint",
            params![network, endpoint.id, revision, encoded],
        )?;
        tx.execute(
            "DELETE FROM endpoints WHERE network=?1 AND name=?2",
            params![network, endpoint.name],
        )?;
        tx.commit()?;
        Ok(endpoint)
    }

    pub fn remove_network(&self, network: &str) -> Result<(), StoreError> {
        self.remove_network_inner(network, None)
    }

    pub fn remove_network_if_revision(
        &self,
        network: &str,
        expected_revision: i64,
    ) -> Result<(), StoreError> {
        self.remove_network_inner(network, Some(expected_revision))
    }

    fn remove_network_inner(
        &self,
        network: &str,
        expected_revision: Option<i64>,
    ) -> Result<(), StoreError> {
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let revision: Option<i64> = tx
            .query_row(
                "SELECT revision+1 FROM networks WHERE name=?1",
                [network],
                |row| row.get(0),
            )
            .optional()?;
        let revision = revision.ok_or_else(|| StoreError::NotFound(network.into()))?;
        check_revision(network, revision - 1, expected_revision)?;
        let mut endpoints = Vec::new();
        {
            let mut stmt = tx.prepare("SELECT id,network,subnet,name,address FROM endpoints WHERE network=?1 ORDER BY name")?;
            for row in stmt.query_map([network], map_endpoint)? {
                endpoints.push(row?);
            }
        }
        let encoded =
            serde_json::to_string(&endpoints).map_err(|e| StoreError::Stored(e.to_string()))?;
        tx.execute(
            "INSERT INTO removed_networks(name,revision,endpoints) VALUES(?1,?2,?3) ON CONFLICT(name) DO UPDATE SET revision=excluded.revision,endpoints=excluded.endpoints,updated_at=CURRENT_TIMESTAMP",
            params![network, revision, encoded],
        )?;
        tx.execute("DELETE FROM removed_endpoints WHERE network=?1", [network])?;
        tx.execute("DELETE FROM networks WHERE name=?1", [network])?;
        tx.commit()?;
        Ok(())
    }

    pub fn desired_states(&self) -> Result<Vec<DesiredState>, StoreError> {
        let guard = self.0.lock().expect("database mutex poisoned");
        let networks = {
            let mut stmt =
                guard.prepare("SELECT name,revision,config FROM networks ORDER BY name")?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let mut states = Vec::new();
        for (name, revision, encoded) in networks {
            let config =
                serde_json::from_str(&encoded).map_err(|e| StoreError::Stored(e.to_string()))?;
            let mut endpoints = Vec::new();
            let mut stmt = guard.prepare("SELECT id,network,subnet,name,address FROM endpoints WHERE network=?1 ORDER BY name")?;
            for row in stmt.query_map([&name], map_endpoint)? {
                endpoints.push(row?);
            }
            let mut removed_endpoints = Vec::new();
            let mut stmt = guard.prepare("SELECT endpoint FROM removed_endpoints WHERE network=?1 AND revision<=?2 ORDER BY id")?;
            for row in stmt.query_map(params![&name, revision], |row| row.get::<_, String>(0))? {
                removed_endpoints.push(
                    serde_json::from_str(&row?).map_err(|e| StoreError::Stored(e.to_string()))?,
                );
            }
            states.push(DesiredState::Present(Box::new(PresentState {
                name,
                revision,
                config,
                endpoints,
                removed_endpoints,
            })));
        }
        let mut stmt =
            guard.prepare("SELECT name,revision,endpoints FROM removed_networks ORDER BY name")?;
        for row in stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
            ))
        })? {
            let (name, revision, encoded) = row?;
            states.push(DesiredState::Removed(RemovedState {
                name,
                revision,
                endpoints: serde_json::from_str(&encoded)
                    .map_err(|e| StoreError::Stored(e.to_string()))?,
            }));
        }
        states.sort_by(|a, b| a.name().cmp(b.name()));
        Ok(states)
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
        let guard = self.0.lock().expect("database mutex poisoned");
        guard.execute(
            "INSERT INTO reconciliation_status(network,desired_revision,observed_revision,applied_revision,status,error) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(network) DO UPDATE SET desired_revision=excluded.desired_revision,observed_revision=excluded.observed_revision,applied_revision=excluded.applied_revision,status=excluded.status,error=excluded.error,updated_at=CURRENT_TIMESTAMP",
            params![network, desired_revision, observed_revision, applied_revision, status, error],
        )?;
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

fn map_endpoint(r: &rusqlite::Row<'_>) -> rusqlite::Result<Endpoint> {
    let address: String = r.get(4)?;
    Ok(Endpoint {
        id: r.get(0)?,
        network: r.get(1)?,
        subnet: r.get(2)?,
        name: r.get(3)?,
        address: IpAddr::from_str(&address).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(e))
        })?,
    })
}

fn check_revision(network: &str, current: i64, expected: Option<i64>) -> Result<(), StoreError> {
    if let Some(expected) = expected {
        if expected != current {
            return Err(StoreError::RevisionMismatch {
                network: network.into(),
                expected,
                current,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;
    use vnet_core::{NetworkSpec, SubnetSpec};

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
            dns: None,
            gateway: None,
        }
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

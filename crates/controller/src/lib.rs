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
    Sql(#[from] rusqlite::Error),
    #[error(transparent)]
    Validation(#[from] vnet_core::ValidationError),
    #[error("network `{0}` was not found")]
    NotFound(String),
    #[error("subnet `{subnet}` was not found in network `{network}`")]
    SubnetNotFound { network: String, subnet: String },
    #[error("subnet `{0}` has no free addresses")]
    Exhausted(String),
    #[error("endpoint `{0}` already exists")]
    EndpointExists(String),
    #[error("invalid stored data: {0}")]
    Stored(String),
}

#[derive(Clone)]
pub struct Store(Arc<Mutex<Connection>>);

impl Store {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.execute_batch("CREATE TABLE IF NOT EXISTS networks(name TEXT PRIMARY KEY, revision INTEGER NOT NULL, config TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS endpoints(id TEXT PRIMARY KEY, network TEXT NOT NULL REFERENCES networks(name) ON DELETE CASCADE, subnet TEXT NOT NULL, name TEXT NOT NULL, address TEXT NOT NULL, UNIQUE(network,name), UNIQUE(network,address));")?;
        Ok(Self(Arc::new(Mutex::new(conn))))
    }

    pub fn apply(&self, config: &NetworkConfig) -> Result<ApplyResult, StoreError> {
        validate_config(config)?;
        let encoded =
            serde_json::to_string(config).map_err(|e| StoreError::Stored(e.to_string()))?;
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old: Option<i64> = tx
            .query_row(
                "SELECT revision FROM networks WHERE name=?1",
                [&config.network.name],
                |r| r.get(0),
            )
            .optional()?;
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
        vnet_core::validate_name(name)?;
        let mut guard = self.0.lock().expect("database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let cfg_raw: Option<String> = tx
            .query_row(
                "SELECT config FROM networks WHERE name=?1",
                [network],
                |r| r.get(0),
            )
            .optional()?;
        let cfg: NetworkConfig =
            serde_json::from_str(&cfg_raw.ok_or_else(|| StoreError::NotFound(network.into()))?)
                .map_err(|e| StoreError::Stored(e.to_string()))?;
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
        let address = subnet
            .hosts()
            .find(|ip| !used.contains(ip))
            .ok_or_else(|| StoreError::Exhausted(subnet_name.into()))?;
        let id = format!("{}-{}", network, name);
        tx.execute(
            "INSERT INTO endpoints(id,network,subnet,name,address) VALUES(?1,?2,?3,?4,?5)",
            params![id, network, subnet_name, name, address.to_string()],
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

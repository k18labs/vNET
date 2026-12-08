//! Durable node enrollment, tunnel-key rotation, and revocation primitives.
//!
//! Membership is established by consuming a control-plane enrollment token;
//! possession of a WireGuard key alone never establishes membership. This crate
//! is transport-neutral: authenticated TLS/API integration and rate limiting
//! remain requirements for the management service that exposes these methods.

use ipnet::IpNet;
use rand::{RngCore, rngs::OsRng};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    net::SocketAddr,
    path::Path,
    str::FromStr,
    sync::{Arc, Mutex},
};
use thiserror::Error;
use vnet_overlay::{OverlayConfig, OverlayContext, PeerConfig, PrivateKey, PublicKey};

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
    #[error("cryptographic randomness is unavailable")]
    Random(#[from] rand::Error),
    #[error("identity, key, and token values must be non-empty safe ASCII")]
    InvalidValue,
    #[error("at least one authorized prefix is required")]
    EmptyPrefixes,
    #[error("enrollment token is invalid")]
    InvalidToken,
    #[error("enrollment token has expired")]
    ExpiredToken,
    #[error("node identity `{0}` already exists")]
    DuplicateIdentity(String),
    #[error("tunnel public key is already assigned")]
    DuplicateKey,
    #[error("authorized prefix `{prefix}` conflicts with node `{owner}")]
    PrefixConflict { prefix: IpNet, owner: String },
    #[error("node identity `{0}` was not found")]
    NodeNotFound(String),
    #[error("current tunnel public key did not match")]
    RotationMismatch,
    #[error("WireGuard endpoint must use a nonzero port and a unicast address")]
    InvalidEndpoint,
    #[error("existing node identity has a different tunnel public key")]
    IdentityKeyMismatch,
    #[error("invalid stored identity data: {0}")]
    Stored(String),
}

#[derive(Debug, Error)]
pub enum OverlayBridgeError {
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error("local identity `{0}` is not an active member")]
    LocalIdentityNotActive(String),
    #[error("local private key does not match the enrolled tunnel key")]
    LocalKeyMismatch,
    #[error(transparent)]
    Overlay(#[from] vnet_overlay::ConfigError),
}

#[derive(Clone)]
pub struct IdentityStore(Arc<Mutex<Connection>>);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollmentToken {
    /// Secret bearer value. It is returned once and is never stored directly.
    pub secret: String,
    pub expires_at: i64,
    pub network: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrolledNode {
    pub identity: String,
    pub network: String,
    pub tunnel_public_key: String,
    pub authorized_prefixes: Vec<IpNet>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedPeer {
    pub identity: String,
    pub tunnel_public_key: String,
    pub endpoint: Option<SocketAddr>,
    pub allowed_prefixes: Vec<IpNet>,
}

impl IdentityStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, IdentityError> {
        let path = path.as_ref();
        secure_database_file(path)?;
        secure_sidecars(path)?;
        let store = Self::from_connection(Connection::open(path)?)?;
        secure_sidecars(path)?;
        Ok(store)
    }

    pub fn in_memory() -> Result<Self, IdentityError> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(mut conn: Connection) -> Result<Self, IdentityError> {
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        migrate(&mut conn)?;
        Ok(Self(Arc::new(Mutex::new(conn))))
    }

    /// Issues a one-time bearer token bound to one identity and its approved prefixes.
    /// `expires_at` is a Unix timestamp interpreted by [`Self::enroll`].
    pub fn issue_enrollment(
        &self,
        network: &str,
        identity: &str,
        prefixes: &[IpNet],
        expires_at: i64,
    ) -> Result<EnrollmentToken, IdentityError> {
        validate_value(network)?;
        validate_value(identity)?;
        validate_prefixes(prefixes)?;
        let mut bytes = [0_u8; 32];
        OsRng.try_fill_bytes(&mut bytes)?;
        let secret = hex(&bytes);
        let hash = token_hash(&secret);
        let mut guard = self.0.lock().expect("identity database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO enrollment_tokens(token_hash,network,identity,expires_at) VALUES(?1,?2,?3,?4)",
            params![hash.as_slice(), network, identity, expires_at],
        )?;
        for prefix in prefixes {
            tx.execute(
                "INSERT INTO enrollment_prefixes(token_hash,prefix) VALUES(?1,?2)",
                params![hash.as_slice(), prefix.to_string()],
            )?;
        }
        tx.commit()?;
        Ok(EnrollmentToken {
            secret,
            expires_at,
            network: network.into(),
        })
    }

    /// Atomically consumes a token and creates its bound membership.
    pub fn enroll(
        &self,
        secret: &str,
        tunnel_public_key: &str,
        now: i64,
    ) -> Result<EnrolledNode, IdentityError> {
        validate_value(secret)?;
        validate_value(tunnel_public_key)?;
        validate_tunnel_key(tunnel_public_key)?;
        let hash = token_hash(secret);
        let mut guard = self.0.lock().expect("identity database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let token: Option<(String, String, i64)> = tx
            .query_row(
                "SELECT network,identity,expires_at FROM enrollment_tokens WHERE token_hash=?1",
                [hash.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((network, identity, expires_at)) = token else {
            return Err(IdentityError::InvalidToken);
        };
        if now >= expires_at {
            tx.execute(
                "DELETE FROM enrollment_tokens WHERE token_hash=?1",
                [hash.as_slice()],
            )?;
            tx.commit()?;
            return Err(IdentityError::ExpiredToken);
        }
        let prefixes = token_prefixes(&tx, &hash)?;
        let existing_key: Option<String> = tx
            .query_row(
                "SELECT tunnel_key FROM nodes WHERE identity=?1",
                [&identity],
                |row| row.get(0),
            )
            .optional()?;
        match existing_key {
            Some(current) if current != tunnel_public_key => {
                return Err(IdentityError::IdentityKeyMismatch);
            }
            Some(_) => {}
            None => {
                ensure_key_available(&tx, tunnel_public_key, None)?;
                tx.execute(
                    "INSERT INTO nodes(identity,tunnel_key,active) VALUES(?1,?2,1)",
                    params![identity, tunnel_public_key],
                )?;
            }
        }
        ensure_prefixes_available(&tx, &network, &prefixes)?;
        for prefix in &prefixes {
            tx.execute(
                "INSERT INTO node_prefixes(identity,network,prefix) VALUES(?1,?2,?3)",
                params![identity, network, prefix.to_string()],
            )?;
        }
        tx.execute(
            "DELETE FROM enrollment_tokens WHERE token_hash=?1",
            [hash.as_slice()],
        )?;
        tx.commit()?;
        Ok(EnrolledNode {
            identity,
            network,
            tunnel_public_key: tunnel_public_key.into(),
            authorized_prefixes: prefixes,
        })
    }

    /// Replaces a tunnel credential only when the caller proves the expected current key.
    pub fn rotate_key(
        &self,
        identity: &str,
        expected_current_key: &str,
        new_key: &str,
    ) -> Result<(), IdentityError> {
        validate_value(identity)?;
        validate_value(expected_current_key)?;
        validate_value(new_key)?;
        validate_tunnel_key(expected_current_key)?;
        validate_tunnel_key(new_key)?;
        let mut guard = self.0.lock().expect("identity database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: Option<String> = tx
            .query_row(
                "SELECT tunnel_key FROM nodes WHERE identity=?1",
                [identity],
                |row| row.get(0),
            )
            .optional()?;
        let current = current.ok_or_else(|| IdentityError::NodeNotFound(identity.into()))?;
        if current != expected_current_key {
            return Err(IdentityError::RotationMismatch);
        }
        ensure_key_available(&tx, new_key, Some(identity))?;
        tx.execute(
            "UPDATE nodes SET tunnel_key=?2 WHERE identity=?1",
            params![identity, new_key],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn revoke(&self, identity: &str) -> Result<(), IdentityError> {
        validate_value(identity)?;
        let guard = self.0.lock().expect("identity database mutex poisoned");
        if guard.execute("UPDATE nodes SET active=0 WHERE identity=?1", [identity])? == 0 {
            return Err(IdentityError::NodeNotFound(identity.into()));
        }
        Ok(())
    }

    /// Sets the public or private underlay address used to reach a node's WireGuard listener.
    /// The endpoint is control-plane metadata and does not by itself authorize a peer.
    pub fn set_endpoint(&self, identity: &str, endpoint: SocketAddr) -> Result<(), IdentityError> {
        validate_value(identity)?;
        let ip = endpoint.ip();
        if endpoint.port() == 0 || ip.is_unspecified() || ip.is_multicast() {
            return Err(IdentityError::InvalidEndpoint);
        }
        let guard = self.0.lock().expect("identity database mutex poisoned");
        if guard.execute(
            "UPDATE nodes SET endpoint=?2 WHERE identity=?1",
            params![identity, endpoint.to_string()],
        )? == 0
        {
            return Err(IdentityError::NodeNotFound(identity.into()));
        }
        Ok(())
    }

    /// Returns the complete, active-only authorization view consumed by the overlay.
    pub fn authorized_peers(&self, network: &str) -> Result<Vec<AuthorizedPeer>, IdentityError> {
        validate_value(network)?;
        let guard = self.0.lock().expect("identity database mutex poisoned");
        let mut stmt = guard.prepare("SELECT DISTINCT nodes.identity,nodes.tunnel_key,nodes.endpoint FROM nodes JOIN node_prefixes ON node_prefixes.identity=nodes.identity WHERE nodes.active=1 AND node_prefixes.network=?1 ORDER BY nodes.identity")?;
        let nodes = stmt
            .query_map([network], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        nodes
            .into_iter()
            .map(|(identity, tunnel_public_key, endpoint)| {
                let mut stmt = guard.prepare(
                    "SELECT prefix FROM node_prefixes WHERE identity=?1 AND network=?2 ORDER BY prefix",
                )?;
                let allowed_prefixes = stmt
                    .query_map(params![&identity, network], |row| row.get::<_, String>(0))?
                    .map(|row| parse_prefix(&row?))
                    .collect::<Result<Vec<_>, IdentityError>>()?;
                Ok(AuthorizedPeer {
                    identity,
                    tunnel_public_key,
                    endpoint: endpoint.map(|value| value.parse().map_err(|_| IdentityError::Stored("invalid stored node endpoint".into()))).transpose()?,
                    allowed_prefixes,
                })
            })
            .collect()
    }

    /// Builds desired overlay state from the active authorization view.
    ///
    /// The caller assigns local tunnel addresses explicitly. Authorized prefixes
    /// describe routing to remote peers.
    pub fn overlay_config(
        &self,
        network: &str,
        local_identity: &str,
        private_key: PrivateKey,
        context: OverlayContext,
        local_addresses: BTreeSet<IpNet>,
        listen_port: Option<u16>,
    ) -> Result<OverlayConfig, OverlayBridgeError> {
        let authorized = self.authorized_peers(network)?;
        let local = authorized
            .iter()
            .find(|peer| peer.identity == local_identity)
            .ok_or_else(|| OverlayBridgeError::LocalIdentityNotActive(local_identity.into()))?;
        if local.tunnel_public_key != private_key.public_key().as_str() {
            return Err(OverlayBridgeError::LocalKeyMismatch);
        }
        let peers = authorized
            .into_iter()
            .filter(|peer| peer.identity != local_identity)
            .map(|peer| {
                PeerConfig::new(
                    vnet_overlay::NodeIdentity::new(peer.identity)?,
                    PublicKey::parse(peer.tunnel_public_key)?,
                    peer.endpoint,
                    peer.allowed_prefixes.into_iter().collect(),
                    None,
                )
            })
            .collect::<Result<Vec<_>, vnet_overlay::ConfigError>>()?;
        Ok(
            OverlayConfig::new(context, private_key, listen_port, peers)?
                .with_local_addresses(local_addresses)?,
        )
    }
}

const SCHEMA_VERSION: i64 = 2;
pub const LEGACY_NETWORK_SCOPE: &str = "__legacy__";

fn migrate(conn: &mut Connection) -> Result<(), IdentityError> {
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version > SCHEMA_VERSION {
        return Err(IdentityError::Stored(format!(
            "identity database schema version {version} is newer than supported version {SCHEMA_VERSION}"
        )));
    }
    if version == SCHEMA_VERSION {
        return Ok(());
    }

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if version == 1 {
        tx.execute("ALTER TABLE nodes ADD COLUMN endpoint TEXT", [])?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        tx.commit()?;
        return Ok(());
    }
    let has_legacy_schema: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='nodes')",
        [],
        |row| row.get(0),
    )?;
    if has_legacy_schema {
        tx.execute(
            "ALTER TABLE enrollment_tokens ADD COLUMN network TEXT NOT NULL DEFAULT '__legacy__'",
            [],
        )?;
        tx.execute_batch(
            "ALTER TABLE node_prefixes RENAME TO node_prefixes_legacy;
             CREATE TABLE node_prefixes(
                identity TEXT NOT NULL REFERENCES nodes(identity) ON DELETE CASCADE,
                network TEXT NOT NULL,
                prefix TEXT NOT NULL,
                PRIMARY KEY(identity,network,prefix),
                UNIQUE(network,prefix)
             );
             INSERT INTO node_prefixes(identity,network,prefix)
                SELECT identity,'__legacy__',prefix FROM node_prefixes_legacy;
             DROP TABLE node_prefixes_legacy;",
        )?;
    } else {
        tx.execute_batch(
            "CREATE TABLE enrollment_tokens(
                token_hash BLOB PRIMARY KEY,
                network TEXT NOT NULL,
                identity TEXT NOT NULL,
                expires_at INTEGER NOT NULL
             );
             CREATE TABLE enrollment_prefixes(
                token_hash BLOB NOT NULL REFERENCES enrollment_tokens(token_hash) ON DELETE CASCADE,
                prefix TEXT NOT NULL,
                PRIMARY KEY(token_hash,prefix)
             );
             CREATE TABLE nodes(
                identity TEXT PRIMARY KEY,
                tunnel_key TEXT NOT NULL UNIQUE,
                active INTEGER NOT NULL CHECK(active IN (0,1)),
                endpoint TEXT
             );
             CREATE TABLE node_prefixes(
                identity TEXT NOT NULL REFERENCES nodes(identity) ON DELETE CASCADE,
                network TEXT NOT NULL,
                prefix TEXT NOT NULL,
                PRIMARY KEY(identity,network,prefix),
                UNIQUE(network,prefix)
             );",
        )?;
    }
    if has_legacy_schema {
        tx.execute("ALTER TABLE nodes ADD COLUMN endpoint TEXT", [])?;
    }
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    tx.commit()?;
    Ok(())
}

fn token_prefixes(tx: &Transaction<'_>, hash: &[u8; 32]) -> Result<Vec<IpNet>, IdentityError> {
    let mut stmt =
        tx.prepare("SELECT prefix FROM enrollment_prefixes WHERE token_hash=?1 ORDER BY prefix")?;
    let prefixes: Vec<IpNet> = stmt
        .query_map([hash.as_slice()], |row| row.get::<_, String>(0))?
        .map(|row| parse_prefix(&row?))
        .collect::<Result<Vec<_>, IdentityError>>()?;
    Ok(prefixes)
}

fn ensure_key_available(
    tx: &Transaction<'_>,
    key: &str,
    except_identity: Option<&str>,
) -> Result<(), IdentityError> {
    let owner: Option<String> = tx
        .query_row(
            "SELECT identity FROM nodes WHERE tunnel_key=?1",
            [key],
            |row| row.get(0),
        )
        .optional()?;
    if owner
        .as_deref()
        .is_some_and(|owner| Some(owner) != except_identity)
    {
        Err(IdentityError::DuplicateKey)
    } else {
        Ok(())
    }
}

fn ensure_prefixes_available(
    tx: &Transaction<'_>,
    network: &str,
    requested: &[IpNet],
) -> Result<(), IdentityError> {
    let mut stmt = tx.prepare("SELECT identity,prefix FROM node_prefixes WHERE network=?1")?;
    let existing = stmt
        .query_map([network], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (owner, raw) in existing {
        let assigned = parse_prefix(&raw)?;
        for prefix in requested {
            if prefix.contains(&assigned.network()) || assigned.contains(&prefix.network()) {
                return Err(IdentityError::PrefixConflict {
                    prefix: *prefix,
                    owner,
                });
            }
        }
    }
    Ok(())
}

fn validate_prefixes(prefixes: &[IpNet]) -> Result<(), IdentityError> {
    if prefixes.is_empty() {
        return Err(IdentityError::EmptyPrefixes);
    }
    for (index, prefix) in prefixes.iter().enumerate() {
        if prefixes[index + 1..]
            .iter()
            .any(|other| prefix.contains(&other.network()) || other.contains(&prefix.network()))
        {
            return Err(IdentityError::PrefixConflict {
                prefix: *prefix,
                owner: "the same enrollment".into(),
            });
        }
    }
    Ok(())
}

fn validate_value(value: &str) -> Result<(), IdentityError> {
    if value.is_empty()
        || value.len() > 512
        || !value.as_bytes().iter().all(|byte| byte.is_ascii_graphic())
    {
        return Err(IdentityError::InvalidValue);
    }
    Ok(())
}

fn validate_tunnel_key(value: &str) -> Result<(), IdentityError> {
    PublicKey::parse(value)
        .map(|_| ())
        .map_err(|_| IdentityError::InvalidValue)
}

fn parse_prefix(raw: &str) -> Result<IpNet, IdentityError> {
    IpNet::from_str(raw).map_err(|error| IdentityError::Stored(error.to_string()))
}
fn token_hash(secret: &str) -> [u8; 32] {
    Sha256::digest(secret.as_bytes()).into()
}
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(unix)]
fn secure_database_file(path: &Path) -> Result<(), std::io::Error> {
    use std::fs::{self, OpenOptions, Permissions};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "identity database path must not be a symbolic link",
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

#[cfg(unix)]
fn secure_sidecars(path: &Path) -> Result<(), std::io::Error> {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;
    for extension in ["sqlite-wal", "sqlite-shm"] {
        let sidecar = path.with_extension(extension);
        match fs::symlink_metadata(&sidecar) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "identity database sidecar must not be a symbolic link",
                ));
            }
            Ok(_) => fs::set_permissions(sidecar, Permissions::from_mode(0o600))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
#[cfg(not(unix))]
fn secure_sidecars(_: &Path) -> Result<(), std::io::Error> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngCore;

    const KEY_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const KEY_B: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    const KEY_C: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
    fn prefix(value: &str) -> IpNet {
        value.parse().unwrap()
    }
    fn enroll(
        store: &IdentityStore,
        identity: &str,
        key: &str,
        prefix_value: &str,
    ) -> EnrolledNode {
        let token = store
            .issue_enrollment("blue", identity, &[prefix(prefix_value)], 200)
            .unwrap();
        store.enroll(&token.secret, key, 100).unwrap()
    }

    #[test]
    fn enrollment_token_is_one_use_and_expired_tokens_stay_invalid() {
        let store = IdentityStore::in_memory().unwrap();
        let token = store
            .issue_enrollment("blue", "node-a", &[prefix("10.0.0.0/24")], 101)
            .unwrap();
        store.enroll(&token.secret, KEY_A, 100).unwrap();
        assert!(matches!(
            store.enroll(&token.secret, KEY_B, 100),
            Err(IdentityError::InvalidToken)
        ));
        let expired = store
            .issue_enrollment("blue", "node-b", &[prefix("10.0.1.0/24")], 100)
            .unwrap();
        assert!(matches!(
            store.enroll(&expired.secret, KEY_B, 100),
            Err(IdentityError::ExpiredToken)
        ));
        assert!(matches!(
            store.enroll(&expired.secret, KEY_B, 99),
            Err(IdentityError::InvalidToken)
        ));
    }

    #[test]
    fn wrong_token_does_not_enroll_a_node() {
        let store = IdentityStore::in_memory().unwrap();
        store
            .issue_enrollment("blue", "node-a", &[prefix("10.0.0.0/24")], 200)
            .unwrap();
        assert!(matches!(
            store.enroll("wrong-token", KEY_A, 100),
            Err(IdentityError::InvalidToken)
        ));
        assert!(store.authorized_peers("blue").unwrap().is_empty());
    }

    #[test]
    fn duplicate_keys_and_overlapping_prefix_ownership_are_rejected() {
        let store = IdentityStore::in_memory().unwrap();
        enroll(&store, "node-a", KEY_A, "10.0.0.0/24");
        let duplicate_identity = store
            .issue_enrollment("green", "node-a", &[prefix("10.2.0.0/24")], 200)
            .unwrap();
        assert!(matches!(
            store.enroll(&duplicate_identity.secret, KEY_C, 100),
            Err(IdentityError::IdentityKeyMismatch)
        ));
        let duplicate_key = store
            .issue_enrollment("blue", "node-b", &[prefix("10.1.0.0/24")], 200)
            .unwrap();
        assert!(matches!(
            store.enroll(&duplicate_key.secret, KEY_A, 100),
            Err(IdentityError::DuplicateKey)
        ));
        let conflict = store
            .issue_enrollment("blue", "node-c", &[prefix("10.0.0.128/25")], 200)
            .unwrap();
        assert!(matches!(
            store.enroll(&conflict.secret, KEY_C, 100),
            Err(IdentityError::PrefixConflict { .. })
        ));
    }

    #[test]
    fn rotation_requires_the_expected_current_key() {
        let store = IdentityStore::in_memory().unwrap();
        enroll(&store, "node-a", KEY_A, "10.0.0.0/24");
        assert!(matches!(
            store.rotate_key("node-a", KEY_B, KEY_C),
            Err(IdentityError::RotationMismatch)
        ));
        assert_eq!(
            store.authorized_peers("blue").unwrap()[0].tunnel_public_key,
            KEY_A
        );
        store.rotate_key("node-a", KEY_A, KEY_B).unwrap();
        assert_eq!(
            store.authorized_peers("blue").unwrap()[0].tunnel_public_key,
            KEY_B
        );
    }
    #[test]
    fn revoked_nodes_are_absent_from_overlay_authorization() {
        let store = IdentityStore::in_memory().unwrap();
        enroll(&store, "node-a", KEY_A, "10.0.0.0/24");
        enroll(&store, "node-b", KEY_B, "10.1.0.0/24");
        store.revoke("node-a").unwrap();
        let peers = store.authorized_peers("blue").unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].identity, "node-b");
        assert_eq!(peers[0].allowed_prefixes, vec![prefix("10.1.0.0/24")]);
    }

    #[test]
    fn membership_persists_when_database_is_reopened() {
        let path = std::env::temp_dir().join(format!(
            "vnet-identity-{}-{}.sqlite",
            std::process::id(),
            OsRng.next_u64()
        ));
        {
            let store = IdentityStore::open(&path).unwrap();
            enroll(&store, "node-a", KEY_A, "10.0.0.0/24");
        }
        let reopened = IdentityStore::open(&path).unwrap();
        assert_eq!(
            reopened.authorized_peers("blue").unwrap()[0].identity,
            "node-a"
        );
        drop(reopened);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }

    #[test]
    fn enrollment_secret_is_not_stored() {
        let store = IdentityStore::in_memory().unwrap();
        let token = store
            .issue_enrollment("blue", "node-a", &[prefix("10.0.0.0/24")], 200)
            .unwrap();
        let guard = store.0.lock().unwrap();
        let stored: Vec<u8> = guard
            .query_row("SELECT token_hash FROM enrollment_tokens", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(stored, token_hash(&token.secret));
        assert_ne!(stored.as_slice(), token.secret.as_bytes());
    }

    fn enroll_overlay_node(
        store: &IdentityStore,
        identity: &str,
        private: &str,
        prefix_value: &str,
    ) -> PrivateKey {
        let key = PrivateKey::parse(private).unwrap();
        enroll(store, identity, key.public_key().as_str(), prefix_value);
        key
    }

    fn overlay_context() -> OverlayContext {
        OverlayContext::new(
            vnet_overlay::InterfaceName::new("wgtest").unwrap(),
            None,
            700,
        )
    }

    #[test]
    fn active_authorization_builds_dynamic_remote_peers() {
        let store = IdentityStore::in_memory().unwrap();
        let local_key = enroll_overlay_node(&store, "node-a", KEY_A, "10.20.0.1/24");
        let remote_key = enroll_overlay_node(&store, "node-b", KEY_B, "10.21.0.0/24");
        let endpoint = "192.0.2.10:51820".parse().unwrap();
        store.set_endpoint("node-b", endpoint).unwrap();

        let config = store
            .overlay_config(
                "blue",
                "node-a",
                local_key,
                overlay_context(),
                BTreeSet::new(),
                Some(51820),
            )
            .unwrap();

        assert_eq!(config.peers().len(), 1);
        assert_eq!(config.peers()[0].identity().to_string(), "node-b");
        assert_eq!(config.peers()[0].public_key(), &remote_key.public_key());
        assert_eq!(config.peers()[0].endpoint(), Some(endpoint));
    }

    #[test]
    fn stored_authorizations_are_normalized_and_explicit_addresses_retain_host_bits() {
        let store = IdentityStore::in_memory().unwrap();
        let local_key = enroll_overlay_node(&store, "node-a", KEY_A, "10.20.0.1/24");
        let remote_key = enroll_overlay_node(&store, "node-b", KEY_B, "10.21.0.0/24");

        let local = store
            .overlay_config(
                "blue",
                "node-a",
                local_key.clone(),
                overlay_context(),
                [prefix("10.20.0.7/24"), prefix("fd42::7/64")].into(),
                Some(51820),
            )
            .unwrap();
        assert_eq!(
            local.local_addresses(),
            &[prefix("10.20.0.7/24"), prefix("fd42::7/64")].into()
        );
        assert_eq!(local.peers().len(), 1);
        assert_eq!(
            local.peers()[0].allowed_prefixes(),
            &[prefix("10.21.0.0/24")].into()
        );

        let remote = store
            .overlay_config(
                "blue",
                "node-b",
                remote_key,
                overlay_context(),
                [prefix("10.21.0.8/32")].into(),
                Some(51821),
            )
            .unwrap();
        assert_eq!(remote.peers().len(), 1);
        assert_eq!(remote.peers()[0].public_key(), &local_key.public_key());
        assert_eq!(
            remote.peers()[0].allowed_prefixes(),
            &[prefix("10.20.0.0/24")].into()
        );
    }

    #[test]
    fn underlay_endpoint_rejects_unusable_addresses_and_unknown_nodes() {
        let store = IdentityStore::in_memory().unwrap();
        enroll_overlay_node(&store, "node-a", KEY_A, "10.20.0.1/24");
        assert!(matches!(
            store.set_endpoint("node-a", "0.0.0.0:51820".parse().unwrap()),
            Err(IdentityError::InvalidEndpoint)
        ));
        assert!(matches!(
            store.set_endpoint("node-a", "192.0.2.1:0".parse().unwrap()),
            Err(IdentityError::InvalidEndpoint)
        ));
        assert!(matches!(
            store.set_endpoint("missing", "192.0.2.1:51820".parse().unwrap()),
            Err(IdentityError::NodeNotFound(_))
        ));
    }

    #[test]
    fn missing_or_revoked_local_membership_is_rejected() {
        let store = IdentityStore::in_memory().unwrap();
        let key = PrivateKey::parse(KEY_A).unwrap();
        assert!(
            matches!(store.overlay_config("blue", "missing", key.clone(), overlay_context(), BTreeSet::new(), None), Err(OverlayBridgeError::LocalIdentityNotActive(name)) if name == "missing")
        );
        enroll(&store, "node-a", key.public_key().as_str(), "10.20.0.1/24");
        store.revoke("node-a").unwrap();
        assert!(
            matches!(store.overlay_config("blue", "node-a", key, overlay_context(), BTreeSet::new(), None), Err(OverlayBridgeError::LocalIdentityNotActive(name)) if name == "node-a")
        );
    }

    #[test]
    fn local_private_key_must_match_enrolled_public_key() {
        let store = IdentityStore::in_memory().unwrap();
        enroll_overlay_node(&store, "node-a", KEY_A, "10.20.0.1/24");
        let wrong = PrivateKey::parse(KEY_B).unwrap();
        assert!(matches!(
            store.overlay_config(
                "blue",
                "node-a",
                wrong,
                overlay_context(),
                BTreeSet::new(),
                None
            ),
            Err(OverlayBridgeError::LocalKeyMismatch)
        ));
    }

    #[test]
    fn malformed_stored_peer_prefix_conflicts_are_rejected_by_overlay_validation() {
        let store = IdentityStore::in_memory().unwrap();
        let local_key = enroll_overlay_node(&store, "node-a", KEY_A, "10.20.0.1/24");
        enroll_overlay_node(&store, "node-b", KEY_B, "10.21.0.0/24");
        enroll_overlay_node(&store, "node-c", KEY_C, "10.22.0.0/24");
        store
            .0
            .lock()
            .unwrap()
            .execute(
                "UPDATE node_prefixes SET prefix='10.21.0.128/25' WHERE identity='node-c'",
                [],
            )
            .unwrap();

        assert!(matches!(
            store.overlay_config(
                "blue",
                "node-a",
                local_key,
                overlay_context(),
                BTreeSet::new(),
                None
            ),
            Err(OverlayBridgeError::Overlay(
                vnet_overlay::ConfigError::PrefixConflict { .. }
            ))
        ));
    }

    #[test]
    fn same_prefix_is_allowed_in_different_networks_with_isolated_peer_views() {
        let store = IdentityStore::in_memory().unwrap();
        let first = store
            .issue_enrollment("blue", "node-a", &[prefix("10.0.0.0/24")], 200)
            .unwrap();
        store.enroll(&first.secret, KEY_A, 100).unwrap();
        let second = store
            .issue_enrollment("green", "node-b", &[prefix("10.0.0.0/24")], 200)
            .unwrap();
        store.enroll(&second.secret, KEY_B, 100).unwrap();

        assert_eq!(
            store.authorized_peers("blue").unwrap()[0].identity,
            "node-a"
        );
        assert_eq!(
            store.authorized_peers("green").unwrap()[0].identity,
            "node-b"
        );
    }

    #[test]
    fn identity_can_join_multiple_networks_only_with_its_existing_key() {
        let store = IdentityStore::in_memory().unwrap();
        let blue = store
            .issue_enrollment("blue", "node-a", &[prefix("10.0.0.0/24")], 200)
            .unwrap();
        store.enroll(&blue.secret, KEY_A, 100).unwrap();
        let green = store
            .issue_enrollment("green", "node-a", &[prefix("10.1.0.0/24")], 200)
            .unwrap();
        store.enroll(&green.secret, KEY_A, 100).unwrap();
        assert_eq!(store.authorized_peers("blue").unwrap().len(), 1);
        assert_eq!(store.authorized_peers("green").unwrap().len(), 1);

        let red = store
            .issue_enrollment("red", "node-a", &[prefix("10.2.0.0/24")], 200)
            .unwrap();
        assert!(matches!(
            store.enroll(&red.secret, KEY_B, 100),
            Err(IdentityError::IdentityKeyMismatch)
        ));
    }

    #[test]
    fn overlapping_prefixes_are_rejected_within_one_network() {
        let store = IdentityStore::in_memory().unwrap();
        let first = store
            .issue_enrollment("blue", "node-a", &[prefix("10.0.0.0/24")], 200)
            .unwrap();
        store.enroll(&first.secret, KEY_A, 100).unwrap();
        let second = store
            .issue_enrollment("blue", "node-b", &[prefix("10.0.0.128/25")], 200)
            .unwrap();
        assert!(matches!(
            store.enroll(&second.secret, KEY_B, 100),
            Err(IdentityError::PrefixConflict { .. })
        ));
    }

    #[test]
    fn legacy_schema_migration_preserves_memberships_in_explicit_scope() {
        let conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", "ON").unwrap();
        conn.execute_batch(
            "CREATE TABLE enrollment_tokens(token_hash BLOB PRIMARY KEY,identity TEXT NOT NULL,expires_at INTEGER NOT NULL);
             CREATE TABLE enrollment_prefixes(token_hash BLOB NOT NULL REFERENCES enrollment_tokens(token_hash) ON DELETE CASCADE,prefix TEXT NOT NULL,PRIMARY KEY(token_hash,prefix));
             CREATE TABLE nodes(identity TEXT PRIMARY KEY,tunnel_key TEXT NOT NULL UNIQUE,active INTEGER NOT NULL CHECK(active IN (0,1)));
             CREATE TABLE node_prefixes(identity TEXT NOT NULL REFERENCES nodes(identity) ON DELETE CASCADE,prefix TEXT NOT NULL UNIQUE,PRIMARY KEY(identity,prefix));
             INSERT INTO nodes(identity,tunnel_key,active) VALUES('node-a','AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',1);
             INSERT INTO node_prefixes(identity,prefix) VALUES('node-a','10.0.0.0/24');",
        ).unwrap();

        let store = IdentityStore::from_connection(conn).unwrap();
        let peers = store.authorized_peers(LEGACY_NETWORK_SCOPE).unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].identity, "node-a");
        assert_eq!(peers[0].allowed_prefixes, vec![prefix("10.0.0.0/24")]);
        let version: i64 = store
            .0
            .lock()
            .unwrap()
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
    }

    #[cfg(unix)]
    #[test]
    fn database_and_sidecars_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!(
            "vnet-identity-permissions-{}-{}.sqlite",
            std::process::id(),
            OsRng.next_u64()
        ));
        let store = IdentityStore::open(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        for extension in ["sqlite-wal", "sqlite-shm"] {
            let sidecar = path.with_extension(extension);
            assert_eq!(
                std::fs::metadata(&sidecar).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        drop(store);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
    }
}

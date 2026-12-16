//! Durable node enrollment, tunnel-key rotation, and revocation primitives.
//!
//! Membership is established by consuming a control-plane enrollment token;
//! possession of a WireGuard key alone never establishes membership. This crate
//! is transport-neutral: authenticated TLS/API integration and rate limiting
//! remain requirements for the management service that exposes these methods.

use ipnet::IpNet;
use rand::{RngCore, rngs::OsRng};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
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

/// Maximum size in bytes of the main identity SQLite database.
pub const MAX_IDENTITY_DATABASE_BYTES: u64 = 536_870_912;

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Sql(rusqlite::Error),
    #[error(
        "identity database storage exhausted (possible causes include the configured main database limit of {limit_bytes} bytes or exhausted filesystem capacity)"
    )]
    StorageExhausted { limit_bytes: u64 },
    #[error(
        "identity database size of {current_bytes} bytes exceeds the configured limit of {limit_bytes} bytes"
    )]
    DatabaseLimitExceeded {
        current_bytes: u64,
        limit_bytes: u64,
    },
    #[error("cryptographic randomness is unavailable")]
    Random(#[from] rand::Error),
    #[error("identity, key, and token values must be non-empty safe ASCII")]
    InvalidValue,
    #[error("identity resource `{resource}` exceeds the configured limit of {limit}")]
    ResourceLimitExceeded {
        resource: &'static str,
        limit: usize,
    },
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
    #[error("specify a network for an identity with multiple memberships")]
    NetworkRequired,
    #[error("existing node identity has a different tunnel public key")]
    IdentityKeyMismatch,
    #[error("client certificate fingerprint must be 64 lowercase hexadecimal characters")]
    InvalidCertificateFingerprint,
    #[error("client certificate credential was not found")]
    AgentCredentialNotFound,
    #[error("client certificate credential did not match the expected current fingerprint")]
    AgentCredentialMismatch,
    #[error("invalid stored identity data: {0}")]
    Stored(String),
}

impl From<rusqlite::Error> for IdentityError {
    fn from(error: rusqlite::Error) -> Self {
        if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) {
            Self::StorageExhausted {
                limit_bytes: MAX_IDENTITY_DATABASE_BYTES,
            }
        } else {
            Self::Sql(error)
        }
    }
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

/// Maximum distinct identities retained in one identity database.
pub const MAX_IDENTITIES: usize = 65_536;
/// Maximum membership rows retained for one network, including revoked nodes.
pub const MAX_MEMBERSHIPS_PER_NETWORK: usize = 1_024;
/// Maximum authorized prefixes attached to one enrollment or membership.
pub const MAX_PREFIXES_PER_ENROLLMENT: usize = 64;
pub const MAX_PREFIXES_PER_MEMBERSHIP: usize = 64;
/// Maximum unconsumed enrollment tokens retained by one identity database.
pub const MAX_PENDING_ENROLLMENTS: usize = 10_000;
/// Maximum unconsumed enrollment tokens for one network.
pub const MAX_PENDING_ENROLLMENTS_PER_NETWORK: usize = 1_024;
/// Number of most recent inactive credential fingerprints retained per membership.
pub const MAX_INACTIVE_CREDENTIALS_PER_MEMBERSHIP: usize = 16;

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

/// A certificate fingerprint bound to one active node membership.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentCredential {
    pub fingerprint: String,
    pub network: String,
    pub identity: String,
}

impl IdentityStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, IdentityError> {
        let path = path.as_ref();
        secure_database_file(path)?;
        secure_sidecars(path)?;
        let store = Self::from_connection(open_identity_connection(path)?)?;
        secure_sidecars(path)?;
        Ok(store)
    }

    pub fn in_memory() -> Result<Self, IdentityError> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(conn: Connection) -> Result<Self, IdentityError> {
        Self::from_connection_with_limit(conn, MAX_IDENTITY_DATABASE_BYTES)
    }

    fn from_connection_with_limit(
        mut conn: Connection,
        limit_bytes: u64,
    ) -> Result<Self, IdentityError> {
        enforce_database_limit(&conn, limit_bytes)?;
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
        self.issue_enrollment_inner(network, identity, prefixes, None, expires_at)
    }

    /// Issues an enrollment token after pruning expired tokens using the caller's
    /// current Unix timestamp. Management APIs should use this form so expired,
    /// unconsumed tokens do not permanently consume pending-token capacity.
    pub fn issue_enrollment_at(
        &self,
        network: &str,
        identity: &str,
        prefixes: &[IpNet],
        now: i64,
        expires_at: i64,
    ) -> Result<EnrollmentToken, IdentityError> {
        self.issue_enrollment_inner(network, identity, prefixes, Some(now), expires_at)
    }

    fn issue_enrollment_inner(
        &self,
        network: &str,
        identity: &str,
        prefixes: &[IpNet],
        now: Option<i64>,
        expires_at: i64,
    ) -> Result<EnrollmentToken, IdentityError> {
        validate_value(network)?;
        validate_value(identity)?;
        validate_prefixes(prefixes)?;
        if let Some(now) = now
            && expires_at <= now
        {
            return Err(IdentityError::ExpiredToken);
        }
        let mut bytes = [0_u8; 32];
        OsRng.try_fill_bytes(&mut bytes)?;
        let secret = hex(&bytes);
        let hash = token_hash(&secret);
        let mut guard = self.0.lock().expect("identity database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(now) = now {
            tx.execute("DELETE FROM enrollment_tokens WHERE expires_at<=?1", [now])?;
        }
        let total_pending: i64 =
            tx.query_row("SELECT COUNT(*) FROM enrollment_tokens", [], |row| {
                row.get(0)
            })?;
        if total_pending >= MAX_PENDING_ENROLLMENTS as i64 {
            return Err(IdentityError::ResourceLimitExceeded {
                resource: "pending_enrollments",
                limit: MAX_PENDING_ENROLLMENTS,
            });
        }
        let network_pending: i64 = tx.query_row(
            "SELECT COUNT(*) FROM enrollment_tokens WHERE network=?1",
            [network],
            |row| row.get(0),
        )?;
        if network_pending >= MAX_PENDING_ENROLLMENTS_PER_NETWORK as i64 {
            return Err(IdentityError::ResourceLimitExceeded {
                resource: "pending_enrollments_per_network",
                limit: MAX_PENDING_ENROLLMENTS_PER_NETWORK,
            });
        }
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

    /// Reads the network scope stored for a token without consuming the token.
    /// This lookup does not make an expired token usable; [`Self::enroll`] still
    /// performs the authoritative expiry check and consumes expired tokens.
    pub fn enrollment_network(&self, secret: &str) -> Result<String, IdentityError> {
        validate_value(secret)?;
        let hash = token_hash(secret);
        let guard = self.0.lock().expect("identity database mutex poisoned");
        guard
            .query_row(
                "SELECT network FROM enrollment_tokens WHERE token_hash=?1",
                [hash.as_slice()],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(IdentityError::InvalidToken)
    }

    /// Returns the currently active network memberships for an identity in
    /// sorted order. Call before revoking the identity when cleanup must visit
    /// every affected network; inactive memberships are intentionally omitted.
    pub fn membership_networks(&self, identity: &str) -> Result<Vec<String>, IdentityError> {
        validate_value(identity)?;
        let guard = self.0.lock().expect("identity database mutex poisoned");
        let mut statement = guard.prepare(
            "SELECT m.network FROM memberships m JOIN nodes n USING(identity)
             WHERE m.identity=?1 AND n.active=1 ORDER BY m.network",
        )?;
        statement
            .query_map([identity], |row| row.get(0))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(IdentityError::from)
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
                "SELECT tunnel_key FROM memberships WHERE network=?1 AND identity=?2",
                params![network, identity],
                |row| row.get(0),
            )
            .optional()?;
        if existing_key
            .as_deref()
            .is_some_and(|k| k != tunnel_public_key)
        {
            return Err(IdentityError::IdentityKeyMismatch);
        }

        // Revoked identities and memberships are retained for local key cleanup,
        // so these quotas count historical rows as well as currently active ones.
        if existing_key.is_none() {
            let memberships: i64 = tx.query_row(
                "SELECT COUNT(*) FROM memberships WHERE network=?1",
                [&network],
                |row| row.get(0),
            )?;
            if memberships >= MAX_MEMBERSHIPS_PER_NETWORK as i64 {
                return Err(IdentityError::ResourceLimitExceeded {
                    resource: "memberships_per_network",
                    limit: MAX_MEMBERSHIPS_PER_NETWORK,
                });
            }
        }
        let node_exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM nodes WHERE identity=?1)",
            [&identity],
            |row| row.get(0),
        )?;
        if !node_exists {
            let nodes: i64 = tx.query_row("SELECT COUNT(*) FROM nodes", [], |row| row.get(0))?;
            if nodes >= MAX_IDENTITIES as i64 {
                return Err(IdentityError::ResourceLimitExceeded {
                    resource: "identities",
                    limit: MAX_IDENTITIES,
                });
            }
        }
        ensure_prefixes_available(&tx, &network, &prefixes)?;
        let current_prefixes: i64 = tx.query_row(
            "SELECT COUNT(*) FROM node_prefixes WHERE network=?1 AND identity=?2",
            params![network, identity],
            |row| row.get(0),
        )?;
        if current_prefixes + prefixes.len() as i64 > MAX_PREFIXES_PER_MEMBERSHIP as i64 {
            return Err(IdentityError::ResourceLimitExceeded {
                resource: "prefixes_per_membership",
                limit: MAX_PREFIXES_PER_MEMBERSHIP,
            });
        }
        bind_key(&tx, tunnel_public_key, &network, &identity)?;
        tx.execute(
            "INSERT OR IGNORE INTO nodes(identity,active) VALUES(?1,1)",
            [&identity],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO memberships(network,identity,tunnel_key) VALUES(?1,?2,?3)",
            params![network, identity, tunnel_public_key],
        )?;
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
        self.rotate_membership_key(None, identity, expected_current_key, new_key)
    }

    pub fn rotate_membership_key(
        &self,
        network: Option<&str>,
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
        let network = membership_network(&tx, identity, network)?;
        let current: String = tx.query_row(
            "SELECT tunnel_key FROM memberships WHERE network=?1 AND identity=?2",
            params![network, identity],
            |row| row.get(0),
        )?;
        if current != expected_current_key {
            return Err(IdentityError::RotationMismatch);
        }
        bind_key(&tx, new_key, &network, identity)?;
        tx.execute(
            "UPDATE memberships SET tunnel_key=?1 WHERE network=?2 AND identity=?3",
            params![new_key, network, identity],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn revoke(&self, identity: &str) -> Result<(), IdentityError> {
        validate_value(identity)?;
        let mut guard = self.0.lock().expect("identity database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tx.execute("UPDATE nodes SET active=0 WHERE identity=?1", [identity])? == 0 {
            return Err(IdentityError::NodeNotFound(identity.into()));
        }
        tx.execute(
            "UPDATE agent_credentials SET active=0 WHERE identity=?1",
            [identity],
        )?;
        let networks: Vec<String> = {
            let mut stmt = tx.prepare("SELECT network FROM memberships WHERE identity=?1")?;
            stmt.query_map([identity], |row| row.get(0))?
                .collect::<Result<Vec<_>, _>>()?
        };
        for network in networks {
            trim_inactive_credentials(&tx, &network, identity)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Bind a SHA-256 leaf-certificate fingerprint to an active node membership.
    /// The fingerprint is public identity data; the private key never enters this store.
    pub fn provision_agent_credential(
        &self,
        network: &str,
        identity: &str,
        fingerprint: &str,
    ) -> Result<AgentCredential, IdentityError> {
        validate_value(network)?;
        validate_value(identity)?;
        validate_certificate_fingerprint(fingerprint)?;
        let mut guard = self.0.lock().expect("identity database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let active: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM memberships m JOIN nodes n USING(identity)
             WHERE m.network=?1 AND m.identity=?2 AND n.active=1)",
            params![network, identity],
            |row| row.get(0),
        )?;
        if !active {
            return Err(IdentityError::NodeNotFound(identity.into()));
        }
        tx.execute(
            "INSERT INTO agent_credentials(fingerprint,network,identity,active)
             VALUES(?1,?2,?3,1)",
            params![fingerprint, network, identity],
        )?;
        trim_inactive_credentials(&tx, network, identity)?;
        tx.commit()?;
        Ok(AgentCredential {
            fingerprint: fingerprint.into(),
            network: network.into(),
            identity: identity.into(),
        })
    }

    /// Replace the active certificate only when the expected current binding matches.
    pub fn replace_agent_credential(
        &self,
        network: &str,
        identity: &str,
        expected_fingerprint: &str,
        new_fingerprint: &str,
    ) -> Result<AgentCredential, IdentityError> {
        validate_value(network)?;
        validate_value(identity)?;
        validate_certificate_fingerprint(expected_fingerprint)?;
        validate_certificate_fingerprint(new_fingerprint)?;
        if expected_fingerprint == new_fingerprint {
            return Err(IdentityError::InvalidCertificateFingerprint);
        }
        let mut guard = self.0.lock().expect("identity database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE agent_credentials SET active=0 WHERE fingerprint=?1 AND network=?2
             AND identity=?3 AND active=1 AND EXISTS(
                SELECT 1 FROM memberships m JOIN nodes n USING(identity)
                WHERE m.network=?2 AND m.identity=?3 AND n.active=1)",
            params![expected_fingerprint, network, identity],
        )?;
        if updated != 1 {
            return Err(IdentityError::AgentCredentialMismatch);
        }
        tx.execute(
            "INSERT INTO agent_credentials(fingerprint,network,identity,active)
             VALUES(?1,?2,?3,1)",
            params![new_fingerprint, network, identity],
        )?;
        trim_inactive_credentials(&tx, network, identity)?;
        tx.commit()?;
        Ok(AgentCredential {
            fingerprint: new_fingerprint.into(),
            network: network.into(),
            identity: identity.into(),
        })
    }

    /// Revoke the active certificate for this exact membership.
    pub fn revoke_agent_credential(
        &self,
        network: &str,
        identity: &str,
    ) -> Result<(), IdentityError> {
        validate_value(network)?;
        validate_value(identity)?;
        let mut guard = self.0.lock().expect("identity database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tx.execute(
            "UPDATE agent_credentials SET active=0 WHERE network=?1 AND identity=?2 AND active=1",
            params![network, identity],
        )? == 0
        {
            return Err(IdentityError::AgentCredentialNotFound);
        }
        trim_inactive_credentials(&tx, network, identity)?;
        tx.commit()?;
        Ok(())
    }

    /// Resolve the presented leaf-certificate fingerprint on every request.
    /// Inactive credentials, revoked nodes and removed memberships never resolve.
    pub fn agent_credential(
        &self,
        fingerprint: &str,
    ) -> Result<Option<AgentCredential>, IdentityError> {
        validate_certificate_fingerprint(fingerprint)?;
        let guard = self.0.lock().expect("identity database mutex poisoned");
        Ok(guard
            .query_row(
                "SELECT c.fingerprint,c.network,c.identity FROM agent_credentials c
                 JOIN memberships m ON m.network=c.network AND m.identity=c.identity
                 JOIN nodes n ON n.identity=c.identity
                 WHERE c.fingerprint=?1 AND c.active=1 AND n.active=1",
                [fingerprint],
                |row| {
                    Ok(AgentCredential {
                        fingerprint: row.get(0)?,
                        network: row.get(1)?,
                        identity: row.get(2)?,
                    })
                },
            )
            .optional()?)
    }

    /// Sets the public or private underlay address used to reach a node's WireGuard listener.
    /// The endpoint is control-plane metadata and does not by itself authorize a peer.
    pub fn set_endpoint(&self, identity: &str, endpoint: SocketAddr) -> Result<(), IdentityError> {
        self.set_membership_endpoint(None, identity, endpoint)
    }

    pub fn set_membership_endpoint(
        &self,
        network: Option<&str>,
        identity: &str,
        endpoint: SocketAddr,
    ) -> Result<(), IdentityError> {
        validate_value(identity)?;
        let ip = endpoint.ip();
        if endpoint.port() == 0 || ip.is_unspecified() || ip.is_multicast() {
            return Err(IdentityError::InvalidEndpoint);
        }
        let mut guard = self.0.lock().expect("identity database mutex poisoned");
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let network = membership_network(&tx, identity, network)?;
        tx.execute(
            "UPDATE memberships SET endpoint=?1 WHERE network=?2 AND identity=?3",
            params![endpoint.to_string(), network, identity],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Returns the complete, active-only authorization view consumed by the overlay.
    pub fn authorized_peers(&self, network: &str) -> Result<Vec<AuthorizedPeer>, IdentityError> {
        validate_value(network)?;
        let guard = self.0.lock().expect("identity database mutex poisoned");
        let mut stmt = guard.prepare(
            "SELECT m.identity,m.tunnel_key,m.endpoint,p.prefix
             FROM memberships m JOIN nodes n USING(identity)
             JOIN key_bindings k ON k.tunnel_key=m.tunnel_key AND k.network=m.network AND k.identity=m.identity
             JOIN node_prefixes p ON p.network=m.network AND p.identity=m.identity
             WHERE m.network=?1 AND n.active=1 ORDER BY m.identity,p.prefix")?;
        let mut rows = stmt.query([network])?;
        let mut peers = Vec::<AuthorizedPeer>::new();
        while let Some(row) = rows.next()? {
            let identity: String = row.get(0)?;
            if peers.last().is_none_or(|p| p.identity != identity) {
                let endpoint: Option<String> = row.get(2)?;
                peers.push(AuthorizedPeer {
                    identity,
                    tunnel_public_key: row.get(1)?,
                    endpoint: endpoint
                        .map(|s| {
                            s.parse().map_err(|_| {
                                IdentityError::Stored("invalid stored endpoint".into())
                            })
                        })
                        .transpose()?,
                    allowed_prefixes: Vec::new(),
                });
            }
            peers
                .last_mut()
                .expect("current peer exists")
                .allowed_prefixes
                .push(parse_prefix(&row.get::<_, String>(3)?)?);
        }
        Ok(peers)
    }

    /// Verify the submitted credential before shutting down an inactive membership.
    pub fn inactive_membership_key(
        &self,
        network: &str,
        identity: &str,
        key: &PublicKey,
    ) -> Result<bool, IdentityError> {
        let guard = self.0.lock().expect("identity database mutex poisoned");
        Ok(guard.query_row("SELECT EXISTS(SELECT 1 FROM memberships m JOIN nodes n USING(identity)
             LEFT JOIN key_bindings k ON k.tunnel_key=m.tunnel_key AND k.network=m.network AND k.identity=m.identity
             WHERE m.network=?1 AND m.identity=?2 AND m.tunnel_key=?3 AND (n.active=0 OR k.network IS NULL))",
             params![network,identity,key.as_str()],|row|row.get(0))?)
    }

    /// Whether an identity still has a row for this network, including an
    /// inactive or revoked membership retained for key cleanup.
    pub fn membership_exists(&self, network: &str, identity: &str) -> Result<bool, IdentityError> {
        validate_value(network)?;
        validate_value(identity)?;
        let guard = self.0.lock().expect("identity database mutex poisoned");
        Ok(guard.query_row(
            "SELECT EXISTS(SELECT 1 FROM memberships WHERE network=?1 AND identity=?2)",
            params![network, identity],
            |row| row.get(0),
        )?)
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

const SCHEMA_VERSION: i64 = 4;
pub const LEGACY_NETWORK_SCOPE: &str = "__legacy__";

fn enforce_database_limit(conn: &Connection, limit_bytes: u64) -> Result<(), IdentityError> {
    let main = Some("main");
    let page_size: i64 = conn.pragma_query_value(main, "page_size", |row| row.get(0))?;
    let page_size = u64::try_from(page_size)
        .map_err(|_| IdentityError::Stored("invalid SQLite page size".into()))?;
    let max_pages = limit_bytes
        .checked_div(page_size)
        .and_then(|pages| i64::try_from(pages).ok())
        .ok_or_else(|| IdentityError::Stored("invalid SQLite page limit".into()))?;
    let check_page_count = || -> Result<(), IdentityError> {
        let page_count: i64 = conn.pragma_query_value(main, "page_count", |row| row.get(0))?;
        if page_count > max_pages {
            let current_bytes = u64::try_from(page_count)
                .ok()
                .and_then(|pages| pages.checked_mul(page_size))
                .ok_or_else(|| IdentityError::Stored("invalid SQLite database size".into()))?;
            return Err(IdentityError::DatabaseLimitExceeded {
                current_bytes,
                limit_bytes,
            });
        }
        Ok(())
    };

    check_page_count()?;
    if max_pages == 0 {
        return Err(IdentityError::Stored(
            "identity database limit must allow at least one SQLite page".into(),
        ));
    }

    conn.pragma_update(main, "max_page_count", max_pages)?;
    let effective_max_pages: i64 =
        conn.pragma_query_value(main, "max_page_count", |row| row.get(0))?;
    // SQLite can clamp the limit to the current size if another connection
    // grew the database after the first check.
    check_page_count()?;
    if effective_max_pages != max_pages {
        return Err(IdentityError::Stored(
            "SQLite did not apply the configured identity database page limit".into(),
        ));
    }
    Ok(())
}

fn migrate(conn: &mut Connection) -> Result<(), IdentityError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version > SCHEMA_VERSION {
        return Err(IdentityError::Stored(format!(
            "identity database schema version {version} is newer than supported version {SCHEMA_VERSION}"
        )));
    }
    if version == SCHEMA_VERSION {
        trim_legacy_credential_history(&tx)?;
        tx.commit()?;
        return Ok(());
    }

    if version == 3 {
        create_agent_credential_schema(&tx)?;
        trim_legacy_credential_history(&tx)?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        tx.commit()?;
        return Ok(());
    }

    if version == 1 {
        tx.execute("ALTER TABLE nodes ADD COLUMN endpoint TEXT", [])?;
    } else if version == 0 {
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
    }
    tx.execute_batch(
        "ALTER TABLE node_prefixes RENAME TO prefixes_v2;
         ALTER TABLE nodes RENAME TO nodes_v2;
         CREATE TABLE nodes(identity TEXT PRIMARY KEY,active INTEGER NOT NULL CHECK(active IN(0,1)));
         INSERT INTO nodes SELECT identity,active FROM nodes_v2;
         CREATE TABLE memberships(network TEXT NOT NULL,identity TEXT NOT NULL REFERENCES nodes(identity),
            tunnel_key TEXT NOT NULL,endpoint TEXT,PRIMARY KEY(network,identity));
         CREATE TABLE key_bindings(tunnel_key TEXT PRIMARY KEY, network TEXT, identity TEXT NOT NULL);
         INSERT INTO key_bindings
            SELECT n.tunnel_key,CASE WHEN COUNT(DISTINCT p.network)=1 THEN MIN(p.network) END,n.identity
            FROM nodes_v2 n LEFT JOIN prefixes_v2 p USING(identity) GROUP BY n.identity;
         INSERT INTO memberships SELECT DISTINCT p.network,n.identity,n.tunnel_key,
            CASE WHEN k.network=p.network THEN n.endpoint END
            FROM nodes_v2 n JOIN prefixes_v2 p USING(identity) JOIN key_bindings k USING(tunnel_key);
         CREATE TABLE node_prefixes(identity TEXT NOT NULL, network TEXT NOT NULL,prefix TEXT NOT NULL,
            PRIMARY KEY(identity,network,prefix), UNIQUE(network,prefix),
            FOREIGN KEY(network,identity) REFERENCES memberships(network,identity) ON DELETE CASCADE);
         INSERT INTO node_prefixes SELECT identity,network,prefix FROM prefixes_v2;
         DROP TABLE prefixes_v2;
         DROP TABLE nodes_v2;"
    )?;
    create_agent_credential_schema(&tx)?;
    trim_legacy_credential_history(&tx)?;
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    tx.commit()?;
    Ok(())
}

fn create_agent_credential_schema(tx: &Transaction<'_>) -> Result<(), rusqlite::Error> {
    tx.execute_batch(
        "CREATE TABLE agent_credentials(
            fingerprint TEXT PRIMARY KEY,
            network TEXT NOT NULL,
            identity TEXT NOT NULL,
            active INTEGER NOT NULL CHECK(active IN(0,1)),
            FOREIGN KEY(network,identity) REFERENCES memberships(network,identity)
         );
         CREATE UNIQUE INDEX one_active_agent_credential_per_membership
            ON agent_credentials(network,identity) WHERE active=1;",
    )
}

fn trim_inactive_credentials(
    tx: &Transaction<'_>,
    network: &str,
    identity: &str,
) -> Result<(), IdentityError> {
    tx.execute(
        "DELETE FROM agent_credentials
         WHERE network=?1 AND identity=?2 AND active=0
           AND rowid NOT IN (
               SELECT rowid FROM agent_credentials
               WHERE network=?1 AND identity=?2 AND active=0
               ORDER BY rowid DESC LIMIT ?3
           )",
        params![
            network,
            identity,
            MAX_INACTIVE_CREDENTIALS_PER_MEMBERSHIP as i64
        ],
    )?;
    Ok(())
}

fn trim_legacy_credential_history(tx: &Transaction<'_>) -> Result<(), rusqlite::Error> {
    tx.execute(
        "DELETE FROM agent_credentials
         WHERE active=0 AND rowid NOT IN (
             SELECT rowid FROM agent_credentials AS recent
             WHERE recent.network=agent_credentials.network
               AND recent.identity=agent_credentials.identity AND recent.active=0
             ORDER BY recent.rowid DESC LIMIT ?1
         )",
        [MAX_INACTIVE_CREDENTIALS_PER_MEMBERSHIP as i64],
    )?;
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

fn membership_network(
    tx: &Transaction<'_>,
    identity: &str,
    network: Option<&str>,
) -> Result<String, IdentityError> {
    let mut stmt = tx.prepare(
        "SELECT network FROM memberships WHERE identity=?1 AND (?2 IS NULL OR network=?2) LIMIT 2",
    )?;
    let mut rows = stmt.query(params![identity, network])?;
    let first: String = rows
        .next()?
        .ok_or_else(|| IdentityError::NodeNotFound(identity.into()))?
        .get(0)?;
    if rows.next()?.is_some() {
        return Err(IdentityError::NetworkRequired);
    }
    Ok(first)
}

// Keep bindings after rotation so a stale router cannot authenticate a retired
// credential from a different membership. NULL scope quarantines shared v2 keys.
fn bind_key(
    tx: &Transaction<'_>,
    key: &str,
    network: &str,
    identity: &str,
) -> Result<(), IdentityError> {
    tx.execute(
        "INSERT OR IGNORE INTO key_bindings(tunnel_key,network,identity) VALUES(?1,?2,?3)",
        params![key, network, identity],
    )?;
    let matches:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM key_bindings WHERE tunnel_key=?1 AND network=?2 AND identity=?3)",
        params![key,network,identity], |row|row.get(0))?;
    if !matches {
        return Err(IdentityError::DuplicateKey);
    }
    Ok(())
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
    if prefixes.len() > MAX_PREFIXES_PER_ENROLLMENT {
        return Err(IdentityError::ResourceLimitExceeded {
            resource: "prefixes_per_enrollment",
            limit: MAX_PREFIXES_PER_ENROLLMENT,
        });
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

fn validate_certificate_fingerprint(value: &str) -> Result<(), IdentityError> {
    if value.len() != 64
        || !value
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        return Err(IdentityError::InvalidCertificateFingerprint);
    }
    Ok(())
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
    use std::{
        fs::OpenOptions,
        os::unix::{
            fs::{MetadataExt, OpenOptionsExt},
            io::AsRawFd,
        },
    };
    let open_existing = || {
        OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
    };
    let file = match open_existing() {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?,
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "identity database path must not be a symbolic link",
            ));
        }
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() || metadata.nlink() != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "identity database must be a single-link regular file",
        ));
    }
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
#[cfg(not(unix))]
fn secure_database_file(_: &Path) -> Result<(), std::io::Error> {
    Ok(())
}

#[cfg(unix)]
fn open_identity_connection(path: &Path) -> rusqlite::Result<Connection> {
    Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
}

#[cfg(not(unix))]
fn open_identity_connection(path: &Path) -> rusqlite::Result<Connection> {
    Connection::open(path)
}

#[cfg(unix)]
fn secure_sidecars(path: &Path) -> Result<(), std::io::Error> {
    use std::fs;
    use std::os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    };
    for suffix in ["-wal", "-shm"] {
        let mut sidecar_name = path.as_os_str().to_os_string();
        sidecar_name.push(suffix);
        let sidecar = std::path::PathBuf::from(sidecar_name);
        // SQLite sidecars live beside an operator-writable database. Keep chmod bound to
        // the opened inode so a concurrent path replacement cannot redirect it.
        let file = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&sidecar)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "identity database sidecar must not be a symbolic link",
                ));
            }
            Err(error) => return Err(error),
        };
        let metadata = file.metadata()?;
        if !metadata.file_type().is_file() || metadata.nlink() != 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "identity database sidecar must be a single-link regular file",
            ));
        }
        if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
            return Err(std::io::Error::last_os_error());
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

    struct StorageTestDatabase(std::path::PathBuf);

    impl StorageTestDatabase {
        fn new(label: &str) -> Self {
            Self(std::env::temp_dir().join(format!(
                "vnet-identity-{label}-{}-{}.sqlite",
                std::process::id(),
                OsRng.next_u64()
            )))
        }
    }

    impl Drop for StorageTestDatabase {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn sqlite_page_pragma(conn: &Connection, name: &str) -> u64 {
        let value: i64 = conn
            .pragma_query_value(Some("main"), name, |row| row.get(0))
            .unwrap();
        u64::try_from(value).unwrap()
    }

    #[test]
    fn storage_ceiling_rounds_down_using_the_database_page_size() {
        let conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "page_size", 1024).unwrap();
        let store = IdentityStore::from_connection_with_limit(conn, 65_535).unwrap();
        let conn = store.0.lock().unwrap();
        assert_eq!(sqlite_page_pragma(&conn, "page_size"), 1024);
        assert_eq!(sqlite_page_pragma(&conn, "max_page_count"), 63);
    }

    #[test]
    fn storage_ceiling_is_applied_to_public_in_memory_stores() {
        let store = IdentityStore::in_memory().unwrap();
        let conn = store.0.lock().unwrap();
        assert_eq!(
            sqlite_page_pragma(&conn, "max_page_count"),
            536_870_912 / sqlite_page_pragma(&conn, "page_size")
        );
    }

    #[test]
    fn storage_ceiling_rolls_back_a_failed_enrollment_issue() {
        let store = IdentityStore::in_memory().unwrap();
        let prefixes = [prefix("10.0.0.0/24")];
        let committed = store
            .issue_enrollment("blue", "node-a", &prefixes, 100)
            .unwrap();
        let conn = Arc::try_unwrap(store.0).unwrap().into_inner().unwrap();
        // Fail after the enrollment has pruned an old token and inserted a new one.
        conn.execute_batch(
            "CREATE TABLE storage_fill(payload BLOB);
             CREATE TRIGGER fill_on_enrollment AFTER INSERT ON enrollment_prefixes BEGIN
                 INSERT INTO storage_fill VALUES (zeroblob(65536));
             END;",
        )
        .unwrap();
        let limit_bytes =
            sqlite_page_pragma(&conn, "page_count") * sqlite_page_pragma(&conn, "page_size");
        let store = IdentityStore::from_connection_with_limit(conn, limit_bytes).unwrap();
        let Err(error) = store.issue_enrollment_at("blue", "node-b", &prefixes, 100, 200) else {
            panic!("enrollment grew past the configured storage ceiling");
        };
        assert!(matches!(error, IdentityError::StorageExhausted { .. }));
        let message = error.to_string();
        assert!(message.contains("possible causes include the configured main database limit"));
        assert!(message.contains("or exhausted filesystem capacity"));
        assert_eq!(store.enrollment_network(&committed.secret).unwrap(), "blue");
        let conn = store.0.lock().unwrap();
        let pending: i64 = conn
            .query_row("SELECT COUNT(*) FROM enrollment_tokens", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(pending, 1);
    }

    #[test]
    fn storage_ceiling_is_reapplied_when_reopening_an_identity_database() {
        let path = StorageTestDatabase::new("reopen");
        let conn = Connection::open(&path.0).unwrap();
        conn.pragma_update(None, "page_size", 1024).unwrap();
        drop(IdentityStore::from_connection_with_limit(conn, 65_535).unwrap());

        let store = IdentityStore::open(&path.0).unwrap();
        let conn = store.0.lock().unwrap();
        assert_eq!(sqlite_page_pragma(&conn, "page_size"), 1024);
        assert_eq!(sqlite_page_pragma(&conn, "max_page_count"), 524_288);
    }

    #[test]
    fn storage_ceiling_rejects_an_oversized_identity_database_before_wal_or_migrations() {
        let path = StorageTestDatabase::new("oversized");
        let conn = Connection::open(&path.0).unwrap();
        conn.pragma_update(None, "page_size", 1024).unwrap();
        conn.execute_batch("CREATE TABLE storage_fill(payload TEXT); INSERT INTO storage_fill VALUES ('committed');")
            .unwrap();
        assert_eq!(sqlite_page_pragma(&conn, "page_count"), 2);
        drop(conn);
        let original = std::fs::read(&path.0).unwrap();

        let result =
            IdentityStore::from_connection_with_limit(Connection::open(&path.0).unwrap(), 2047);
        assert!(matches!(
            result,
            Err(IdentityError::DatabaseLimitExceeded {
                current_bytes: 2048,
                limit_bytes: 2047,
            })
        ));
        assert_eq!(std::fs::read(&path.0).unwrap(), original);
    }

    #[test]
    fn storage_ceiling_is_applied_when_opening_a_restored_identity_database() {
        let backup_path = StorageTestDatabase::new("backup");
        let restored_path = StorageTestDatabase::new("restored");
        let source = Connection::open_in_memory().unwrap();
        source.pragma_update(None, "page_size", 1024).unwrap();
        let store = IdentityStore::from_connection(source).unwrap();
        let committed = store
            .issue_enrollment("blue", "node-a", &[prefix("10.0.0.0/24")], 100)
            .unwrap();
        store
            .0
            .lock()
            .unwrap()
            .backup("main", &backup_path.0, rusqlite::backup::NO_PROGRESS)
            .unwrap();
        let mut restored = Connection::open(&restored_path.0).unwrap();
        restored
            .restore("main", &backup_path.0, rusqlite::backup::NO_PROGRESS)
            .unwrap();
        drop(restored);

        let store = IdentityStore::open(&restored_path.0).unwrap();
        assert_eq!(store.enrollment_network(&committed.secret).unwrap(), "blue");
        let conn = store.0.lock().unwrap();
        assert_eq!(sqlite_page_pragma(&conn, "page_size"), 1024);
        assert_eq!(sqlite_page_pragma(&conn, "max_page_count"), 524_288);
    }

    const KEY_A: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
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
    fn identity_resource_quotas_bound_prefixes_memberships_and_expired_tokens() {
        let store = IdentityStore::in_memory().unwrap();
        let too_many_prefixes: Vec<IpNet> = (0..65)
            .map(|index| format!("10.0.{index}.0/24").parse().unwrap())
            .collect();
        assert!(matches!(
            store.issue_enrollment_at("blue", "node-a", &too_many_prefixes, 100, 1),
            Err(IdentityError::ResourceLimitExceeded {
                resource: "prefixes_per_enrollment",
                limit: 64
            })
        ));
        let token = store
            .issue_enrollment_at("blue", "node-a", &too_many_prefixes[..64], 1, 100)
            .unwrap();
        store.enroll(&token.secret, KEY_A, 2).unwrap();
        let extra = store
            .issue_enrollment_at("blue", "node-a", &[prefix("10.0.64.0/24")], 3, 100)
            .unwrap();
        assert!(matches!(
            store.enroll(&extra.secret, KEY_A, 4),
            Err(IdentityError::ResourceLimitExceeded {
                resource: "prefixes_per_membership",
                limit: 64
            })
        ));
        assert_eq!(store.enrollment_network(&extra.secret).unwrap(), "blue");

        // Expired, unconsumed tokens and their prefixes are reclaimed atomically
        // before applying the next pending-token quota check.
        {
            let guard = store.0.lock().unwrap();
            guard
                .execute(
                    "UPDATE enrollment_tokens SET expires_at=5 WHERE network='blue'",
                    [],
                )
                .unwrap();
        }
        store
            .issue_enrollment_at("blue", "node-b", &[prefix("10.1.0.0/24")], 6, 200)
            .unwrap();
        let stale_count: i64 = store
            .0
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM enrollment_tokens WHERE expires_at<=6",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stale_count, 0);
    }

    #[test]
    fn identity_and_pending_enrollment_limits_reject_atomically_at_capacity() {
        let store = IdentityStore::in_memory().unwrap();
        {
            let mut guard = store.0.lock().unwrap();
            let tx = guard.transaction().unwrap();
            for index in 0..MAX_IDENTITIES {
                let identity = format!("existing-{index}");
                tx.execute(
                    "INSERT INTO nodes(identity,active) VALUES(?1,1)",
                    [&identity],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }
        let token = store
            .issue_enrollment_at("blue", "new-node", &[prefix("10.0.0.0/24")], 1, 100)
            .unwrap();
        assert!(matches!(
            store.enroll(&token.secret, KEY_A, 2),
            Err(IdentityError::ResourceLimitExceeded {
                resource: "identities",
                limit: MAX_IDENTITIES
            })
        ));
        assert_eq!(store.enrollment_network(&token.secret).unwrap(), "blue");

        let memberships = IdentityStore::in_memory().unwrap();
        enroll(&memberships, "node-a", KEY_A, "10.0.0.0/24");
        {
            let mut guard = memberships.0.lock().unwrap();
            let tx = guard.transaction().unwrap();
            for index in 1..MAX_MEMBERSHIPS_PER_NETWORK {
                let identity = format!("member-{index}");
                tx.execute(
                    "INSERT INTO nodes(identity,active) VALUES(?1,1)",
                    [&identity],
                )
                .unwrap();
                tx.execute(
                    "INSERT INTO memberships(network,identity,tunnel_key) VALUES('blue',?1,?2)",
                    params![identity, format!("test-key-{index}")],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }
        let existing = memberships
            .issue_enrollment_at("blue", "node-a", &[prefix("10.10.0.0/24")], 1, 100)
            .unwrap();
        memberships.enroll(&existing.secret, KEY_A, 2).unwrap();
        let extra = memberships
            .issue_enrollment_at("blue", "new-member", &[prefix("10.11.0.0/24")], 3, 100)
            .unwrap();
        assert!(matches!(
            memberships.enroll(&extra.secret, KEY_B, 4),
            Err(IdentityError::ResourceLimitExceeded {
                resource: "memberships_per_network",
                limit: MAX_MEMBERSHIPS_PER_NETWORK
            })
        ));
        assert_eq!(
            memberships.enrollment_network(&extra.secret).unwrap(),
            "blue"
        );

        let tokens = IdentityStore::in_memory().unwrap();
        for index in 0..MAX_PENDING_ENROLLMENTS_PER_NETWORK {
            tokens
                .issue_enrollment_at(
                    "blue",
                    &format!("node-{index}"),
                    &[prefix(&format!("10.{}.0.0/16", index / 256))],
                    1,
                    100,
                )
                .unwrap();
            // Remove the token prefix conflict from the fixture; all tokens are
            // intentionally outstanding so only the cardinality boundary applies.
            let guard = tokens.0.lock().unwrap();
            guard
                .execute("DELETE FROM enrollment_prefixes", [])
                .unwrap();
        }
        assert!(matches!(
            tokens.issue_enrollment_at("blue", "overflow", &[prefix("10.250.0.0/16")], 1, 100),
            Err(IdentityError::ResourceLimitExceeded {
                resource: "pending_enrollments_per_network",
                limit: MAX_PENDING_ENROLLMENTS_PER_NETWORK
            })
        ));
        let count: i64 = tokens
            .0
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM enrollment_tokens", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, MAX_PENDING_ENROLLMENTS_PER_NETWORK as i64);

        let total_tokens = IdentityStore::in_memory().unwrap();
        {
            let guard = total_tokens.0.lock().unwrap();
            for index in 0..MAX_PENDING_ENROLLMENTS {
                let mut hash = [0_u8; 32];
                hash[..8].copy_from_slice(&(index as u64).to_le_bytes());
                guard.execute(
                    "INSERT INTO enrollment_tokens(token_hash,network,identity,expires_at) VALUES(?1,?2,?3,100)",
                    params![hash.as_slice(), format!("network-{index}"), format!("node-{index}")],
                ).unwrap();
            }
        }
        assert!(matches!(
            total_tokens.issue_enrollment_at("overflow", "node", &[prefix("192.0.2.0/24")], 1, 2),
            Err(IdentityError::ResourceLimitExceeded {
                resource: "pending_enrollments",
                limit: MAX_PENDING_ENROLLMENTS
            })
        ));
        let count: i64 = total_tokens
            .0
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM enrollment_tokens", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, MAX_PENDING_ENROLLMENTS as i64);
    }

    #[test]
    fn inactive_agent_credential_history_is_bounded_during_rotation() {
        let store = IdentityStore::in_memory().unwrap();
        enroll(&store, "node-a", KEY_A, "10.0.0.0/24");
        let fingerprint = |index: u64| format!("{index:064x}");
        let mut current = fingerprint(1);
        store
            .provision_agent_credential("blue", "node-a", &current)
            .unwrap();
        for index in 2..=100 {
            let next = fingerprint(index);
            store
                .replace_agent_credential("blue", "node-a", &current, &next)
                .unwrap();
            current = next;
        }
        assert_eq!(
            store
                .agent_credential(&current)
                .unwrap()
                .unwrap()
                .fingerprint,
            current
        );
        let rows: i64 = store
            .0
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM agent_credentials WHERE network='blue' AND identity='node-a'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            rows,
            MAX_INACTIVE_CREDENTIALS_PER_MEMBERSHIP as i64 + 1,
            "the active credential and the newest inactive history are retained"
        );
        assert!(store.agent_credential(&fingerprint(1)).unwrap().is_none());

        store.revoke_agent_credential("blue", "node-a").unwrap();
        let rows_after_credential_revocation: i64 = store
            .0
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM agent_credentials WHERE network='blue' AND identity='node-a'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            rows_after_credential_revocation,
            MAX_INACTIVE_CREDENTIALS_PER_MEMBERSHIP as i64
        );
        assert!(store.agent_credential(&current).unwrap().is_none());

        let replacement = fingerprint(101);
        store
            .provision_agent_credential("blue", "node-a", &replacement)
            .unwrap();
        store.revoke("node-a").unwrap();
        let rows_after_identity_revocation: i64 = store
            .0
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM agent_credentials WHERE network='blue' AND identity='node-a'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            rows_after_identity_revocation,
            MAX_INACTIVE_CREDENTIALS_PER_MEMBERSHIP as i64
        );
    }

    #[test]
    fn enrollment_network_lookup_is_non_consuming_and_membership_networks_are_active_only() {
        let store = IdentityStore::in_memory().unwrap();
        let blue = store
            .issue_enrollment("blue", "node-a", &[prefix("10.0.0.0/24")], 200)
            .unwrap();
        assert_eq!(store.enrollment_network(&blue.secret).unwrap(), "blue");
        assert_eq!(store.enrollment_network(&blue.secret).unwrap(), "blue");
        store.enroll(&blue.secret, KEY_A, 100).unwrap();
        assert!(matches!(
            store.enrollment_network(&blue.secret),
            Err(IdentityError::InvalidToken)
        ));

        let green = store
            .issue_enrollment("green", "node-a", &[prefix("10.1.0.0/24")], 200)
            .unwrap();
        assert_eq!(store.enrollment_network(&green.secret).unwrap(), "green");
        store.enroll(&green.secret, KEY_B, 100).unwrap();
        assert_eq!(
            store.membership_networks("node-a").unwrap(),
            vec!["blue".to_owned(), "green".to_owned()]
        );

        let expired = store
            .issue_enrollment("red", "node-b", &[prefix("10.2.0.0/24")], 100)
            .unwrap();
        assert_eq!(store.enrollment_network(&expired.secret).unwrap(), "red");
        assert!(matches!(
            store.enroll(&expired.secret, KEY_C, 100),
            Err(IdentityError::ExpiredToken)
        ));
        assert!(matches!(
            store.enrollment_network(&expired.secret),
            Err(IdentityError::InvalidToken)
        ));

        store.revoke("node-a").unwrap();
        assert!(store.membership_networks("node-a").unwrap().is_empty());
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
    fn agent_certificate_is_scoped_and_rechecked_after_replacement_or_revocation() {
        let store = IdentityStore::in_memory().unwrap();
        enroll(&store, "node-a", KEY_A, "10.0.0.0/24");
        let old = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let new = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let credential = store
            .provision_agent_credential("blue", "node-a", old)
            .unwrap();
        assert_eq!(credential.network, "blue");
        assert_eq!(credential.identity, "node-a");
        assert_eq!(store.agent_credential(old).unwrap(), Some(credential));

        assert!(matches!(
            store.provision_agent_credential("wrong-network", "node-a", new),
            Err(IdentityError::NodeNotFound(_))
        ));
        assert!(matches!(
            store.replace_agent_credential("wrong-network", "node-a", old, new),
            Err(IdentityError::AgentCredentialMismatch)
        ));

        store
            .replace_agent_credential("blue", "node-a", old, new)
            .unwrap();
        assert_eq!(store.agent_credential(old).unwrap(), None);
        assert_eq!(
            store.agent_credential(new).unwrap().unwrap().identity,
            "node-a"
        );
        store.revoke("node-a").unwrap();
        assert_eq!(store.agent_credential(new).unwrap(), None);
        assert!(matches!(
            store.provision_agent_credential(
                "blue",
                "node-a",
                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
            ),
            Err(IdentityError::NodeNotFound(_))
        ));
    }

    #[test]
    fn agent_certificate_fingerprint_validation_and_explicit_revocation() {
        let store = IdentityStore::in_memory().unwrap();
        enroll(&store, "node-a", KEY_A, "10.0.0.0/24");
        assert!(matches!(
            store.provision_agent_credential("blue", "node-a", "not-a-fingerprint"),
            Err(IdentityError::InvalidCertificateFingerprint)
        ));
        let fingerprint = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        store
            .provision_agent_credential("blue", "node-a", fingerprint)
            .unwrap();
        store.revoke_agent_credential("blue", "node-a").unwrap();
        assert_eq!(store.agent_credential(fingerprint).unwrap(), None);
        assert!(matches!(
            store.revoke_agent_credential("blue", "node-a"),
            Err(IdentityError::AgentCredentialNotFound)
        ));
    }

    #[test]
    fn schema_v3_migrates_agent_credential_bindings() {
        let store = IdentityStore::in_memory().unwrap();
        enroll(&store, "node-a", KEY_A, "10.0.0.0/24");
        {
            let mut connection = store.0.lock().unwrap();
            connection
                .execute_batch(
                    "DROP INDEX one_active_agent_credential_per_membership;
                     DROP TABLE agent_credentials;
                     PRAGMA user_version=3;",
                )
                .unwrap();
            migrate(&mut connection).unwrap();
            let version: i64 = connection
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .unwrap();
            assert_eq!(version, 4);
        }
        let fingerprint = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        store
            .provision_agent_credential("blue", "node-a", fingerprint)
            .unwrap();
        assert_eq!(
            store
                .agent_credential(fingerprint)
                .unwrap()
                .unwrap()
                .network,
            "blue"
        );
    }

    #[test]
    fn duplicate_keys_and_overlapping_prefix_ownership_are_rejected() {
        let store = IdentityStore::in_memory().unwrap();
        enroll(&store, "node-a", KEY_A, "10.0.0.0/24");
        let duplicate_identity = store
            .issue_enrollment("blue", "node-a", &[prefix("10.2.0.0/24")], 200)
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
        assert!(!store.membership_exists("blue", "missing").unwrap());
        assert!(
            matches!(store.overlay_config("blue", "missing", key.clone(), overlay_context(), BTreeSet::new(), None), Err(OverlayBridgeError::LocalIdentityNotActive(name)) if name == "missing")
        );
        enroll(&store, "node-a", key.public_key().as_str(), "10.20.0.1/24");
        assert!(store.membership_exists("blue", "node-a").unwrap());
        assert!(!store.membership_exists("green", "node-a").unwrap());
        store.revoke("node-a").unwrap();
        // Revocation preserves the membership tombstone for key-verified cleanup.
        assert!(store.membership_exists("blue", "node-a").unwrap());
        assert!(
            matches!(store.overlay_config("blue", "node-a", key, overlay_context(), BTreeSet::new(), None), Err(OverlayBridgeError::LocalIdentityNotActive(name)) if name == "node-a")
        );
    }

    #[test]
    fn deleted_membership_is_distinguishable_from_inactive_tombstone() {
        let store = IdentityStore::in_memory().unwrap();
        enroll(&store, "node-a", KEY_A, "10.20.0.0/24");
        assert!(store.membership_exists("blue", "node-a").unwrap());
        store
            .0
            .lock()
            .unwrap()
            .execute(
                "DELETE FROM memberships WHERE network='blue' AND identity='node-a'",
                [],
            )
            .unwrap();
        assert!(!store.membership_exists("blue", "node-a").unwrap());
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
    fn final_memberships_isolate_keys_for_overlapping_tenants() {
        let store = IdentityStore::in_memory().unwrap();
        for (node, address, blue, green) in [
            ("left", "10.0.0.1/32", KEY_A, KEY_B),
            (
                "right",
                "10.0.0.2/32",
                KEY_C,
                "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=",
            ),
        ] {
            enroll(&store, node, blue, address);
            let token = store
                .issue_enrollment("green", node, &[prefix(address)], 200)
                .unwrap();
            assert!(matches!(
                store.enroll(&token.secret, blue, 100),
                Err(IdentityError::DuplicateKey)
            ));
            store.enroll(&token.secret, green, 100).unwrap();
        }
        let blue = store.authorized_peers("blue").unwrap();
        let green = store.authorized_peers("green").unwrap();
        assert_eq!(blue.len(), 2);
        assert_eq!(green.len(), 2);
        for (a, b) in blue.iter().zip(green) {
            assert_eq!(a.allowed_prefixes, b.allowed_prefixes);
            assert_ne!(a.tunnel_public_key, b.tunnel_public_key);
        }
        assert!(
            store
                .set_endpoint("left", "192.0.2.1:10".parse().unwrap())
                .is_err()
        );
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

    #[test]
    fn final_v2_migration_quarantines_shared_keys_and_preserves_unambiguous_members() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA user_version=2;
          CREATE TABLE nodes(identity TEXT PRIMARY KEY,tunnel_key TEXT UNIQUE NOT NULL,active INTEGER,endpoint TEXT);
          CREATE TABLE node_prefixes(identity TEXT REFERENCES nodes(identity),network TEXT,prefix TEXT);").unwrap();
        for (id, key) in [("shared", KEY_A), ("single", KEY_B)] {
            conn.execute(
                "INSERT INTO nodes VALUES(?1,?2,1,'192.0.2.1:33')",
                params![id, key],
            )
            .unwrap();
        }
        conn.execute_batch("INSERT INTO node_prefixes VALUES('shared','blue','10.0.0.1/32'),('shared','green','10.0.0.1/32'),('single','blue','10.0.0.2/32');").unwrap();
        let store = IdentityStore::from_connection(conn).unwrap();
        let blue = store.authorized_peers("blue").unwrap();
        assert_eq!(blue.len(), 1);
        assert_eq!(blue[0].identity, "single");
        assert_eq!(blue[0].endpoint, Some("192.0.2.1:33".parse().unwrap()));
        assert!(store.authorized_peers("green").unwrap().is_empty());
        store
            .rotate_membership_key(Some("blue"), "shared", KEY_A, KEY_C)
            .unwrap();
        assert_eq!(store.authorized_peers("blue").unwrap().len(), 2);
        assert!(store.authorized_peers("green").unwrap().is_empty());
        assert!(
            store
                .rotate_membership_key(Some("green"), "shared", KEY_A, KEY_C)
                .is_err()
        );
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
        for suffix in ["-wal", "-shm"] {
            let mut sidecar_name = path.as_os_str().to_os_string();
            sidecar_name.push(suffix);
            let sidecar = std::path::PathBuf::from(sidecar_name);
            assert_eq!(
                std::fs::metadata(&sidecar).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        drop(store);
        let _ = std::fs::remove_file(&path);
        for suffix in ["-wal", "-shm"] {
            let mut sidecar_name = path.as_os_str().to_os_string();
            sidecar_name.push(suffix);
            let _ = std::fs::remove_file(std::path::PathBuf::from(sidecar_name));
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_database_without_chmodding_its_target() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let database = StorageTestDatabase::new("symlink-database");
        let victim = database.0.with_extension("victim");
        std::fs::write(&victim, b"leave this file alone").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
        symlink(&victim, &database.0).unwrap();

        assert!(secure_database_file(&database.0).is_err());
        assert!(open_identity_connection(&database.0).is_err());
        assert_eq!(
            std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o644
        );

        let _ = std::fs::remove_file(&database.0);
        let _ = std::fs::remove_file(victim);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_hard_linked_database_without_chmodding_its_target() {
        use std::os::unix::fs::PermissionsExt;

        let database = StorageTestDatabase::new("hardlink-database");
        let victim = database.0.with_extension("victim");
        std::fs::write(&victim, b"leave this file alone").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::hard_link(&victim, &database.0).unwrap();

        assert!(secure_database_file(&database.0).is_err());
        assert_eq!(
            std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o644
        );

        let _ = std::fs::remove_file(&database.0);
        let _ = std::fs::remove_file(victim);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_hard_linked_sidecar_before_chmodding_its_target() {
        use std::os::unix::fs::PermissionsExt;

        let base = std::env::temp_dir().join(format!(
            "vnet-identity-hardlink-{}-{}",
            std::process::id(),
            OsRng.next_u64()
        ));
        let database = base.with_extension("sqlite");
        let victim = base.with_extension("victim");
        std::fs::write(&victim, b"preserve permissions").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut sidecar_name = database.as_os_str().to_os_string();
        sidecar_name.push("-wal");
        let sidecar = std::path::PathBuf::from(sidecar_name);
        std::fs::hard_link(&victim, &sidecar).unwrap();

        assert!(IdentityStore::open(&database).is_err());
        assert_eq!(
            std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o644
        );

        let _ = std::fs::remove_file(&database);
        let _ = std::fs::remove_file(&sidecar);
        let _ = std::fs::remove_file(&victim);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_sidecar_without_chmodding_its_target() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let database = StorageTestDatabase::new("symlink-sidecar");
        let victim = database.0.with_extension("victim");
        std::fs::write(&victim, b"leave this file alone").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut sidecar_name = database.0.as_os_str().to_os_string();
        sidecar_name.push("-wal");
        let sidecar = std::path::PathBuf::from(sidecar_name);
        symlink(&victim, &sidecar).unwrap();

        assert!(secure_sidecars(&database.0).is_err());
        assert_eq!(
            std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o644
        );

        let _ = std::fs::remove_file(sidecar);
        let _ = std::fs::remove_file(victim);
    }
}

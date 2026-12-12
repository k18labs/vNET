use base64::{Engine as _, engine::general_purpose::STANDARD};
use ipnet::IpNet;
use std::{collections::BTreeSet, fmt, net::SocketAddr};
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConfigError {
    #[error("WireGuard keys must be canonical base64 encodings of exactly 32 bytes")]
    InvalidKey,
    #[error("WireGuard all-zero private key clears the interface identity")]
    ZeroPrivateKey,
    #[error("invalid Linux interface name")]
    InvalidInterface,
    #[error("invalid Linux network namespace name")]
    InvalidNamespace,
    #[error("node identity must not be empty")]
    InvalidNodeIdentity,
    #[error("peer {0} must own at least one authorized prefix")]
    EmptyAllowedPrefixes(NodeIdentity),
    #[error("prefix {prefix} is owned by both {first} and {second}")]
    PrefixConflict {
        prefix: IpNet,
        first: NodeIdentity,
        second: NodeIdentity,
    },
    #[error("duplicate tunnel public key")]
    DuplicatePublicKey,
    #[error("a node cannot configure its own public key as a remote peer")]
    SelfPeer,
    #[error("duplicate node identity")]
    DuplicateNodeIdentity,
    #[error("listen port must be non-zero")]
    InvalidListenPort,
    #[error("WireGuard MTU must be between 1280 and 65535 bytes")]
    InvalidMtu,
    #[error("local overlay addresses must be scoped, non-multicast host prefixes")]
    InvalidLocalAddress,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrivateKey(String);
impl PrivateKey {
    pub fn parse(value: impl Into<String>) -> Result<Self, ConfigError> {
        let value = validate_key(value.into())?;
        if value == "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" {
            return Err(ConfigError::ZeroPrivateKey);
        }
        Ok(Self(value))
    }
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
    pub fn public_key(&self) -> PublicKey {
        let secret_bytes: [u8; 32] = STANDARD
            .decode(&self.0)
            .expect("PrivateKey is validated at construction")
            .try_into()
            .expect("validated WireGuard key is 32 bytes");
        let secret = StaticSecret::from(secret_bytes);
        let public = X25519PublicKey::from(&secret);
        PublicKey(STANDARD.encode(public.as_bytes()))
    }
}
impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey([REDACTED])")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKey(String);
impl PublicKey {
    pub fn parse(value: impl Into<String>) -> Result<Self, ConfigError> {
        validate_key(value.into()).map(Self)
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
fn validate_key(value: String) -> Result<String, ConfigError> {
    let decoded = STANDARD
        .decode(&value)
        .map_err(|_| ConfigError::InvalidKey)?;
    if decoded.len() != 32 || STANDARD.encode(decoded) != value {
        return Err(ConfigError::InvalidKey);
    }
    Ok(value)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeIdentity(String);
impl NodeIdentity {
    pub fn new(value: impl Into<String>) -> Result<Self, ConfigError> {
        let value = value.into();
        if value.trim().is_empty() {
            Err(ConfigError::InvalidNodeIdentity)
        } else {
            Ok(Self(value))
        }
    }
}
impl fmt::Display for NodeIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(try_from = "String")]
pub struct InterfaceName(String);
impl TryFrom<String> for InterfaceName {
    type Error = ConfigError;
    fn try_from(name: String) -> Result<Self, ConfigError> {
        Self::new(name)
    }
}
impl InterfaceName {
    pub fn new(value: impl Into<String>) -> Result<Self, ConfigError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 15
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        {
            return Err(ConfigError::InvalidInterface);
        }
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NamespaceName(String);
impl NamespaceName {
    pub fn new(value: impl Into<String>) -> Result<Self, ConfigError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 63
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        {
            return Err(ConfigError::InvalidNamespace);
        }
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayContext {
    interface: InterfaceName,
    namespace: Option<NamespaceName>,
    socket_namespace: SocketNamespace,
    route_table: u32,
    owner: Option<NodeIdentity>,
}

/// Namespace that owns the WireGuard UDP socket used for underlay traffic.
///
/// Linux keeps this socket in the namespace where the WireGuard interface was
/// created, even when the interface is later moved into an isolated network
/// namespace. `Interface` preserves the original behavior; `Root` or `Named`
/// lets an operator keep underlay reachability outside the tenant namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SocketNamespace {
    Interface,
    Root,
    Named(NamespaceName),
}

impl OverlayContext {
    pub fn new(
        interface: InterfaceName,
        namespace: Option<NamespaceName>,
        route_table: u32,
    ) -> Self {
        Self {
            interface,
            namespace,
            socket_namespace: SocketNamespace::Interface,
            route_table,
            owner: None,
        }
    }
    pub fn with_socket_namespace(mut self, namespace: SocketNamespace) -> Self {
        self.socket_namespace = namespace;
        self
    }
    pub fn with_owner(mut self, owner: NodeIdentity) -> Self {
        self.owner = Some(owner);
        self
    }
    pub fn owner(&self) -> Option<&NodeIdentity> {
        self.owner.as_ref()
    }
    pub(crate) fn set_interface(&mut self, interface: InterfaceName) {
        self.interface = interface;
    }
    pub fn interface(&self) -> &InterfaceName {
        &self.interface
    }
    pub fn namespace(&self) -> Option<&str> {
        self.namespace.as_ref().map(NamespaceName::as_str)
    }
    pub fn route_table(&self) -> u32 {
        self.route_table
    }
    pub fn socket_namespace(&self) -> &SocketNamespace {
        &self.socket_namespace
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerConfig {
    pub(crate) identity: NodeIdentity,
    pub(crate) public_key: PublicKey,
    pub(crate) endpoint: Option<SocketAddr>,
    pub(crate) allowed_prefixes: BTreeSet<IpNet>,
    pub(crate) persistent_keepalive: Option<u16>,
}
impl PeerConfig {
    pub fn new(
        identity: NodeIdentity,
        public_key: PublicKey,
        endpoint: Option<SocketAddr>,
        allowed_prefixes: BTreeSet<IpNet>,
        persistent_keepalive: Option<u16>,
    ) -> Result<Self, ConfigError> {
        if allowed_prefixes.is_empty() {
            return Err(ConfigError::EmptyAllowedPrefixes(identity));
        }
        Ok(Self {
            identity,
            public_key,
            endpoint,
            allowed_prefixes: allowed_prefixes.iter().map(IpNet::trunc).collect(),
            persistent_keepalive,
        })
    }
    pub fn identity(&self) -> &NodeIdentity {
        &self.identity
    }
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }
    pub fn endpoint(&self) -> Option<SocketAddr> {
        self.endpoint
    }
    pub fn allowed_prefixes(&self) -> &BTreeSet<IpNet> {
        &self.allowed_prefixes
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayConfig {
    pub(crate) context: OverlayContext,
    pub(crate) private_key: PrivateKey,
    pub(crate) listen_port: Option<u16>,
    pub(crate) mtu: u32,
    pub(crate) local_addresses: BTreeSet<IpNet>,
    pub(crate) peers: Vec<PeerConfig>,
}
impl OverlayConfig {
    pub fn new(
        context: OverlayContext,
        private_key: PrivateKey,
        listen_port: Option<u16>,
        peers: Vec<PeerConfig>,
    ) -> Result<Self, ConfigError> {
        if listen_port == Some(0) {
            return Err(ConfigError::InvalidListenPort);
        }
        let local_public_key = private_key.public_key();
        let mut identities = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for peer in &peers {
            if peer.public_key == local_public_key {
                return Err(ConfigError::SelfPeer);
            }
            if !identities.insert(peer.identity.clone()) {
                return Err(ConfigError::DuplicateNodeIdentity);
            }
            if !keys.insert(peer.public_key.clone()) {
                return Err(ConfigError::DuplicatePublicKey);
            }
        }
        for (index, left) in peers.iter().enumerate() {
            for right in peers.iter().skip(index + 1) {
                for a in &left.allowed_prefixes {
                    for b in &right.allowed_prefixes {
                        if overlaps(a, b) {
                            return Err(ConfigError::PrefixConflict {
                                prefix: if a.prefix_len() >= b.prefix_len() {
                                    *a
                                } else {
                                    *b
                                },
                                first: left.identity.clone(),
                                second: right.identity.clone(),
                            });
                        }
                    }
                }
            }
        }
        Ok(Self {
            context,
            private_key,
            listen_port,
            mtu: 1420,
            local_addresses: BTreeSet::new(),
            peers,
        })
    }
    pub fn context(&self) -> &OverlayContext {
        &self.context
    }
    pub fn peers(&self) -> &[PeerConfig] {
        &self.peers
    }
    pub fn with_mtu(mut self, mtu: u32) -> Result<Self, ConfigError> {
        if !(1280..=65535).contains(&mtu) {
            return Err(ConfigError::InvalidMtu);
        }
        self.mtu = mtu;
        Ok(self)
    }
    pub fn with_local_addresses(mut self, addresses: BTreeSet<IpNet>) -> Result<Self, ConfigError> {
        if addresses.iter().any(|net| {
            net.prefix_len() == 0 || net.addr().is_unspecified() || net.addr().is_multicast()
        }) {
            return Err(ConfigError::InvalidLocalAddress);
        }
        self.local_addresses = addresses;
        Ok(self)
    }
    pub fn local_addresses(&self) -> &BTreeSet<IpNet> {
        &self.local_addresses
    }
}
fn overlaps(a: &IpNet, b: &IpNet) -> bool {
    match (a, b) {
        (IpNet::V4(a), IpNet::V4(b)) => a.contains(&b.network()) || b.contains(&a.network()),
        (IpNet::V6(a), IpNet::V6(b)) => a.contains(&b.network()) || b.contains(&a.network()),
        _ => false,
    }
}

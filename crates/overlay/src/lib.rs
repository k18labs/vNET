//! WireGuard overlay configuration and reconciliation.
//!
//! [`NodeIdentity`] is control-plane membership identity; [`PublicKey`] is a
//! replaceable tunnel credential. A WireGuard key does not prove enrollment.
//! The control plane must authenticate nodes and authorize prefixes before
//! constructing a config. Routes are derived only from authorized prefixes,
//! and this crate provides no plaintext fallback.

mod backend;
mod config;
mod reconcile;

pub use backend::{Backend, BackendState, LinuxBackend, ObservedRoute, PeerState, RouteState};
pub use config::{
    ConfigError, InterfaceName, NamespaceName, NodeIdentity, OverlayConfig, OverlayContext,
    PeerConfig, PrivateKey, PublicKey, SocketNamespace,
};
pub use reconcile::{ReconcileError, is_applied, reconcile, tunnel_healthy};

#[cfg(test)]
mod tests;

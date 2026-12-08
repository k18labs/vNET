use crate::{Backend, OverlayConfig, PeerState, RouteState};
use std::collections::BTreeSet;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ReconcileError<E: std::error::Error + 'static> {
    #[error("overlay backend failed: {0}")]
    Backend(#[source] E),
}

pub fn reconcile<B: Backend>(
    backend: &mut B,
    desired: &OverlayConfig,
) -> Result<(), ReconcileError<B::Error>> {
    let current = backend
        .inspect(&desired.context)
        .map_err(ReconcileError::Backend)?;
    let peers: BTreeSet<_> = desired
        .peers
        .iter()
        .map(|peer| PeerState {
            public_key: peer.public_key.clone(),
            endpoint: peer.endpoint,
            allowed_prefixes: peer.allowed_prefixes.clone(),
            persistent_keepalive: peer.persistent_keepalive,
        })
        .collect();
    let routes: BTreeSet<_> = peers
        .iter()
        .flat_map(|peer| {
            peer.allowed_prefixes.iter().map(|prefix| RouteState {
                prefix: *prefix,
                peer: peer.public_key.clone(),
            })
        })
        .collect();

    for route in current.routes.difference(&routes) {
        backend
            .remove_route(&desired.context, route)
            .map_err(ReconcileError::Backend)?;
    }
    for peer in current.peers.difference(&peers) {
        backend
            .remove_peer(&desired.context, &peer.public_key)
            .map_err(ReconcileError::Backend)?;
    }
    for address in current.local_addresses.difference(&desired.local_addresses) {
        backend
            .remove_address(&desired.context, *address)
            .map_err(ReconcileError::Backend)?;
    }
    if !current.interface_configured
        || current.local_public_key.as_ref() != Some(&desired.private_key.public_key())
        || current.listen_port != desired.listen_port
    {
        backend
            .configure_interface(&desired.context, &desired.private_key, desired.listen_port)
            .map_err(ReconcileError::Backend)?;
    }
    for address in desired.local_addresses.difference(&current.local_addresses) {
        backend
            .upsert_address(&desired.context, *address)
            .map_err(ReconcileError::Backend)?;
    }
    for peer in peers.difference(&current.peers) {
        backend
            .upsert_peer(&desired.context, peer)
            .map_err(ReconcileError::Backend)?;
    }
    for route in routes.difference(&current.routes) {
        backend
            .upsert_route(&desired.context, route)
            .map_err(ReconcileError::Backend)?;
    }
    Ok(())
}

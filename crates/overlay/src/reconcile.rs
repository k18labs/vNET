use crate::{Backend, OverlayConfig, PeerState, RouteState};
use ipnet::IpNet;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ReconcileError<E: std::error::Error + 'static> {
    #[error("overlay backend failed: {0}")]
    Backend(#[source] E),
    #[error("destination {0} already belongs to another route in the tenant table")]
    RouteConflict(IpNet),
    #[error("ambiguous IPv4 legacy route deletion for {0}")]
    AmbiguousLegacyRoute(IpNet),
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

    // Validate the entire plan before touching either the interface or its peers.
    let desired_prefixes: BTreeSet<_> = routes.iter().map(|route| route.prefix).collect();
    let connected: BTreeSet<_> = desired.local_addresses.iter().map(IpNet::trunc).collect();
    for prefix in &desired_prefixes {
        let overlaps = |other: &IpNet| prefix.contains(other) || other.contains(prefix);
        if desired
            .local_addresses
            .iter()
            .any(|address| prefix.contains(&address.addr()))
            || current.reserved_prefixes.iter().any(overlaps)
            || current
                .connected_prefixes
                .difference(&connected)
                .any(overlaps)
            || current.unicast_defaults.contains(prefix)
            || current
                .unclaimed_legacy_prefixes
                .iter()
                .any(|other| other.prefix_len() != 0 && other != prefix && overlaps(other))
        {
            return Err(ReconcileError::RouteConflict(*prefix));
        }
    }
    let stale: Vec<_> = current
        .routes
        .iter()
        .filter(|r| !desired_prefixes.contains(&r.prefix))
        .collect();
    if let Some(route) = stale
        .iter()
        .find(|r| r.needs_legacy_check() && current.ambiguous_legacy_prefixes.contains(&r.prefix))
    {
        return Err(ReconcileError::AmbiguousLegacyRoute(route.prefix));
    }
    for route in stale {
        backend
            .remove_route(&desired.context, route)
            .map_err(ReconcileError::Backend)?;
    }
    let desired_by_key: BTreeMap<_, _> = peers.iter().map(|p| (&p.public_key, p)).collect();
    for peer in current.peers.difference(&peers) {
        // WireGuard supports setting a new endpoint and disabling keepalive in place.
        // Clearing an endpoint is the one metadata change that requires recreating a peer.
        if desired_by_key
            .get(&peer.public_key)
            .is_some_and(|p| p.endpoint.is_some() || peer.endpoint.is_none())
        {
            continue;
        }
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
    let installed: BTreeSet<_> = current.routes.iter().map(|route| route.prefix).collect();
    for route in &routes {
        if installed.contains(&route.prefix)
            || current.unclaimed_legacy_prefixes.contains(&route.prefix)
        {
            continue;
        }
        backend
            .upsert_route(&desired.context, route)
            .map_err(ReconcileError::Backend)?;
    }
    Ok(())
}

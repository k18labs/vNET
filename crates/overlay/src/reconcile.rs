use crate::{Backend, BackendState, OverlayConfig, PeerState, RouteState};
use ipnet::IpNet;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ReconcileError<E: std::error::Error + 'static> {
    #[error("overlay backend failed: {0}")]
    Backend(#[source] E),
    #[error("destination {0} already belongs to another route in the tenant table")]
    RouteConflict(IpNet),
    #[error("ambiguous route deletion for {0}")]
    AmbiguousRoute(IpNet),
}

fn desired_peers(desired: &OverlayConfig) -> BTreeSet<PeerState> {
    desired
        .peers
        .iter()
        .map(|peer| PeerState {
            public_key: peer.public_key.clone(),
            endpoint: peer.endpoint,
            allowed_prefixes: peer.allowed_prefixes.clone(),
            persistent_keepalive: peer.persistent_keepalive,
        })
        .collect()
}

fn peers_are_applied(desired: &BTreeSet<PeerState>, observed: &BackendState) -> bool {
    observed.peers.len() == desired.len()
        && desired.iter().all(|wanted| {
            observed
                .peers
                .iter()
                .find(|actual| actual.public_key == wanted.public_key)
                .is_some_and(|actual| {
                    actual.allowed_prefixes == wanted.allowed_prefixes
                        && actual.persistent_keepalive == wanted.persistent_keepalive
                        && (actual.endpoint == wanted.endpoint
                            || observed
                                .latest_handshakes
                                .get(&wanted.public_key)
                                .is_some_and(Option::is_some))
                })
        })
}

/// Check the owned interface and authorized routing without changing the dataplane.
pub fn is_applied<B: Backend>(backend: &mut B, desired: &OverlayConfig) -> Result<bool, B::Error> {
    let mtu = effective_mtu(backend, desired)?;
    let current = backend.inspect(&desired.context)?;
    let peers = desired_peers(desired);
    let prefixes = peers
        .iter()
        .flat_map(|p| p.allowed_prefixes.iter().copied())
        .collect();
    let applied = current.interface_configured
        && current.local_public_key == Some(desired.private_key.public_key())
        && current.listen_port == desired.listen_port
        && current.mtu == Some(mtu)
        && current.local_addresses == desired.local_addresses
        && peers_are_applied(&peers, &current)
        && current
            .routes
            .iter()
            .map(|r| r.prefix)
            .collect::<BTreeSet<_>>()
            == prefixes
        && current.ambiguous_routes.is_empty()
        && check_destinations::<B::Error>(&current, desired, &prefixes).is_ok();
    Ok(applied)
}

/// Report whether every configured remote peer has handshaken recently.
/// Peers without an explicit endpoint are not actively probeable and are
/// excluded. A newly configured peer gets `handshake_grace` to establish its
/// first session; after that, missing or stale handshakes are unhealthy.
pub fn tunnel_healthy<B: Backend>(
    backend: &mut B,
    desired: &OverlayConfig,
    configured_for: Duration,
    now_unix_seconds: u64,
    handshake_timeout: Duration,
) -> Result<bool, B::Error> {
    let current = backend.inspect(&desired.context)?;
    for peer in desired.peers.iter().filter(|peer| peer.endpoint.is_some()) {
        let Some(handshake) = current.latest_handshakes.get(&peer.public_key) else {
            return Ok(false);
        };
        match handshake {
            Some(timestamp) if timestamp <= &now_unix_seconds => {
                if now_unix_seconds.saturating_sub(*timestamp) > handshake_timeout.as_secs() {
                    return Ok(false);
                }
            }
            Some(_) => return Ok(false),
            None if configured_for >= handshake_timeout => return Ok(false),
            None => {}
        }
    }
    Ok(true)
}

pub fn reconcile<B: Backend>(
    backend: &mut B,
    desired: &OverlayConfig,
) -> Result<(), ReconcileError<B::Error>> {
    let mtu = effective_mtu(backend, desired).map_err(ReconcileError::Backend)?;
    let current = backend
        .inspect(&desired.context)
        .map_err(ReconcileError::Backend)?;
    let peers = desired_peers(desired);
    let routes: BTreeSet<_> = peers
        .iter()
        .flat_map(|peer| {
            peer.allowed_prefixes.iter().map(|prefix| RouteState {
                prefix: *prefix,
                peer: peer.public_key.clone(),
            })
        })
        .collect();

    // Quarantine withdrawn credentials before route conflicts can veto additions.
    let desired_by_key: BTreeMap<_, _> = peers.iter().map(|p| (&p.public_key, p)).collect();
    // A withdrawal or endpoint reset destroys the kernel's AllowedIPs evidence.
    // Keep it across restarts, including a handoff to a different desired peer.
    let mut removed_prefixes = BTreeSet::new();
    for peer in &current.peers {
        if desired_by_key
            .get(&peer.public_key)
            .is_none_or(|replacement| peer.endpoint.is_some() && replacement.endpoint.is_none())
        {
            removed_prefixes.extend(peer.allowed_prefixes.iter().copied());
        }
    }
    let claims: BTreeSet<_> = current
        .routes
        .iter()
        .filter(|r| r.legacy() && removed_prefixes.contains(&r.prefix))
        .cloned()
        .collect();
    if !claims.is_empty() {
        backend
            .retain_legacy_routes(&desired.context, &claims)
            .map_err(ReconcileError::Backend)?;
    }
    for peer in &current.peers {
        if !desired_by_key.contains_key(&peer.public_key) {
            backend
                .remove_peer(&desired.context, &peer.public_key)
                .map_err(ReconcileError::Backend)?;
        }
    }
    let desired_prefixes: BTreeSet<_> = routes.iter().map(|route| route.prefix).collect();
    check_destinations(&current, desired, &desired_prefixes)?;
    let stale: Vec<_> = current
        .routes
        .iter()
        .filter(|r| !desired_prefixes.contains(&r.prefix))
        .collect();
    if let Some(route) = stale.iter().find(|r| current.ambiguous_routes.contains(*r)) {
        return Err(ReconcileError::AmbiguousRoute(route.prefix));
    }
    for route in stale {
        backend
            .remove_route(&desired.context, route)
            .map_err(ReconcileError::Backend)?;
    }
    for peer in current.peers.difference(&peers) {
        // WireGuard supports setting a new endpoint and disabling keepalive in place.
        // Clearing an endpoint is the one metadata change that requires recreating a peer.
        if desired_by_key
            .get(&peer.public_key)
            .is_none_or(|p| p.endpoint.is_some() || peer.endpoint.is_none())
        {
            continue;
        }
        backend
            .remove_peer(&desired.context, &peer.public_key)
            .map_err(ReconcileError::Backend)?;
    }
    let mut observed_addresses = current.local_addresses.clone();
    for address in current.local_addresses.difference(&desired.local_addresses) {
        if !observed_addresses.contains(address) {
            continue;
        }
        backend
            .remove_address(&desired.context, *address)
            .map_err(ReconcileError::Backend)?;
        observed_addresses = backend
            .inspect(&desired.context)
            .map_err(ReconcileError::Backend)?
            .local_addresses;
    }
    if !current.interface_configured
        || current.local_public_key.as_ref() != Some(&desired.private_key.public_key())
        || current.listen_port != desired.listen_port
        || current.mtu != Some(mtu)
    {
        backend
            .configure_interface(
                &desired.context,
                &desired.private_key,
                desired.listen_port,
                mtu,
            )
            .map_err(ReconcileError::Backend)?;
    }
    for address in desired.local_addresses.difference(&observed_addresses) {
        let fresh = backend
            .inspect(&desired.context)
            .map_err(ReconcileError::Backend)?;
        check_destinations(&fresh, desired, &desired_prefixes)?;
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
        let fresh = backend
            .inspect(&desired.context)
            .map_err(ReconcileError::Backend)?;
        check_destinations(&fresh, desired, &desired_prefixes)?;
        backend
            .upsert_route(&desired.context, route)
            .map_err(ReconcileError::Backend)?;
    }
    Ok(())
}

fn effective_mtu<B: Backend>(backend: &mut B, desired: &OverlayConfig) -> Result<u32, B::Error> {
    let mut mtu = desired.mtu;
    for endpoint in desired.peers.iter().filter_map(|peer| peer.endpoint) {
        let Some(path_mtu) = backend.underlay_mtu(&desired.context, endpoint)? else {
            continue;
        };
        let overhead = if endpoint.is_ipv4() { 60 } else { 80 };
        // WireGuard pads encrypted packets to a 16-byte boundary. Leave the
        // outer packet within the discovered path MTU after that padding.
        let path_tunnel_mtu = path_mtu.saturating_sub(overhead) / 16 * 16;
        if path_tunnel_mtu >= 1280 {
            mtu = mtu.min(path_tunnel_mtu);
        }
    }
    Ok(mtu)
}

fn check_destinations<E: std::error::Error + 'static>(
    current: &BackendState,
    desired: &OverlayConfig,
    desired_prefixes: &BTreeSet<IpNet>,
) -> Result<(), ReconcileError<E>> {
    let connected: BTreeSet<_> = desired.local_addresses.iter().map(IpNet::trunc).collect();
    for address in &desired.local_addresses {
        let subnet = address.trunc();
        if current
            .reserved_prefixes
            .iter()
            .chain(&current.address_reservations)
            .chain(
                current
                    .unclaimed_legacy_prefixes
                    .iter()
                    .filter(|p| p.prefix_len() != 0),
            )
            .any(|p| subnet.contains(p) || p.contains(&subnet))
        {
            return Err(ReconcileError::RouteConflict(*address));
        }
    }
    for prefix in desired_prefixes {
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
    Ok(())
}

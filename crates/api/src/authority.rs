//! Build and publish node-scoped immutable authority snapshots.

use ipnet::IpNet;
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
    net::IpAddr,
};
use vnet_controller::{Store, StoreError};
use vnet_core::{Endpoint, NetworkConfig};
use vnet_identity::{AuthorizedPeer, IdentityError, IdentityStore};

#[derive(Debug)]
pub enum AuthorityError {
    Store(StoreError),
    Identity(IdentityError),
    Serialization(String),
    MissingGeneration { node: String, network: String },
}

impl fmt::Display for AuthorityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => write!(f, "authority storage failed: {error}"),
            Self::Identity(error) => write!(f, "authority identity lookup failed: {error}"),
            Self::Serialization(error) => {
                write!(f, "authority snapshot serialization failed: {error}")
            }
            Self::MissingGeneration { node, network } => {
                write!(f, "authority generation is missing for {node}/{network}")
            }
        }
    }
}

impl Error for AuthorityError {}

impl From<StoreError> for AuthorityError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<IdentityError> for AuthorityError {
    fn from(error: IdentityError) -> Self {
        Self::Identity(error)
    }
}

/// Mark every known assignment and current active member dirty before changing
/// policy or membership in its source store. Calling this again after a new member
/// becomes active creates its dirty row before publication.
pub fn mark_network_dirty(
    store: &Store,
    identity: &IdentityStore,
    network: &str,
) -> Result<BTreeMap<String, i64>, AuthorityError> {
    if store.authority_controller()?.is_none() {
        return Ok(BTreeMap::new());
    }

    let assignments = store.authority_assignments(Some(network))?;
    let active_peers = identity.authorized_peers(network)?;
    let mut nodes: BTreeSet<String> = assignments.into_iter().map(|row| row.node).collect();
    nodes.extend(active_peers.into_iter().map(|peer| peer.identity));
    let mut generations = BTreeMap::new();
    for node in nodes {
        let generation = store.begin_authority_publication(&node, network)?;
        generations.insert(node, generation);
    }
    Ok(generations)
}

/// Recompute the complete authority payload for each previously assigned or
/// currently active node in a network. A clean assignment whose content changed
/// is rejected by `publish_authority`, which requires callers to dirty it first.
pub fn publish_network(
    store: &Store,
    identity: &IdentityStore,
    network: &str,
    generations: &BTreeMap<String, i64>,
) -> Result<(), AuthorityError> {
    if store.authority_controller()?.is_none() {
        return Ok(());
    }

    let assignments = store.authority_assignments(Some(network))?;
    let active_peers = identity.authorized_peers(network)?;
    let policy_endpoints = store.endpoints(Some(network))?;
    let current_config = store
        .networks()?
        .into_iter()
        .find(|(name, _, _)| name == network)
        .map(|(_, _, config)| config);

    let mut peer_by_node = active_peers
        .iter()
        .cloned()
        .map(|peer| (peer.identity.clone(), peer))
        .collect::<std::collections::BTreeMap<_, _>>();
    let mut nodes: BTreeSet<String> = assignments.into_iter().map(|row| row.node).collect();
    nodes.extend(peer_by_node.keys().cloned());

    for node in nodes {
        let generation = ensure_authority_assignment(store, &node, network, generations)?;
        let endpoints = store.assigned_endpoints(&node, network)?;
        let mut retire_on_node = store.retired_agent_endpoints(&node, network)?;
        let present = current_config.as_ref().zip(peer_by_node.remove(&node));
        if present.is_none() {
            retire_on_node.extend(endpoints.iter().cloned());
        }
        retire_on_node.sort_by(|a, b| a.id.cmp(&b.id));
        retire_on_node.dedup_by(|a, b| a.id == b.id);
        let payload = match present {
            Some((config, local_peer)) => present_payload(
                config,
                &endpoints,
                &policy_endpoints,
                &retire_on_node,
                &local_peer,
                &active_peers,
                &direct_peers_for_network(store, identity, network, config)?,
            )?,
            None => withdrawn_payload(&retire_on_node)?,
        };
        store.publish_authority(&node, network, generation, &payload)?;
    }
    Ok(())
}

fn ensure_authority_assignment(
    store: &Store,
    node: &str,
    network: &str,
    generations: &BTreeMap<String, i64>,
) -> Result<i64, AuthorityError> {
    if store.authority_assignment(node, network)?.is_some() {
        return generations
            .get(node)
            .copied()
            .ok_or_else(|| AuthorityError::MissingGeneration {
                node: node.into(),
                network: network.into(),
            });
    }
    Ok(store.begin_authority_publication(node, network)?)
}

/// Recover every desired network and every network that has a prior assignment.
/// Dirty rows are recomputed from current sources. A clean row that no longer
/// matches those sources causes `publish_network` to fail closed.
pub fn recover_all(store: &Store, identity: &IdentityStore) -> Result<(), AuthorityError> {
    if store.authority_controller()?.is_none() {
        return Ok(());
    }
    let mut networks: BTreeSet<String> = store.desired_network_names()?.into_iter().collect();
    let assignments = store.authority_assignments(None)?;
    networks.extend(
        assignments
            .iter()
            .map(|assignment| assignment.network.clone()),
    );
    for network in networks {
        let generations = assignments
            .iter()
            .filter(|assignment| assignment.network == network)
            .map(|assignment| (assignment.node.clone(), assignment.generation))
            .collect();
        publish_network(store, identity, &network, &generations)?;
    }
    Ok(())
}

fn present_payload(
    config: &NetworkConfig,
    endpoints: &[Endpoint],
    policy_endpoints: &[Endpoint],
    removed_endpoints: &[Endpoint],
    local_peer: &AuthorizedPeer,
    all_peers: &[AuthorizedPeer],
    direct_peers: &[serde_json::Value],
) -> Result<serde_json::Value, AuthorityError> {
    let network_config = serde_json::to_value(config)
        .map_err(|error| AuthorityError::Serialization(error.to_string()))?;
    let endpoints = serde_json::to_value(endpoints)
        .map_err(|error| AuthorityError::Serialization(error.to_string()))?;
    let policy_endpoints = serde_json::to_value(policy_endpoints)
        .map_err(|error| AuthorityError::Serialization(error.to_string()))?;
    let removed_endpoints = serde_json::to_value(removed_endpoints)
        .map_err(|error| AuthorityError::Serialization(error.to_string()))?;
    let local_node = serde_json::json!({
        "identity": local_peer.identity,
        "tunnelPublicKey": local_peer.tunnel_public_key,
        "endpoint": local_peer.endpoint,
        "allowedPrefixes": local_peer.allowed_prefixes,
    });
    let peers = all_peers
        .iter()
        .filter(|peer| peer.identity != local_peer.identity)
        .map(|peer| {
            serde_json::json!({
                "identity": peer.identity,
                "tunnelPublicKey": peer.tunnel_public_key,
                "endpoint": peer.endpoint,
                "allowedPrefixes": peer.allowed_prefixes,
            })
        })
        .collect::<Vec<_>>();
    Ok(serde_json::json!({
        "schemaVersion": 1,
        "state": "present",
        "networkConfig": network_config,
        "endpoints": endpoints,
        "policyEndpoints": policy_endpoints,
        "removedEndpoints": removed_endpoints,
        "localNode": local_node,
        "peers": peers,
        "directPeers": direct_peers,
    }))
}

fn direct_peers_for_network(
    store: &Store,
    identity: &IdentityStore,
    network: &str,
    local_config: &NetworkConfig,
) -> Result<Vec<serde_json::Value>, AuthorityError> {
    let configs = store
        .networks()?
        .into_iter()
        .map(|(name, _, config)| (name, config))
        .collect::<BTreeMap<_, _>>();
    let mut direct = Vec::new();
    for peering in store
        .network_peerings(network)?
        .into_iter()
        .filter(|p| p.active)
    {
        let Some(peer_config) = configs.get(&peering.peer) else {
            continue;
        };
        let mut nodes = Vec::new();
        for peer in identity.authorized_peers(&peering.peer)? {
            let mut prefixes = peer
                .allowed_prefixes
                .iter()
                .flat_map(|allowed| {
                    peer_config.subnets.iter().filter_map(move |subnet| {
                        if allowed.contains(&subnet.cidr.network())
                            && allowed.contains(&subnet.cidr.broadcast())
                        {
                            Some(subnet.cidr)
                        } else if subnet.cidr.contains(&allowed.network())
                            && subnet.cidr.contains(&allowed.broadcast())
                        {
                            Some(*allowed)
                        } else {
                            None
                        }
                    })
                })
                .collect::<BTreeSet<_>>();
            for endpoint in store.assigned_endpoints(&peer.identity, &peering.peer)? {
                let Some(subnet) = peer_config
                    .subnets
                    .iter()
                    .find(|subnet| subnet.name == endpoint.subnet)
                else {
                    continue;
                };
                if !subnet.cidr.contains(&endpoint.address) {
                    continue;
                }
                let prefix_len = match endpoint.address {
                    IpAddr::V4(_) => 32,
                    IpAddr::V6(_) => 128,
                };
                if let Ok(prefix) = IpNet::new(endpoint.address, prefix_len) {
                    prefixes.insert(prefix);
                }
            }
            if prefixes.is_empty() {
                continue;
            }
            nodes.push(serde_json::json!({
                "identity": peer.identity,
                "tunnelPublicKey": peer.tunnel_public_key,
                "endpoint": peer.endpoint,
                "allowedPrefixes": prefixes,
            }));
        }
        let policies = peer_config
            .peering_policies
            .iter()
            .filter(|policy| {
                (policy.source_network == network && policy.destination_network == peering.peer)
                    || (policy.destination_network == network
                        && policy.source_network == peering.peer)
            })
            .collect::<Vec<_>>();
        let endpoints = store
            .endpoints(Some(&peering.peer))?
            .into_iter()
            .map(|endpoint| {
                serde_json::json!({
                    "id": endpoint.id,
                    "subnet": endpoint.subnet,
                    "address": endpoint.address,
                })
            })
            .collect::<Vec<_>>();
        direct.push(serde_json::json!({
            "network": peering.peer,
            "cidr": peer_config.network.cidr,
            "subnets": peer_config.subnets,
            "policies": policies,
            "endpoints": endpoints,
            "nodes": nodes,
        }));
    }
    // Keep an explicit local config argument so callers cannot accidentally publish
    // peer data for a network other than the one represented by this snapshot.
    if local_config.network.name != network {
        return Err(AuthorityError::Serialization(
            "direct peer snapshot network does not match local configuration".into(),
        ));
    }
    Ok(direct)
}

fn withdrawn_payload(endpoints: &[Endpoint]) -> Result<serde_json::Value, AuthorityError> {
    let endpoints = serde_json::to_value(endpoints)
        .map_err(|error| AuthorityError::Serialization(error.to_string()))?;
    Ok(serde_json::json!({"schemaVersion":1,"state":"withdrawn","endpoints":endpoints}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipnet::IpNet;
    use std::{
        os::unix::process::ExitStatusExt,
        process::{Command, Stdio},
        str::FromStr,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    const KEY_A: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
    const KEY_B: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    const KEY_C: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
    const KEY_D: &str = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=";
    const KEY_E: &str = "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=";

    fn config() -> NetworkConfig {
        NetworkConfig {
            network: vnet_core::NetworkSpec {
                name: "blue".into(),
                cidr: IpNet::from_str("10.0.0.0/16").unwrap(),
                default_policy: "deny".into(),
                encryption: "wireguard".into(),
            },
            subnets: vec![vnet_core::SubnetSpec {
                name: "workloads".into(),
                cidr: IpNet::from_str("10.0.1.0/24").unwrap(),
            }],
            policies: vec![],
            peering_policies: vec![],
            dns: None,
            gateway: None,
        }
    }

    fn add_member(identity: &IdentityStore, node: &str, key: &str, prefix: &str) {
        add_member_in(identity, "blue", node, key, prefix);
    }

    fn add_member_in(identity: &IdentityStore, network: &str, node: &str, key: &str, prefix: &str) {
        let enrollment = identity
            .issue_enrollment(network, node, &[prefix.parse().unwrap()], 200)
            .unwrap();
        identity.enroll(&enrollment.secret, key, 100).unwrap();
    }

    fn stores() -> (Store, IdentityStore) {
        let store = Store::in_memory().unwrap();
        store.set_authority_controller("controller-a").unwrap();
        store.apply(&config()).unwrap();
        let identity = IdentityStore::in_memory().unwrap();
        add_member(&identity, "node-a", KEY_A, "10.1.0.0/24");
        add_member(&identity, "node-b", KEY_B, "10.2.0.0/24");
        (store, identity)
    }

    #[test]
    fn publishes_present_snapshots_for_all_active_members_with_local_scope() {
        let (store, identity) = stores();
        let endpoint = store.create_endpoint("blue", "workloads", "api").unwrap();
        let endpoint_on_other_node = store
            .create_endpoint("blue", "workloads", "database")
            .unwrap();
        store
            .set_agent_endpoints("node-a", "blue", std::slice::from_ref(&endpoint.id))
            .unwrap();
        store
            .set_agent_endpoints(
                "node-b",
                "blue",
                std::slice::from_ref(&endpoint_on_other_node.id),
            )
            .unwrap();
        let generations = ["node-a", "node-b"]
            .into_iter()
            .map(|node| {
                (
                    node.to_owned(),
                    store
                        .authority_assignment(node, "blue")
                        .unwrap()
                        .unwrap()
                        .generation,
                )
            })
            .collect::<BTreeMap<_, _>>();

        publish_network(&store, &identity, "blue", &generations).unwrap();

        let a = store.current_authority("node-a", "blue").unwrap().unwrap();
        let payload: serde_json::Value = serde_json::from_str(&a.payload).unwrap();
        assert_eq!(payload["schemaVersion"], 1);
        assert_eq!(payload["state"], "present");
        assert_eq!(payload["localNode"]["identity"], "node-a");
        assert_eq!(payload["endpoints"][0]["id"], endpoint.id);
        assert_eq!(payload["policyEndpoints"].as_array().unwrap().len(), 2);
        assert!(
            payload["policyEndpoints"]
                .as_array()
                .unwrap()
                .iter()
                .any(|endpoint| endpoint["id"] == endpoint_on_other_node.id)
        );
        assert_eq!(payload["peers"][0]["identity"], "node-b");
        assert!(payload["removedEndpoints"].as_array().unwrap().is_empty());

        let b = store.current_authority("node-b", "blue").unwrap().unwrap();
        let payload: serde_json::Value = serde_json::from_str(&b.payload).unwrap();
        assert_eq!(payload["localNode"]["identity"], "node-b");
        assert_eq!(payload["endpoints"][0]["id"], endpoint_on_other_node.id);
        assert_eq!(payload["policyEndpoints"].as_array().unwrap().len(), 2);
        assert_eq!(payload["peers"][0]["identity"], "node-a");
    }

    #[test]
    fn direct_peer_snapshot_is_bilateral_and_never_transitive() {
        let (store, identity) = stores();
        let green = NetworkConfig {
            network: vnet_core::NetworkSpec {
                name: "green".into(),
                cidr: "10.2.0.0/16".parse().unwrap(),
                default_policy: "deny".into(),
                encryption: "wireguard".into(),
            },
            subnets: vec![
                vnet_core::SubnetSpec {
                    name: "database".into(),
                    cidr: "10.2.1.0/24".parse().unwrap(),
                },
                vnet_core::SubnetSpec {
                    name: "analytics".into(),
                    cidr: "10.2.2.0/24".parse().unwrap(),
                },
            ],
            policies: vec![],
            peering_policies: vec![],
            dns: None,
            gateway: None,
        };
        store.apply(&green).unwrap();
        let green_endpoint = store
            .create_endpoint("green", "database", "db-private-name")
            .unwrap();
        let green_other_endpoint = store
            .create_endpoint("green", "analytics", "metrics-private-name")
            .unwrap();
        let red = NetworkConfig {
            network: vnet_core::NetworkSpec {
                name: "red".into(),
                cidr: "10.3.0.0/16".parse().unwrap(),
                default_policy: "deny".into(),
                encryption: "wireguard".into(),
            },
            subnets: vec![vnet_core::SubnetSpec {
                name: "metrics".into(),
                cidr: "10.3.1.0/24".parse().unwrap(),
            }],
            policies: vec![],
            peering_policies: vec![],
            dns: None,
            gateway: None,
        };
        store.apply(&red).unwrap();
        add_member_in(&identity, "green", "green-node", KEY_C, "10.2.1.200/32");
        add_member_in(&identity, "green", "green-other", KEY_E, "10.2.2.200/32");
        add_member_in(&identity, "red", "red-node", KEY_D, "10.3.1.0/24");
        store
            .set_agent_endpoints(
                "green-node",
                "green",
                std::slice::from_ref(&green_endpoint.id),
            )
            .unwrap();
        store
            .set_agent_endpoints(
                "green-other",
                "green",
                std::slice::from_ref(&green_other_endpoint.id),
            )
            .unwrap();
        store.approve_network_peering("green", "red").unwrap();
        store.approve_network_peering("red", "green").unwrap();
        store.approve_network_peering("blue", "green").unwrap();

        let generations = mark_network_dirty(&store, &identity, "blue").unwrap();
        publish_network(&store, &identity, "blue", &generations).unwrap();
        let pending: serde_json::Value = serde_json::from_str(
            &store
                .current_authority("node-a", "blue")
                .unwrap()
                .unwrap()
                .payload,
        )
        .unwrap();
        assert_eq!(pending["directPeers"], serde_json::json!([]));

        store.approve_network_peering("green", "blue").unwrap();
        let generations = mark_network_dirty(&store, &identity, "blue").unwrap();
        publish_network(&store, &identity, "blue", &generations).unwrap();
        let active: serde_json::Value = serde_json::from_str(
            &store
                .current_authority("node-a", "blue")
                .unwrap()
                .unwrap()
                .payload,
        )
        .unwrap();
        assert_eq!(active["directPeers"][0]["network"], "green");
        assert_eq!(
            active["directPeers"][0]["endpoints"][0],
            serde_json::json!({
                "id": green_endpoint.id,
                "subnet": "database",
                "address": green_endpoint.address,
            })
        );
        assert!(
            active["directPeers"][0]["endpoints"][0]
                .get("name")
                .is_none()
        );
        assert!(
            active["directPeers"][0]["endpoints"][0]
                .get("mac")
                .is_none()
        );
        assert!(
            active["directPeers"][0]["endpoints"][0]
                .get("domainUuid")
                .is_none()
        );
        assert_eq!(
            active["directPeers"][0]["nodes"][0]["identity"],
            "green-node"
        );
        let green_node_prefixes = active["directPeers"][0]["nodes"][0]["allowedPrefixes"]
            .as_array()
            .unwrap();
        assert!(green_node_prefixes.contains(&serde_json::json!("10.2.1.200/32")));
        assert!(
            green_node_prefixes
                .contains(&serde_json::json!(format!("{}/32", green_endpoint.address)))
        );
        let green_other_prefixes = active["directPeers"][0]["nodes"][1]["allowedPrefixes"]
            .as_array()
            .unwrap();
        assert!(green_other_prefixes.contains(&serde_json::json!("10.2.2.200/32")));
        assert!(green_other_prefixes.contains(&serde_json::json!(format!(
            "{}/32",
            green_other_endpoint.address
        ))));
        assert!(
            !green_other_prefixes
                .contains(&serde_json::json!(format!("{}/32", green_endpoint.address)))
        );
        assert_eq!(active["directPeers"].as_array().unwrap().len(), 1);
        assert_eq!(
            active["directPeers"][0]["nodes"].as_array().unwrap().len(),
            2
        );
        assert_eq!(
            crate::peered_networks(&store, &["blue".into()]).unwrap(),
            vec!["blue", "green"]
        );

        store.revoke_network_peering("blue", "green").unwrap();
        let generations = mark_network_dirty(&store, &identity, "blue").unwrap();
        publish_network(&store, &identity, "blue", &generations).unwrap();
        let revoked: serde_json::Value = serde_json::from_str(
            &store
                .current_authority("node-a", "blue")
                .unwrap()
                .unwrap()
                .payload,
        )
        .unwrap();
        assert_eq!(revoked["directPeers"], serde_json::json!([]));
    }

    #[test]
    fn dirty_marking_includes_prior_assignments_and_active_members() {
        let (store, identity) = stores();
        let generation = store
            .begin_authority_publication("old-node", "blue")
            .unwrap();
        store
            .publish_authority(
                "old-node",
                "blue",
                generation,
                &withdrawn_payload(&[]).unwrap(),
            )
            .unwrap();

        let generations = mark_network_dirty(&store, &identity, "blue").unwrap();

        for node in ["old-node", "node-a", "node-b"] {
            assert!(
                store
                    .authority_assignment(node, "blue")
                    .unwrap()
                    .unwrap()
                    .dirty
            );
        }
        assert_eq!(generations.len(), 3);
    }

    #[test]
    fn endpoint_deletion_publishes_cleanup_tombstones_to_every_member() {
        let (store, identity) = stores();
        let endpoint = store.create_endpoint("blue", "workloads", "api").unwrap();
        store
            .set_agent_endpoints("node-a", "blue", std::slice::from_ref(&endpoint.id))
            .unwrap();
        let generations = mark_network_dirty(&store, &identity, "blue").unwrap();
        publish_network(&store, &identity, "blue", &generations).unwrap();

        store.remove_endpoint("blue", "api").unwrap();
        store
            .acknowledge_present("blue", store.get_network("blue").unwrap().0)
            .unwrap();
        let generations = store
            .authority_assignments(Some("blue"))
            .unwrap()
            .into_iter()
            .map(|assignment| (assignment.node, assignment.generation))
            .collect();
        publish_network(&store, &identity, "blue", &generations).unwrap();

        for node in ["node-a", "node-b"] {
            let snapshot = store.current_authority(node, "blue").unwrap().unwrap();
            let payload: serde_json::Value = serde_json::from_str(&snapshot.payload).unwrap();
            assert_eq!(payload["removedEndpoints"][0]["id"], endpoint.id);
        }
    }

    #[test]
    fn unassignment_recovery_retains_cleanup_until_acknowledged_or_reassigned() {
        let path =
            std::env::temp_dir().join(format!("vnet-retirement-{}.sqlite", std::process::id()));
        let store = Store::open(&path).unwrap();
        store.set_authority_controller("controller-a").unwrap();
        store.apply(&config()).unwrap();
        let identity = IdentityStore::in_memory().unwrap();
        add_member(&identity, "node-a", KEY_A, "10.0.1.0/24");
        add_member(&identity, "node-b", KEY_B, "10.0.2.0/24");
        let a = store.create_endpoint("blue", "workloads", "a").unwrap();
        let b = store.create_endpoint("blue", "workloads", "b").unwrap();
        store
            .set_agent_endpoints("node-a", "blue", &[a.id.clone(), b.id.clone()])
            .unwrap();
        recover_all(&store, &identity).unwrap();
        store
            .set_agent_endpoints("node-a", "blue", std::slice::from_ref(&b.id))
            .unwrap();
        drop(store); // The assignment committed before publication.
        let store = Store::open(&path).unwrap();
        recover_all(&store, &identity).unwrap();
        let payload = |node: &str| {
            let snap = store.current_authority(node, "blue").unwrap().unwrap();
            serde_json::from_str::<serde_json::Value>(&snap.payload).unwrap()
        };
        assert_eq!(payload("node-a")["removedEndpoints"][0]["id"], a.id);
        assert_eq!(payload("node-a")["endpoints"][0]["id"], b.id);
        assert_eq!(payload("node-b")["removedEndpoints"], serde_json::json!([]));
        recover_all(&store, &identity).unwrap();
        store.set_agent_endpoints("node-a", "blue", &[]).unwrap();
        recover_all(&store, &identity).unwrap();
        assert_eq!(
            payload("node-a")["removedEndpoints"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        store
            .set_agent_endpoints("node-a", "blue", std::slice::from_ref(&a.id))
            .unwrap();
        recover_all(&store, &identity).unwrap();
        assert_eq!(
            payload("node-a")["removedEndpoints"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(payload("node-a")["removedEndpoints"][0]["id"], b.id);
        let grant = store
            .issue_lease("node-a", "blue", "acknowledge", 30, 100)
            .unwrap();
        let rev = grant.snapshot.revision;
        store
            .record_agent_status(
                &vnet_controller::AgentStatusReport {
                    controller: "controller-a".into(),
                    node: "node-a".into(),
                    network: "blue".into(),
                    grant_id: grant.grant_id,
                    report_sequence: 1,
                    observed_revision: rev,
                    applied_revision: Some(rev),
                    status: "applied".into(),
                    received_at: 101,
                },
                101,
            )
            .unwrap();
        recover_all(&store, &identity).unwrap();
        store.set_agent_endpoints("node-a", "blue", &[]).unwrap();
        recover_all(&store, &identity).unwrap();
        assert_eq!(
            payload("node-a")["removedEndpoints"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(payload("node-a")["removedEndpoints"][0]["id"], a.id);
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn revocation_recovers_after_both_persistent_stores_reopen() {
        if std::env::var_os("VNET_AUTHORITY_CRASH_CHILD").is_some() {
            let controller_path = std::env::var_os("VNET_AUTHORITY_CONTROLLER_DB").unwrap();
            let identity_path = std::env::var_os("VNET_AUTHORITY_IDENTITY_DB").unwrap();
            let store = Store::open(controller_path).unwrap();
            let identity = IdentityStore::open(identity_path).unwrap();
            mark_network_dirty(&store, &identity, "blue").unwrap();
            identity.revoke("node-a").unwrap();
            let marker = std::env::var_os("VNET_AUTHORITY_CRASH_READY").unwrap();
            std::fs::write(marker, b"committed").unwrap();
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        }

        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir();
        let controller_path = root.join(format!(
            "vnet-authority-restart-controller-{}-{suffix}.sqlite",
            std::process::id()
        ));
        let identity_path = root.join(format!(
            "vnet-authority-restart-identity-{}-{suffix}.sqlite",
            std::process::id()
        ));

        let store = Store::open(&controller_path).unwrap();
        store.set_authority_controller("controller-a").unwrap();
        store.apply(&config()).unwrap();
        let identity = IdentityStore::open(&identity_path).unwrap();
        add_member(&identity, "node-a", KEY_A, "10.1.0.0/24");
        add_member(&identity, "node-b", KEY_B, "10.2.0.0/24");
        let endpoint = store.create_endpoint("blue", "workloads", "api").unwrap();
        store
            .set_agent_endpoints("node-a", "blue", std::slice::from_ref(&endpoint.id))
            .unwrap();
        recover_all(&store, &identity).unwrap();

        drop(identity);
        drop(store);

        let marker_path = root.join(format!(
            "vnet-authority-restart-ready-{}-{suffix}",
            std::process::id()
        ));
        let mut crash = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "authority::tests::revocation_recovers_after_both_persistent_stores_reopen",
            ])
            .env("VNET_AUTHORITY_CRASH_CHILD", "1")
            .env("VNET_AUTHORITY_CONTROLLER_DB", &controller_path)
            .env("VNET_AUTHORITY_IDENTITY_DB", &identity_path)
            .env("VNET_AUTHORITY_CRASH_READY", &marker_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut ready = false;
        for _ in 0..500 {
            if marker_path.exists() {
                ready = true;
                break;
            }
            if let Some(status) = crash.try_wait().unwrap() {
                panic!("crash-window child exited before its mutation marker: {status}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(ready, "crash-window child did not commit in time");
        crash.kill().unwrap();
        let killed = crash.wait().unwrap();
        assert_eq!(killed.signal(), Some(libc::SIGKILL));
        std::fs::remove_file(marker_path).unwrap();

        let store = Store::open(&controller_path).unwrap();
        let identity = IdentityStore::open(&identity_path).unwrap();
        recover_all(&store, &identity).unwrap();

        let retired = store.current_authority("node-a", "blue").unwrap().unwrap();
        let retired_payload: serde_json::Value = serde_json::from_str(&retired.payload).unwrap();
        assert_eq!(retired_payload["state"], "withdrawn");
        assert_eq!(retired_payload["endpoints"][0]["id"], endpoint.id);

        let remaining = store.current_authority("node-b", "blue").unwrap().unwrap();
        let remaining_payload: serde_json::Value =
            serde_json::from_str(&remaining.payload).unwrap();
        assert!(remaining_payload["peers"].as_array().unwrap().is_empty());

        let recovered_revisions = (retired.revision, remaining.revision);
        recover_all(&store, &identity).unwrap();
        assert_eq!(
            store
                .current_authority("node-a", "blue")
                .unwrap()
                .unwrap()
                .revision,
            recovered_revisions.0
        );
        assert_eq!(
            store
                .current_authority("node-b", "blue")
                .unwrap()
                .unwrap()
                .revision,
            recovered_revisions.1
        );

        drop(identity);
        drop(store);
        std::fs::remove_file(controller_path).unwrap();
        std::fs::remove_file(identity_path).unwrap();
    }

    #[test]
    fn recovery_publishes_withdrawal_and_rejects_unmarked_source_drift() {
        let (store, identity) = stores();
        publish_network(&store, &identity, "blue", &BTreeMap::new()).unwrap();
        let before = store.current_authority("node-b", "blue").unwrap().unwrap();

        mark_network_dirty(&store, &identity, "blue").unwrap();
        identity.revoke("node-b").unwrap();
        recover_all(&store, &identity).unwrap();
        let withdrawn = store.current_authority("node-b", "blue").unwrap().unwrap();
        let payload: serde_json::Value = serde_json::from_str(&withdrawn.payload).unwrap();
        assert!(withdrawn.revision > before.revision);
        assert_eq!(payload, withdrawn_payload(&[]).unwrap());

        // A source update without the dirty bracket cannot silently replace a clean view.
        identity
            .set_membership_endpoint(Some("blue"), "node-a", "127.0.0.1:51820".parse().unwrap())
            .unwrap();
        assert!(recover_all(&store, &identity).is_err());
        assert!(
            !store
                .authority_assignment("node-a", "blue")
                .unwrap()
                .unwrap()
                .dirty
        );
    }

    #[test]
    fn disabled_remote_authority_is_a_no_op() {
        let store = Store::in_memory().unwrap();
        let identity = IdentityStore::in_memory().unwrap();
        let generations = mark_network_dirty(&store, &identity, "blue").unwrap();
        publish_network(&store, &identity, "blue", &generations).unwrap();
        recover_all(&store, &identity).unwrap();
        assert!(store.authority_assignments(None).unwrap().is_empty());
    }
}

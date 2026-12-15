//! Optional asynchronous export of privacy-limited decision events.
//!
//! Export is deliberately separate from policy polling and local collection.
//! The cursor advances only after the controller acknowledges an idempotent
//! batch, so outages cannot lose events or delay lease reconciliation.

use reqwest::Client;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::sync::watch;
use vnet_decision_audit::{DecisionStore, PolicyDecisionEvent, StoredDecision};

const MAX_BATCH_EVENTS: usize = 25;
const MAX_BATCHES_PER_PASS: usize = 1;
const MAX_RETRY_DELAY: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub(crate) struct DecisionExporter {
    client: Client,
    controller_url: String,
    network: String,
    node: String,
    store: DecisionStore,
    export_key: String,
}

impl DecisionExporter {
    pub(crate) fn new(
        client: Client,
        controller_url: String,
        controller_id: &str,
        node: String,
        network: String,
        store: DecisionStore,
    ) -> Self {
        let export_key = cursor_key(controller_id, &node, &network);
        Self {
            client,
            controller_url,
            network,
            node,
            store,
            export_key,
        }
    }

    pub(crate) async fn run_until_shutdown(&self, mut shutdown: watch::Receiver<bool>) {
        let mut delay = Duration::ZERO;
        loop {
            if *shutdown.borrow() {
                return;
            }
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
                _ = tokio::time::sleep(delay) => {}
            }
            match self.export_pass().await {
                Ok(0) => delay = Duration::from_secs(5),
                // Stay below the controller's per-certificate request budget
                // even when a backlog is drained one batch per pass.
                Ok(_) => delay = Duration::from_secs(2),
                Err(error) => {
                    eprintln!("vnet-agent decision-event export failed: {error}");
                    delay = if delay.is_zero() {
                        Duration::from_secs(1)
                    } else {
                        delay.saturating_mul(2).min(MAX_RETRY_DELAY)
                    };
                }
            }
        }
    }

    async fn export_pass(&self) -> Result<usize, String> {
        let source_store_id = self
            .store
            .source_store_id()
            .map_err(|error| error.to_string())?;
        let mut cursor = self
            .store
            .export_cursor(&source_store_cursor_key(&self.export_key, &source_store_id))
            .map_err(|error| error.to_string())?;
        let mut total = 0usize;
        for _ in 0..MAX_BATCHES_PER_PASS {
            let rows = self
                .store
                .page_after_scope(cursor, &self.node, &self.network, MAX_BATCH_EVENTS)
                .map_err(|error| error.to_string())?;
            if rows.is_empty() {
                break;
            }
            let last_id = rows.last().expect("nonempty batch").id;
            let batch = DecisionEventExportRequest {
                network: &self.network,
                events: rows
                    .iter()
                    .map(|row| exported_event(row, &source_store_id))
                    .collect(),
            };
            let response = self
                .client
                .post(format!(
                    "{}/v1/agent/decision-events",
                    self.controller_url.trim_end_matches('/')
                ))
                .json(&batch)
                .send()
                .await
                .map_err(|error| error.to_string())?;
            if !response.status().is_success() {
                let status = response.status();
                let body = response.text().await.unwrap_or_default();
                return Err(format!(
                    "controller rejected event batch with {status}: {}",
                    body.chars().take(256).collect::<String>()
                ));
            }
            self.store
                .advance_export_cursor(
                    &source_store_cursor_key(&self.export_key, &source_store_id),
                    last_id,
                )
                .map_err(|error| error.to_string())?;
            cursor = last_id;
            total = total.saturating_add(rows.len());
        }
        Ok(total)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DecisionEventExportRequest<'a> {
    network: &'a str,
    events: Vec<ExportedDecisionEventRequest>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExportedDecisionEventRequest {
    source_store_id: String,
    source_event_id: u64,
    event: PolicyDecisionEvent,
}

fn exported_event(record: &StoredDecision, source_store_id: &str) -> ExportedDecisionEventRequest {
    ExportedDecisionEventRequest {
        source_store_id: source_store_id.to_owned(),
        source_event_id: u64::try_from(record.id).unwrap_or_default(),
        event: PolicyDecisionEvent {
            schema_version: record.schema_version,
            timestamp_micros: record.timestamp_micros,
            host_id: record.host_id.clone(),
            network_id: record.network_id.clone(),
            endpoint_id: record.endpoint_id.clone(),
            direction: record.direction.clone(),
            protocol: record.protocol.clone(),
            verdict: record.verdict.clone(),
            reason: record.reason.clone(),
            policy_id: record.policy_id.clone(),
            applied_revision: record.applied_revision,
            enforcement_fingerprint: record.enforcement_fingerprint.clone(),
            attribution: record.attribution.clone(),
        },
    }
}

fn cursor_key(controller_id: &str, node: &str, network: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"vnet-decision-export-cursor-v1\0");
    for value in [controller_id, node, network] {
        hash.update((value.len() as u32).to_be_bytes());
        hash.update(value.as_bytes());
    }
    hash.finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn source_store_cursor_key(export_key: &str, source_store_id: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"vnet-decision-export-cursor-v2\0");
    for value in [export_key, source_store_id] {
        hash.update((value.len() as u32).to_be_bytes());
        hash.update(value.as_bytes());
    }
    hash.finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use vnet_decision_audit::{
        Attribution, DecisionReason, Direction, PolicyId, Protocol, Retention, Verdict,
    };

    fn record(store: &DecisionStore, host: &str, network: &str) -> StoredDecision {
        let event = PolicyDecisionEvent {
            schema_version: 1,
            timestamp_micros: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_micros() as i64,
            host_id: host.into(),
            network_id: network.into(),
            endpoint_id: None,
            direction: Direction::Forward,
            protocol: Protocol::Tcp,
            verdict: Verdict::Deny,
            reason: DecisionReason::Policy,
            policy_id: PolicyId::new("0123456789abcdef0123456789abcdef").unwrap(),
            applied_revision: Some(1),
            enforcement_fingerprint: Some("a".repeat(64)),
            attribution: Attribution::Unknown,
        };
        let id = store.record(&event).unwrap();
        store
            .page_after_scope(0, host, network, 1)
            .unwrap()
            .into_iter()
            .find(|row| row.id == id)
            .unwrap()
    }

    #[test]
    fn export_key_is_stable_and_separates_controller_node_and_network() {
        let first = cursor_key("c1", "node-a", "blue");
        assert_eq!(first, cursor_key("c1", "node-a", "blue"));
        assert_ne!(first, cursor_key("c2", "node-a", "blue"));
        assert_ne!(first, cursor_key("c1", "node-b", "blue"));
        assert_ne!(first, cursor_key("c1", "node-a", "green"));
        assert_eq!(first.len(), 64);
        assert_ne!(
            source_store_cursor_key(&first, "0123456789abcdef0123456789abcdef"),
            source_store_cursor_key(&first, "abcdef0123456789abcdef0123456789")
        );
    }

    #[test]
    fn export_serialization_uses_local_row_id_and_keeps_scope_fields() {
        let store = DecisionStore::open_in_memory(Retention::default()).unwrap();
        let row = record(&store, "node-a", "blue");
        let value =
            serde_json::to_value(exported_event(&row, "0123456789abcdef0123456789abcdef")).unwrap();
        assert_eq!(value["sourceEventId"], row.id as u64);
        assert_eq!(value["sourceStoreId"], "0123456789abcdef0123456789abcdef");
        assert_eq!(value["event"]["network_id"], "blue");
        assert_eq!(value["event"]["host_id"], "node-a");
        assert!(value["event"].get("source_ip").is_none());
    }
}

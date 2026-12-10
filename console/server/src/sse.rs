use serde_json::Value;
use tokio::sync::broadcast;

use crate::store::{AgentRow, IncidentRow};

#[derive(Clone, Debug)]
pub struct SseMsg {
    pub event: &'static str,
    pub data: String,
}

#[derive(Clone)]
pub struct Hub {
    tx: broadcast::Sender<SseMsg>,
}

impl Hub {
    pub fn new() -> Self {
        let (tx, _rx) = broadcast::channel(256);
        Self { tx }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<SseMsg> {
        self.tx.subscribe()
    }

    fn send(&self, event: &'static str, value: Value) {
        if let Ok(data) = serde_json::to_string(&value) {
            let _ = self.tx.send(SseMsg { event, data });
        }
    }

    pub fn send_agent(&self, agent: &AgentRow) {
        self.send("agent", agent.to_json());
    }

    pub fn send_incident(&self, incident: &IncidentRow) {
        self.send("incident", incident.to_json());
    }
}

impl Default for Hub {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hub_delivers_agent_event() {
        let hub = Hub::new();
        let mut rx = hub.subscribe();
        let agent = AgentRow {
            agent_id: "0000000000000001".into(),
            boot_id: 1,
            seq: 1,
            old_boot: None,
            host: "pc".into(),
            os_code: 100,
            level: 0,
            state: "ok".into(),
            flags: 0,
            total: 0,
            fam_mask: 0,
            files_est: 0,
            mm_60: 0,
            agent_ver: 1,
            src_caps: 0,
            site_id: 0,
            first_seen: 1,
            last_seen: 2,
            note: String::new(),
        };
        hub.send_agent(&agent);
        let msg = rx.recv().await.expect("event");
        assert_eq!(msg.event, "agent");
        assert!(msg.data.contains("0000000000000001"));
    }
}

use std::collections::HashMap;

#[cfg(test)]
use serde_json::json;
use serde_json::Value;

use crate::analyst::{analyze_report, Analysis, Report, ReportTimeline, Suspect};
use crate::store::{AgentRow, IncidentRow, TimelineRow};

struct AgentSeed {
    n: u64,
    host: &'static str,
    level: u8,
    state: &'static str,
    total: u16,
    fam_mask: u16,
    files_est: u16,
    last_seen: i64,
}

fn agent(seed: AgentSeed, now: i64) -> AgentRow {
    let n = seed.n;
    AgentRow {
        agent_id: format!("{n:016x}"),
        boot_id: 1000 + n as u32,
        seq: 10 + n as u32,
        old_boot: None,
        host: seed.host.into(),
        os_code: if n.is_multiple_of(3) { 51 } else { 100 },
        level: seed.level,
        state: seed.state.into(),
        flags: if n.is_multiple_of(4) { 2 } else { 0 },
        total: seed.total,
        fam_mask: seed.fam_mask,
        files_est: seed.files_est,
        mm_60: 0,
        agent_ver: 0x0101,
        src_caps: 33,
        site_id: 0,
        first_seen: now - 86_400_000,
        last_seen: seed.last_seen,
        note: if seed.level >= 2 {
            "backup_tool.exe".into()
        } else {
            String::new()
        },
    }
}

fn report(
    agent_id: &str,
    host: &str,
    os_code: u8,
    level: u8,
    fam: [u32; 9],
    suspect: &str,
    wall: i64,
) -> Report {
    let mut feat = vec![0u32; 40];
    if fam == [50, 45, 0, 30, 0, 0, 0, 0, 5] {
        if let Some(slot) = feat.get_mut(9) {
            *slot = 12;
        }
        if let Some(slot) = feat.get_mut(23) {
            *slot = 1;
        }
        if let Some(slot) = feat.get_mut(21) {
            *slot = 5;
        }
        if let Some(slot) = feat.get_mut(30) {
            *slot = 1;
        }
    } else if fam == [30, 45, 0, 0, 0, 0, 0, 0, 0] {
        if let Some(slot) = feat.get_mut(11) {
            *slot = 3;
        }
        if let Some(slot) = feat.get_mut(23) {
            *slot = 1;
        }
    } else if fam == [25, 0, 0, 0, 0, 0, 0, 0, 0] {
        if let Some(slot) = feat.get_mut(18) {
            *slot = 5;
        }
    }
    Report {
        schema: "RGI1".into(),
        incident_id: format!("{:08x}", wall as u32 & 0x0fff_ffff),
        agent_id: agent_id.into(),
        host: host.into(),
        os_code,
        wall,
        level,
        total: fam.iter().sum(),
        fam: fam.to_vec(),
        feat,
        timeline: if level == 0 {
            vec![ReportTimeline { dt_ms: 0, level: 0 }]
        } else {
            vec![
                ReportTimeline { dt_ms: 0, level: 1 },
                ReportTimeline { dt_ms: 900, level },
            ]
        },
        paths: vec![format!("C:\\Users\\%U%\\문서\\{host}.xlsx")],
        suspects: vec![Suspect {
            image: suspect.into(),
            pid: 7,
            age_s: 20,
            wr_kbps: 900,
            loc: 4,
        }],
        cmds: vec![],
        caps: 33,
        test_flag: 1,
    }
}

fn with_demo(mut value: Value) -> Value {
    if let Value::Object(map) = &mut value {
        map.insert("demo".into(), Value::Bool(true));
    }
    value
}

pub struct Demo {
    agents: Vec<AgentRow>,
    incidents: Vec<IncidentRow>,
    timelines: HashMap<i64, Vec<TimelineRow>>,
    reports: HashMap<i64, Report>,
    analyses: HashMap<i64, Analysis>,
}

impl Demo {
    pub fn new(now: i64) -> Self {
        let seed = |n, host, level, state, total, fam_mask, files_est, last_seen| AgentSeed {
            n,
            host,
            level,
            state,
            total,
            fam_mask,
            files_est,
            last_seen,
        };
        let mut agents = vec![
            agent(seed(1, "사무실-PC1", 0, "ok", 0, 0, 0, now - 5_000), now),
            agent(seed(2, "사무실-PC2", 0, "ok", 0, 0, 0, now - 7_000), now),
            agent(
                seed(
                    3,
                    "사무실-PC3",
                    3,
                    "danger",
                    130,
                    0b100001011,
                    37,
                    now - 3_000,
                ),
                now,
            ),
            agent(seed(4, "사무실-PC4", 0, "ok", 0, 0, 0, now - 9_000), now),
            agent(
                seed(5, "회의실-PC1", 1, "caution", 25, 0b000001, 2, now - 4_000),
                now,
            ),
            agent(seed(6, "회의실-PC2", 0, "ok", 0, 0, 0, now - 11_000), now),
            agent(
                seed(7, "회의실-PC3", 0, "stopped", 0, 0, 0, now - 3_600_000),
                now,
            ),
            agent(
                seed(
                    8,
                    "회의실-PC4",
                    2,
                    "silent",
                    75,
                    0b000011,
                    12,
                    now - 200_000,
                ),
                now,
            ),
            agent(seed(9, "연구실-PC1", 0, "ok", 0, 0, 0, now - 6_000), now),
            agent(
                seed(
                    10,
                    "연구실-PC2",
                    2,
                    "warning",
                    75,
                    0b000011,
                    12,
                    now - 8_000,
                ),
                now,
            ),
            agent(seed(11, "연구실-PC3", 0, "ok", 0, 0, 0, now - 10_000), now),
            agent(seed(12, "연구실-PC4", 0, "ok", 0, 0, 0, now - 12_000), now),
        ];
        if let Some(agent) = agents.get_mut(2) {
            agent.mm_60 = 12;
        }

        let specs = [
            (
                1i64,
                3usize,
                3u8,
                "open",
                [50, 45, 0, 30, 0, 0, 0, 0, 5],
                "backup_tool.exe",
                37u16,
            ),
            (
                2,
                10,
                2,
                "acked",
                [30, 45, 0, 0, 0, 0, 0, 0, 0],
                "7z.exe",
                12,
            ),
            (
                3,
                5,
                1,
                "open",
                [25, 0, 0, 0, 0, 0, 0, 0, 0],
                "backup.exe",
                2,
            ),
            (
                4,
                8,
                2,
                "open",
                [30, 45, 0, 0, 0, 0, 0, 0, 0],
                "unknown.exe",
                12,
            ),
            (
                5,
                7,
                0,
                "closed",
                [0, 0, 0, 0, 0, 0, 0, 0, 0],
                "setup.exe",
                0,
            ),
            (
                6,
                2,
                0,
                "closed",
                [0, 0, 0, 0, 0, 0, 0, 0, 0],
                "backup.exe",
                0,
            ),
        ];
        let mut incidents = Vec::new();
        let mut timelines = HashMap::new();
        let mut reports = HashMap::new();
        let mut analyses = HashMap::new();
        for (id, agent_idx, level, state, fam, suspect, files_est) in specs {
            let agent = agents
                .get(agent_idx - 1)
                .cloned()
                .unwrap_or_else(|| agent(seed(99, "pc", 0, "ok", 0, 0, 0, now), now));
            let opened = now - 3_600_000 + id * 60_000;
            let rep = report(
                &agent.agent_id,
                &agent.host,
                agent.os_code,
                level,
                fam,
                suspect,
                opened,
            );
            let analysis = analyze_report(&rep);
            let mut timeline = vec![
                TimelineRow {
                    at: opened,
                    kind: "alert".into(),
                    level,
                    text: format!("{} 에서 단계 {} 경보", agent.host, level),
                },
                TimelineRow {
                    at: opened + 1_000,
                    kind: "report".into(),
                    level,
                    text: "사건 기록이 도착했습니다.".into(),
                },
            ];
            if state == "acked" {
                timeline.push(TimelineRow {
                    at: opened + 2_000,
                    kind: "ack".into(),
                    level,
                    text: "담당자가 확인했습니다.".into(),
                });
            }
            if id == 4 {
                timeline.push(TimelineRow {
                    at: opened + 180_000,
                    kind: "silence".into(),
                    level,
                    text: "오래 소식이 없어 조용함 상태로 바뀌었습니다.".into(),
                });
            }
            if state == "closed" {
                timeline.push(TimelineRow {
                    at: opened + 3_000,
                    kind: "close".into(),
                    level,
                    text: "사건을 닫았습니다.".into(),
                });
            }
            let incident = IncidentRow {
                id,
                agent_id: agent.agent_id.clone(),
                host: agent.host.clone(),
                opened,
                updated: opened + 3_000,
                level,
                state: state.into(),
                files_est,
                fam_mask: rep.fam_mask(),
                summary: format!("{} 사건 기록 접수 (단계 {})", agent.host, level),
                report_json: serde_json::to_string(&rep).ok(),
                analysis_json: serde_json::to_string(&analysis).ok(),
            };
            incidents.push(incident);
            timelines.insert(id, timeline);
            reports.insert(id, rep);
            analyses.insert(id, analysis);
        }
        Self {
            agents,
            incidents,
            timelines,
            reports,
            analyses,
        }
    }

    pub fn agents_json(&self) -> Vec<Value> {
        let mut agents: Vec<&AgentRow> = self.agents.iter().collect();
        agents.sort_by(|a, b| {
            b.sticky()
                .cmp(&a.sticky())
                .then_with(|| b.last_seen.cmp(&a.last_seen))
                .then_with(|| a.agent_id.cmp(&b.agent_id))
        });
        agents.into_iter().map(|a| with_demo(a.to_json())).collect()
    }

    pub fn incidents_json(&self, limit: usize, before: Option<i64>) -> Vec<Value> {
        let mut list: Vec<&IncidentRow> = self
            .incidents
            .iter()
            .filter(|i| before.is_none_or(|b| i.id < b))
            .collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.id));
        list.into_iter()
            .take(limit.clamp(1, 500))
            .map(|i| with_demo(i.to_json()))
            .collect()
    }

    pub fn incident_json(&self, id: i64) -> Option<Value> {
        let incident = self.incidents.iter().find(|i| i.id == id)?;
        let report = self
            .reports
            .get(&id)
            .and_then(|r| serde_json::to_value(r).ok())
            .unwrap_or(Value::Null);
        let timeline: Vec<Value> = self
            .timelines
            .get(&id)
            .map(|rows| rows.iter().map(TimelineRow::to_json).collect())
            .unwrap_or_default();
        let analysis = self
            .analyses
            .get(&id)
            .and_then(|a| serde_json::to_value(a).ok())
            .map(with_demo)
            .unwrap_or(Value::Null);
        let mut value = incident.to_json();
        if let Value::Object(map) = &mut value {
            map.insert("report".into(), report);
            map.insert("timeline".into(), Value::Array(timeline));
            map.insert("analysis".into(), analysis);
        }
        Some(with_demo(value))
    }

    pub fn analysis(&self, id: i64) -> Option<Analysis> {
        self.analyses.get(&id).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expected_level(fam: &[u32], total: u32) -> u8 {
        let strong = (0..5)
            .filter(|&i| fam.get(i).copied().unwrap_or(0) >= 25)
            .count();
        if total >= 100 && strong >= 2 {
            3
        } else if total >= 60 && strong >= 1 {
            2
        } else if total >= 25 {
            1
        } else {
            0
        }
    }

    #[test]
    fn demo_matches_score_and_os_contract() {
        let demo = Demo::new(1_700_000_000_000);
        for agent in &demo.agents {
            let report = demo.reports.values().find(|r| r.agent_id == agent.agent_id);
            if let Some(report) = report {
                assert_eq!(report.os_code, agent.os_code, "{}", agent.host);
                assert_eq!(
                    report.total,
                    report.fam.iter().sum::<u32>(),
                    "{}",
                    agent.host
                );
                assert_eq!(report.fam_mask(), agent.fam_mask, "{}", agent.host);
                assert_eq!(agent.total as u32, report.total, "{}", agent.host);
                assert_eq!(
                    agent.level,
                    expected_level(&report.fam, report.total),
                    "{}",
                    agent.host
                );
                assert_eq!(
                    report.level,
                    expected_level(&report.fam, report.total),
                    "{}",
                    agent.host
                );
                let caps = [60, 55, 50, 40, 40, 20, 15, 5, 30];
                for (i, score) in report.fam.iter().enumerate() {
                    assert!(
                        *score <= caps.get(i).copied().unwrap_or(0),
                        "{}",
                        agent.host
                    );
                }
            } else {
                assert_eq!(agent.level, 0, "{}", agent.host);
            }
        }
        for incident in &demo.incidents {
            let report = demo.reports.get(&incident.id).expect("report");
            assert_eq!(incident.level, report.level);
            assert_eq!(incident.fam_mask, report.fam_mask());
        }
    }

    #[test]
    fn demo_has_fixed_fleet_and_incidents() {
        let demo = Demo::new(1_700_000_000_000);
        let agents = demo.agents_json();
        assert_eq!(agents.len(), 12);
        assert_eq!(
            agents
                .iter()
                .filter(|a| a.get("state") == Some(&json!("danger")))
                .count(),
            1
        );
        assert_eq!(
            agents
                .iter()
                .filter(|a| a.get("state") == Some(&json!("warning")))
                .count(),
            1
        );
        assert_eq!(
            agents
                .iter()
                .filter(|a| a.get("state") == Some(&json!("caution")))
                .count(),
            1
        );
        assert_eq!(
            agents
                .iter()
                .filter(|a| a.get("state") == Some(&json!("silent")))
                .count(),
            1
        );
        assert_eq!(
            agents.first().and_then(|a| a.get("state")),
            Some(&json!("silent"))
        );
        assert_eq!(demo.incidents_json(100, None).len(), 6);
        for id in 1..=6 {
            let detail = demo.incident_json(id).expect("incident");
            assert!(detail.get("report").is_some_and(|r| !r.is_null()));
            assert!(detail
                .get("timeline")
                .and_then(|t| t.as_array())
                .is_some_and(|t| !t.is_empty()));
            assert!(detail.get("analysis").is_some_and(|a| !a.is_null()));
        }
        assert_eq!(
            demo.analysis(1).map(|a| a.verdict),
            Some("ransom_likely".into())
        );
    }
}

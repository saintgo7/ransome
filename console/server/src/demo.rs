use std::collections::HashMap;

#[cfg(test)]
use serde_json::json;
use serde_json::Value;

use crate::analyst::{Analysis, Evidence, Report, ReportTimeline, Suspect};
use crate::store::{AgentRow, IncidentRow, TimelineRow};

struct AgentSeed {
    n: u64,
    host: &'static str,
    level: u8,
    state: &'static str,
    total: u16,
    fam_mask: u16,
    files_est: u16,
    last_seen_offset: i64,
}

fn agent(seed: AgentSeed) -> AgentRow {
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
        first_seen: -86_400_000,
        last_seen: seed.last_seen_offset,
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
    if fam == [50, 45, 0, 30, 0, 0, 0, 0, 0] {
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

fn fixed_analysis(id: i64, rep: &Report) -> Analysis {
    let fam = |index: usize| rep.fam.get(index).copied().unwrap_or(0);
    let fam_text = |index: usize, score: u32| {
        let label = match index {
            0 => "파일 속이 망가진 정도",
            1 => "미끼 파일이 바뀐 정도",
            2 => "협박 글이 생긴 정도",
            3 => "파일 이름이 줄줄이 바뀐 정도",
            4 => "복구 수단이 지워진 정도",
            5 => "짧은 시간에 넓게 바뀐 정도",
            6 => "낯선 프로그램이 많이 쓴 정도",
            7 => "PC 안에서 AI 를 부른 정도",
            _ => "판별 모델 점수",
        };
        format!("{label}가 {score}점입니다.")
    };
    let suspect = rep.suspects.first().map(|s| s.image.as_str()).unwrap_or("");
    let path = rep.paths.first().map(String::as_str).unwrap_or("");
    let level_text = format!("보고된 단계는 {}입니다.", rep.level);
    let total_text = format!("점수 합계는 {}점입니다.", rep.total);
    let suspect_text = format!("의심 프로그램은 {suspect} 입니다.");
    let path_text = format!("기록된 경로는 {path} 입니다.");
    let (verdict, hypothesis, confidence, summary, evidence) = match id {
        1 => (
            "ransom_likely",
            "none",
            90,
            format!(
                "파일 속이 망가진 정도가 {}점으로 가장 큽니다. 미끼 파일도 {}점이라 랜섬웨어 가능성이 큽니다.",
                fam(0),
                fam(1)
            ),
            vec![
                Evidence {
                    field: "fam.F1".into(),
                    text: fam_text(0, fam(0)),
                },
                Evidence {
                    field: "fam.F2".into(),
                    text: fam_text(1, fam(1)),
                },
                Evidence {
                    field: "fam.F4".into(),
                    text: fam_text(3, fam(3)),
                },
                Evidence {
                    field: "suspects[0].image".into(),
                    text: suspect_text,
                },
                Evidence {
                    field: "paths[0]".into(),
                    text: path_text,
                },
            ],
        ),
        2 | 4 => (
            "ransom_likely",
            "none",
            80,
            format!(
                "미끼 파일이 바뀐 정도가 {}점으로 가장 큽니다. {} 의 행위를 정상 작업으로 보기 어렵습니다.",
                fam(1),
                suspect
            ),
            vec![
                Evidence {
                    field: "fam.F2".into(),
                    text: fam_text(1, fam(1)),
                },
                Evidence {
                    field: "fam.F1".into(),
                    text: fam_text(0, fam(0)),
                },
                Evidence {
                    field: "suspects[0].image".into(),
                    text: suspect_text,
                },
                Evidence {
                    field: "paths[0]".into(),
                    text: path_text,
                },
            ],
        ),
        3 => (
            "benign_likely",
            "backup",
            70,
            format!(
                "{suspect} 가 백업 작업을 한 것으로 보입니다. 파일 속이 망가진 정도는 {}점으로 크지 않습니다.",
                fam(0)
            ),
            vec![
                Evidence {
                    field: "suspects[0].image".into(),
                    text: suspect_text,
                },
                Evidence {
                    field: "fam.F1".into(),
                    text: fam_text(0, fam(0)),
                },
                Evidence {
                    field: "paths[0]".into(),
                    text: path_text,
                },
            ],
        ),
        5 => (
            "benign_likely",
            "install",
            70,
            "바뀐 파일이 없어 설치 작업으로 보입니다.".into(),
            vec![
                Evidence {
                    field: "level".into(),
                    text: level_text,
                },
                Evidence {
                    field: "total".into(),
                    text: total_text,
                },
                Evidence {
                    field: "suspects[0].image".into(),
                    text: suspect_text,
                },
            ],
        ),
        _ => (
            "benign_likely",
            "backup",
            70,
            "바뀐 파일이 없어 백업 작업으로 보입니다.".into(),
            vec![
                Evidence {
                    field: "level".into(),
                    text: level_text,
                },
                Evidence {
                    field: "total".into(),
                    text: total_text,
                },
                Evidence {
                    field: "suspects[0].image".into(),
                    text: suspect_text,
                },
            ],
        ),
    };
    let next_steps = match verdict {
        "ransom_likely" => vec![1, 2, 4, 5, 6, 7],
        "benign_likely" => vec![8, 5],
        _ => vec![5, 8, 6],
    };
    Analysis {
        schema: "RGA1".into(),
        source: "template".into(),
        verdict: verdict.into(),
        benign_hypothesis: hypothesis.into(),
        evidence,
        summary_ko: summary,
        next_steps,
        confidence,
    }
}

pub struct Demo {
    agents: Vec<AgentRow>,
    incidents: Vec<IncidentRow>,
    timelines: HashMap<i64, Vec<TimelineRow>>,
    reports: HashMap<i64, Report>,
    analyses: HashMap<i64, Analysis>,
}

impl Demo {
    pub fn new(_now: i64) -> Self {
        let seed =
            |n, host, level, state, total, fam_mask, files_est, last_seen_offset| AgentSeed {
                n,
                host,
                level,
                state,
                total,
                fam_mask,
                files_est,
                last_seen_offset,
            };
        let mut agents = vec![
            agent(seed(1, "사무실-PC1", 0, "ok", 0, 0, 0, -5_000)),
            agent(seed(2, "사무실-PC2", 0, "ok", 0, 0, 0, -7_000)),
            agent(seed(
                3,
                "사무실-PC3",
                3,
                "danger",
                125,
                0b000001011,
                37,
                -3_000,
            )),
            agent(seed(4, "사무실-PC4", 0, "ok", 0, 0, 0, -9_000)),
            agent(seed(5, "회의실-PC1", 1, "caution", 25, 0b000001, 2, -4_000)),
            agent(seed(6, "회의실-PC2", 0, "ok", 0, 0, 0, -11_000)),
            agent(seed(7, "회의실-PC3", 0, "stopped", 0, 0, 0, -3_600_000)),
            agent(seed(
                8,
                "회의실-PC4",
                2,
                "silent",
                75,
                0b000011,
                12,
                -200_000,
            )),
            agent(seed(9, "연구실-PC1", 0, "ok", 0, 0, 0, -6_000)),
            agent(seed(
                10,
                "연구실-PC2",
                2,
                "warning",
                75,
                0b000011,
                12,
                -8_000,
            )),
            agent(seed(11, "연구실-PC3", 0, "ok", 0, 0, 0, -10_000)),
            agent(seed(12, "연구실-PC4", 0, "ok", 0, 0, 0, -12_000)),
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
                [50, 45, 0, 30, 0, 0, 0, 0, 0],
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
                .unwrap_or_else(|| agent(seed(99, "pc", 0, "ok", 0, 0, 0, -5_000)));
            let opened_offset = -3_600_000 + id * 60_000;
            let rep = report(
                &agent.agent_id,
                &agent.host,
                agent.os_code,
                level,
                fam,
                suspect,
                opened_offset,
            );
            let analysis = fixed_analysis(id, &rep);
            let mut timeline = vec![
                TimelineRow {
                    at: opened_offset,
                    kind: "alert".into(),
                    level,
                    text: format!("{} 에서 단계 {} 경보", agent.host, level),
                },
                TimelineRow {
                    at: opened_offset + 1_000,
                    kind: "report".into(),
                    level,
                    text: "사건 기록이 도착했습니다.".into(),
                },
            ];
            if state == "acked" {
                timeline.push(TimelineRow {
                    at: opened_offset + 2_000,
                    kind: "ack".into(),
                    level,
                    text: "담당자가 확인했습니다.".into(),
                });
            }
            if id == 4 {
                timeline.push(TimelineRow {
                    at: opened_offset + 180_000,
                    kind: "silence".into(),
                    level,
                    text: "오래 소식이 없어 조용함 상태로 바뀌었습니다.".into(),
                });
            }
            if state == "closed" {
                timeline.push(TimelineRow {
                    at: opened_offset + 3_000,
                    kind: "close".into(),
                    level,
                    text: "사건을 닫았습니다.".into(),
                });
            }
            let incident = IncidentRow {
                id,
                agent_id: agent.agent_id.clone(),
                host: agent.host.clone(),
                opened: opened_offset,
                updated: opened_offset + 3_000,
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

    pub fn agents_json(&self, now: i64) -> Vec<Value> {
        let mut agents: Vec<AgentRow> = self
            .agents
            .iter()
            .cloned()
            .map(|mut agent| {
                agent.first_seen += now;
                agent.last_seen += now;
                agent
            })
            .collect();
        agents.sort_by(|a, b| {
            b.sticky()
                .cmp(&a.sticky())
                .then_with(|| b.last_seen.cmp(&a.last_seen))
                .then_with(|| a.agent_id.cmp(&b.agent_id))
        });
        agents.iter().map(|a| with_demo(a.to_json())).collect()
    }

    pub fn incidents_json(&self, now: i64, limit: usize, before: Option<i64>) -> Vec<Value> {
        let mut list: Vec<IncidentRow> = self
            .incidents
            .iter()
            .cloned()
            .map(|mut incident| {
                incident.opened += now;
                incident.updated += now;
                incident
            })
            .filter(|i| before.is_none_or(|b| i.id < b))
            .collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.id));
        list.into_iter()
            .take(limit.clamp(1, 500))
            .map(|i| with_demo(i.to_json()))
            .collect()
    }

    pub fn incident_json(&self, now: i64, id: i64) -> Option<Value> {
        let mut incident = self.incidents.iter().find(|i| i.id == id)?.clone();
        incident.opened += now;
        incident.updated += now;
        let report = self
            .reports
            .get(&id)
            .cloned()
            .map(|mut report| {
                report.wall += now;
                serde_json::to_value(report).unwrap_or(Value::Null)
            })
            .unwrap_or(Value::Null);
        let timeline: Vec<Value> = self
            .timelines
            .get(&id)
            .map(|rows| {
                rows.iter()
                    .map(|row| {
                        let mut row = row.clone();
                        row.at += now;
                        row.to_json()
                    })
                    .collect()
            })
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
        let now = 1_700_000_000_000;
        let demo = Demo::new(now);
        let agents = demo.agents_json(now);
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
        assert_eq!(demo.incidents_json(now, 100, None).len(), 6);
        for id in 1..=6 {
            let detail = demo.incident_json(now, id).expect("incident");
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

    #[test]
    fn demo_times_move_with_now_but_ids_stay() {
        let first_now = 1_700_000_000_000;
        let second_now = first_now + 3 * 86_400_000;
        let demo = Demo::new(first_now);

        let first_agents = demo.agents_json(first_now);
        let second_agents = demo.agents_json(second_now);
        assert_eq!(first_agents.len(), second_agents.len());
        for (first, second) in first_agents.iter().zip(&second_agents) {
            assert_eq!(first["agent_id"], second["agent_id"]);
            assert_eq!(
                first_now - first["last_seen"].as_i64().expect("last_seen"),
                second_now - second["last_seen"].as_i64().expect("last_seen")
            );
            assert_eq!(
                first_now - first["first_seen"].as_i64().expect("first_seen"),
                second_now - second["first_seen"].as_i64().expect("first_seen")
            );
        }

        let first_list = demo.incidents_json(first_now, 100, None);
        let second_list = demo.incidents_json(second_now, 100, None);
        for (first, second) in first_list.iter().zip(&second_list) {
            assert_eq!(first["id"], second["id"]);
            assert_eq!(
                first_now - first["opened"].as_i64().expect("opened"),
                second_now - second["opened"].as_i64().expect("opened")
            );
            assert_eq!(
                first_now - first["updated"].as_i64().expect("updated"),
                second_now - second["updated"].as_i64().expect("updated")
            );
        }

        for id in 1..=6 {
            let first = demo.incident_json(first_now, id).expect("incident");
            let second = demo.incident_json(second_now, id).expect("incident");
            assert_eq!(first["id"], second["id"]);
            assert_eq!(
                first["report"]["incident_id"],
                second["report"]["incident_id"]
            );
            assert_eq!(first["report"]["agent_id"], second["report"]["agent_id"]);
            assert_eq!(
                first_now - first["report"]["wall"].as_i64().expect("wall"),
                second_now - second["report"]["wall"].as_i64().expect("wall")
            );
            let first_timeline = first["timeline"].as_array().expect("timeline");
            let second_timeline = second["timeline"].as_array().expect("timeline");
            assert_eq!(first_timeline.len(), second_timeline.len());
            for (a, b) in first_timeline.iter().zip(second_timeline) {
                assert_eq!(a["kind"], b["kind"]);
                assert_eq!(
                    first_now - a["at"].as_i64().expect("at"),
                    second_now - b["at"].as_i64().expect("at")
                );
            }
        }
    }

    #[test]
    fn demo_analysis_is_fixed_and_valid() {
        let now = 1_700_000_000_000;
        let later = now + 3 * 86_400_000;
        let demo = Demo::new(now);
        for id in 1..=6 {
            let analysis = demo.analysis(id).expect("analysis");
            assert_eq!(analysis.schema, "RGA1");
            assert_eq!(analysis.source, "template");
            assert!(!analysis.evidence.is_empty());
            assert!(analysis.evidence.len() <= 5);
            assert!(analysis.summary_ko.chars().count() <= 400);
            for needle in [
                "fam.",
                "feat.",
                "paths[",
                "suspects[",
                "mm_",
                "wall",
                "os_code",
            ] {
                assert!(
                    !analysis.summary_ko.contains(needle),
                    "incident {id}: {}",
                    analysis.summary_ko
                );
            }
            let mut report = demo.reports.get(&id).expect("report").clone();
            report.wall += now;
            assert!(
                crate::analyst::validate_analysis(&report, &analysis),
                "incident {id}"
            );
            let mut later_report = report;
            later_report.wall += later - now;
            assert!(
                crate::analyst::validate_analysis(&later_report, &analysis),
                "incident {id} later"
            );
            let again = demo.analysis(id).expect("analysis");
            assert_eq!(
                serde_json::to_value(&analysis).expect("json"),
                serde_json::to_value(&again).expect("json")
            );
        }
        assert_eq!(demo.analysis(1).expect("a1").evidence[0].field, "fam.F1");
        assert_eq!(demo.analysis(2).expect("a2").evidence[0].field, "fam.F2");
        assert_eq!(
            demo.analysis(3).expect("a3").evidence[0].field,
            "suspects[0].image"
        );
    }
}

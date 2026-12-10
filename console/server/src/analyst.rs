use std::collections::HashSet;
use std::sync::Arc;

const EVIDENCE_NAMES: [&str; 9] = [
    "파일 속이 망가짐",
    "미끼 파일이 바뀜",
    "협박 글이 생김",
    "이름이 줄줄이 바뀜",
    "복구 수단을 지움",
    "짧은 시간에 넓게 바뀜",
    "낯선 프로그램이 많이 씀",
    "PC 안에서 AI 를 부름",
    "판별 모델",
];

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReportTimeline {
    pub dt_ms: i64,
    pub level: u8,
}

fn deserialize_os_code<'de, D>(deserializer: D) -> Result<u8, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    match value {
        Value::Number(number) => number
            .as_u64()
            .and_then(|v| u8::try_from(v).ok())
            .ok_or_else(|| serde::de::Error::custom("os_code 범위 오류")),
        Value::String(text) => Ok(match text.as_str() {
            "WXP" => 51,
            "W7" => 61,
            "W8" => 62,
            "W81" => 63,
            "W10" | "W11" => 100,
            _ => 0,
        }),
        _ => Err(serde::de::Error::custom("os_code 형식 오류")),
    }
}

fn valid_ident(text: &str, max: usize) -> bool {
    !text.is_empty() && text.len() <= max && text.bytes().all(|b| b.is_ascii_graphic())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Suspect {
    pub image: String,
    pub pid: u32,
    pub age_s: u64,
    pub wr_kbps: u64,
    pub loc: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    pub schema: String,
    pub incident_id: String,
    pub agent_id: String,
    pub host: String,
    #[serde(deserialize_with = "deserialize_os_code")]
    pub os_code: u8,
    pub wall: i64,
    pub level: u8,
    pub total: u32,
    pub fam: Vec<u32>,
    pub feat: Vec<u32>,
    pub timeline: Vec<ReportTimeline>,
    pub paths: Vec<String>,
    pub suspects: Vec<Suspect>,
    pub cmds: Vec<String>,
    pub caps: u32,
    pub test_flag: u8,
}

impl Report {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let mut report: Report =
            serde_json::from_slice(bytes).map_err(|e| format!("사건 기록 JSON 오류: {e}"))?;
        if report.schema != "RGI1" {
            return Err("schema 는 RGI1 이어야 합니다".into());
        }
        if !valid_ident(&report.incident_id, 64) {
            return Err("incident_id 형식 오류".into());
        }
        if !valid_ident(&report.agent_id, 64) {
            return Err("agent_id 형식 오류".into());
        }
        if report.level > 3 || report.fam.len() != 9 || report.feat.len() != 40 {
            return Err("사건 기록 값 범위 오류".into());
        }
        if report.paths.len() > 20 || report.suspects.len() > 3 || report.cmds.len() > 5 {
            return Err("사건 기록 항목 수 초과".into());
        }
        if report.timeline.len() > 1000 || report.timeline.iter().any(|t| t.level > 3) {
            return Err("사건 기록 시간표 오류".into());
        }
        if report.host.len() > 256
            || report.paths.iter().any(|p| p.len() > 1024)
            || report.cmds.iter().any(|c| c.len() > 1024)
            || report.suspects.iter().any(|s| s.image.len() > 1024)
        {
            return Err("사건 기록 글자 길이 초과".into());
        }
        report.agent_id = report.agent_id.to_ascii_lowercase();
        report.incident_id = report.incident_id.to_ascii_lowercase();
        Ok(report)
    }

    pub fn fam_mask(&self) -> u16 {
        crate::store::report_fam_mask(&self.fam)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Evidence {
    pub field: String,
    pub text: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Analysis {
    pub schema: String,
    pub source: String,
    pub verdict: String,
    pub benign_hypothesis: String,
    pub evidence: Vec<Evidence>,
    pub summary_ko: String,
    pub next_steps: Vec<u8>,
    pub confidence: u8,
}

impl Analysis {
    pub fn fallback() -> Self {
        Self {
            schema: "RGA1".into(),
            source: "template".into(),
            verdict: "unclear".into(),
            benign_hypothesis: "none".into(),
            evidence: Vec::new(),
            summary_ko: "자동 분석 결과를 검증하지 못해 기본 설명으로 대체했습니다. 보고서의 단계와 흔적 점수를 직접 확인하십시오.".into(),
            next_steps: vec![1, 5, 8],
            confidence: 0,
        }
    }
}

pub trait Analyzer: Send + Sync {
    fn analyze(&self, report: &Report) -> Analysis;
}

pub type SharedAnalyzer = Arc<dyn Analyzer>;

pub struct TemplateAnalyzer;

fn detect_benign(report: &Report) -> Option<&'static str> {
    let mut text = String::new();
    for p in &report.paths {
        text.push_str(p);
        text.push(' ');
    }
    for s in &report.suspects {
        text.push_str(&s.image);
        text.push(' ');
    }
    for c in &report.cmds {
        text.push_str(c);
        text.push(' ');
    }
    let lower = text.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| lower.contains(w));
    if has(&["backup", "백업"]) {
        Some("backup")
    } else if has(&["zip", "7z", "rar", "tar", "알집", "반디집"]) {
        Some("archive")
    } else if has(&["ffmpeg", "handbrake", "transcode", "인코딩"]) {
        Some("transcode")
    } else if has(&["cleanmgr", "cleanup", "청소"]) {
        Some("cleanup")
    } else if has(&["setup", "install", "msiexec", "설치"]) {
        Some("install")
    } else if has(&["drm"]) {
        Some("drm")
    } else if has(&["onedrive", "dropbox", "sync", "동기화"]) {
        Some("sync")
    } else {
        None
    }
}

fn strong_count(report: &Report) -> usize {
    (0..5)
        .filter(|&i| report.fam.get(i).copied().unwrap_or(0) >= 25)
        .count()
}

fn numeric_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_ascii_digit() {
            current.push(ch);
        } else if !current.is_empty() {
            out.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn allowed_numbers(report: &Report) -> HashSet<String> {
    let text = serde_json::to_string(report).unwrap_or_default();
    numeric_tokens(&text).into_iter().collect()
}

fn numbers_are_from_report(report: &Report, text: &str) -> bool {
    let allowed = allowed_numbers(report);
    numeric_tokens(text).iter().all(|n| allowed.contains(n))
}

pub fn validate_analysis(report: &Report, a: &Analysis) -> bool {
    if a.schema != "RGA1"
        || !matches!(a.source.as_str(), "template" | "model")
        || !matches!(
            a.verdict.as_str(),
            "ransom_likely" | "benign_likely" | "unclear"
        )
        || !matches!(
            a.benign_hypothesis.as_str(),
            "none"
                | "archive"
                | "backup"
                | "transcode"
                | "cleanup"
                | "install"
                | "drm"
                | "sync"
                | "other"
        )
        || a.evidence.len() > 5
        || a.summary_ko.chars().count() > 400
        || a.next_steps.is_empty()
        || a.next_steps.len() > 8
        || a.next_steps.iter().any(|n| !(1..=8).contains(n))
        || a.confidence > 100
    {
        return false;
    }
    if (report.level >= 3 || strong_count(report) >= 2) && a.verdict == "benign_likely" {
        return false;
    }
    if !numbers_are_from_report(report, &a.summary_ko) {
        return false;
    }
    a.evidence
        .iter()
        .all(|e| numbers_are_from_report(report, &e.text))
}

impl Analyzer for TemplateAnalyzer {
    fn analyze(&self, report: &Report) -> Analysis {
        let high = strong_count(report);
        let hint = detect_benign(report);
        let verdict = if report.level >= 3 || high >= 2 {
            "ransom_likely"
        } else if report.level == 2 {
            "unclear"
        } else if hint.is_some() || (report.level == 0 && report.total == 0) {
            "benign_likely"
        } else {
            "unclear"
        };
        let benign_hypothesis = if verdict == "ransom_likely" {
            "none"
        } else {
            hint.unwrap_or("none")
        };
        let confidence = match verdict {
            "ransom_likely" => {
                if report.level >= 3 {
                    90
                } else {
                    80
                }
            }
            "benign_likely" => 70,
            _ => 50,
        };

        let mut evidence = Vec::new();
        evidence.push(Evidence {
            field: "level".into(),
            text: format!("보고된 단계: {}", report.level),
        });
        evidence.push(Evidence {
            field: "total".into(),
            text: format!("점수 합계: {}", report.total),
        });
        let mut best: Option<(usize, u32)> = None;
        for (i, score) in report.fam.iter().enumerate() {
            if *score > 0 && best.is_none_or(|(_, b)| *score > b) {
                best = Some((i, *score));
            }
        }
        if let Some((i, score)) = best {
            let name = EVIDENCE_NAMES.get(i).copied().unwrap_or("흔적");
            evidence.push(Evidence {
                field: format!("fam.F{}", i + 1),
                text: format!("{name}: {score}점"),
            });
        }
        if let Some(path) = report.paths.first() {
            evidence.push(Evidence {
                field: "paths[0]".into(),
                text: format!("기록된 경로: {path}"),
            });
        }
        if let Some(suspect) = report.suspects.first() {
            evidence.push(Evidence {
                field: "suspects[0].image".into(),
                text: format!("의심 프로그램: {}", suspect.image),
            });
        }
        evidence.truncate(5);

        let host = if report.host.is_empty() || report.host.chars().count() > 80 {
            "이름 없는 PC"
        } else {
            report.host.as_str()
        };
        let mut summary = format!(
            "{host}에서 단계 {} 사건이 보고되었습니다. 점수 합계는 {}점입니다.",
            report.level, report.total
        );
        let scores: Vec<String> = report
            .fam
            .iter()
            .enumerate()
            .filter(|(_, s)| **s > 0)
            .take(3)
            .map(|(i, s)| {
                let name = EVIDENCE_NAMES.get(i).copied().unwrap_or("흔적");
                format!("{name} {s}점")
            })
            .collect();
        if !scores.is_empty() {
            summary.push_str(&format!(" 주요 흔적은 {}입니다.", scores.join(", ")));
        }
        match verdict {
            "ransom_likely" => summary.push_str(" 랜섬웨어 가능성이 높아 즉시 조치가 필요합니다."),
            "benign_likely" => summary.push_str(" 정상 작업일 가능성이 있습니다."),
            _ => summary.push_str(" 정상 작업인지 확인이 필요합니다."),
        }
        if !report.paths.is_empty() {
            summary.push_str(" 의심 경로가 함께 기록되었습니다.");
        }
        if !report.suspects.is_empty() {
            summary.push_str(" 의심 프로그램이 함께 기록되었습니다.");
        }
        let next_steps = match verdict {
            "ransom_likely" => vec![1, 2, 4, 5, 6, 7],
            "benign_likely" => vec![8, 5],
            _ => vec![5, 8, 6],
        };
        let analysis = Analysis {
            schema: "RGA1".into(),
            source: "template".into(),
            verdict: verdict.into(),
            benign_hypothesis: benign_hypothesis.into(),
            evidence,
            summary_ko: summary,
            next_steps,
            confidence,
        };
        if validate_analysis(report, &analysis) {
            analysis
        } else {
            Analysis::fallback()
        }
    }
}

pub fn analyze_report(report: &Report) -> Analysis {
    TemplateAnalyzer.analyze(report)
}

pub fn template_analyzer() -> SharedAnalyzer {
    Arc::new(TemplateAnalyzer)
}

pub fn analysis_to_value(a: &Analysis) -> Value {
    serde_json::to_value(a).unwrap_or(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn report(level: u8, fam: [u32; 9], suspect: &str) -> Report {
        serde_json::from_value(json!({
            "schema":"RGI1",
            "incident_id":"1a2b3c4d",
            "agent_id":"0000000000000001",
            "host":"회계-PC3",
            "os_code":51,
            "wall":1000,
            "level":level,
            "total":130,
            "fam":fam,
            "feat":[0,0,0,0,0,0,0,0,12,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
            "timeline":[{"dt_ms":0,"level":1}],
            "paths":["C:\\Users\\%U%\\문서\\예산.xlsx"],
            "suspects":[{"image":suspect,"pid":7,"age_s":20,"wr_kbps":900,"loc":4}],
            "cmds":[],
            "caps":33,
            "test_flag":1
        }))
        .expect("report")
    }

    #[test]
    fn level_three_is_never_benign() {
        let r = report(3, [50, 45, 0, 30, 0, 5, 0, 0, 0], "backup_tool.exe");
        let a = analyze_report(&r);
        assert_eq!(a.verdict, "ransom_likely");
        assert!(validate_analysis(&r, &a));
    }

    #[test]
    fn two_strong_evidence_block_benign() {
        let r = report(1, [25, 30, 0, 0, 0, 0, 0, 0, 0], "backup_tool.exe");
        let a = analyze_report(&r);
        assert_ne!(a.verdict, "benign_likely");
        let mut forced = a.clone();
        forced.verdict = "benign_likely".into();
        assert!(!validate_analysis(&r, &forced));
    }

    #[test]
    fn benign_hint_is_used_at_low_level() {
        let r = report(0, [0, 0, 0, 0, 0, 0, 0, 0, 0], "backup_tool.exe");
        let a = analyze_report(&r);
        assert_eq!(a.verdict, "benign_likely");
        assert_eq!(a.benign_hypothesis, "backup");
        assert!(validate_analysis(&r, &a));
    }

    #[test]
    fn output_numbers_come_from_report() {
        let r = report(2, [10, 0, 0, 0, 0, 0, 0, 0, 0], "a.exe");
        let a = analyze_report(&r);
        assert!(validate_analysis(&r, &a));
        let mut bad = a;
        bad.summary_ko = "단계 99 사건입니다.".into();
        assert!(!validate_analysis(&r, &bad));
    }

    #[test]
    fn evidence_names_are_used() {
        let r = report(3, [50, 45, 0, 30, 0, 5, 0, 0, 0], "a.exe");
        let a = analyze_report(&r);
        assert!(a.summary_ko.contains("파일 속이 망가짐"));
        assert!(a.summary_ko.contains("미끼 파일이 바뀜"));
        assert!(a.summary_ko.contains("이름이 줄줄이 바뀜"));
        assert!(!a.summary_ko.contains("\u{ac00}\u{c871}"));
        for evidence in &a.evidence {
            assert!(!evidence.text.contains("\u{ac00}\u{c871}"));
        }
    }

    #[test]
    fn fallback_has_no_specifics() {
        let a = Analysis::fallback();
        assert_eq!(a.verdict, "unclear");
        assert!(a.summary_ko.chars().count() <= 400);
        assert!(a.next_steps.iter().all(|n| (1..=8).contains(n)));
    }
}

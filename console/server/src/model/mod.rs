pub mod client;
pub mod ground;
pub mod prompt;

use std::path::Path;

use serde_json::{json, Value};

pub use client::{ModelClient, ModelConfig};

/// llama.cpp 의 json_schema 로 보낼 RGA1 틀.
/// 항목 순서는 학습한 답과 같은 글자 순서여야 한다. 서버가 이 순서대로 쓰게 하므로, 다르면 답의 질이 떨어진다.
pub fn rga_json_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "benign_hypothesis": {"enum": [
                "none", "archive", "backup", "transcode", "cleanup", "install", "drm", "sync", "other"
            ]},
            "confidence": {"type": "integer", "minimum": 0, "maximum": 100},
            "evidence": {
                "type": "array",
                "minItems": 1,
                "maxItems": 5,
                "items": {
                    "type": "object",
                    "properties": {
                        "field": {"type": "string"},
                        "text": {"type": "string"}
                    },
                    "required": ["field", "text"],
                    "additionalProperties": false
                }
            },
            "next_steps": {
                "type": "array",
                "minItems": 1,
                "maxItems": 8,
                "items": {"type": "integer", "minimum": 1, "maximum": 8}
            },
            "schema": {"const": "RGA1"},
            "source": {"enum": ["template", "model"]},
            "summary_ko": {"type": "string", "maxLength": 400},
            "verdict": {"enum": ["ransom_likely", "benign_likely", "unclear"]}
        },
        "required": [
            "benign_hypothesis", "confidence", "evidence", "next_steps",
            "schema", "source", "summary_ko", "verdict"
        ],
        "additionalProperties": false
    })
}

fn check_line(line: &str) -> bool {
    let Ok(value) = serde_json::from_str::<Value>(line) else {
        return false;
    };
    let Some(input) = value.get("input") else {
        return false;
    };
    let Some(want_prompt) = value.get("prompt").and_then(Value::as_str) else {
        return false;
    };
    let Some(answer) = value.get("answer").and_then(Value::as_str) else {
        return false;
    };
    let Some(want_ok) = value.get("ok").and_then(Value::as_bool) else {
        return false;
    };
    let input = &prompt::normalize_rgi(input);
    let messages = prompt::build_messages(input);
    if prompt::render_chat(&messages) != want_prompt {
        return false;
    }
    let (parsed, rga, _) = ground::try_parse(answer);
    let got_ok = parsed
        && rga
            .as_ref()
            .is_some_and(|value| ground::violations(input, value).is_empty());
    got_ok == want_ok
}

/// 견본이 모두 맞으면 true. 처음 다른 줄은 그대로 찍는다.
pub fn check_analyst_file(path: &Path) -> Result<bool, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("견본 파일을 읽지 못했습니다: {e}"))?;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if !check_line(line) {
            println!("{line}");
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_has_all_fields() {
        let schema = rga_json_schema();
        let props = schema
            .get("properties")
            .and_then(Value::as_object)
            .expect("properties");
        for key in [
            "schema",
            "source",
            "verdict",
            "benign_hypothesis",
            "evidence",
            "summary_ko",
            "next_steps",
            "confidence",
        ] {
            assert!(props.contains_key(key), "{key}");
        }
        // 학습한 답은 글자 순서로 쓰였다
        let keys: Vec<&String> = props.keys().collect();
        assert!(keys.is_sorted(), "{keys:?}");
    }

    #[test]
    fn check_line_accepts_matching_row() {
        let rgi = serde_json::json!({
            "schema":"RGI1","incident_id":"abc","agent_id":"0000000000000001",
            "host":"h","os_code":"W11","wall":1,"level":0,"total":0,
            "fam":[0,0,0,0,0,0,0,0,0],"feat":[0,0,0,0,0,0,0,0,0,0,
            0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
            "timeline":[],"paths":[],"suspects":[],"cmds":[],"caps":0,"test_flag":0
        });
        let p = prompt::render_chat(&prompt::build_messages(&rgi));
        let answer = serde_json::json!({
            "schema":"RGA1","source":"model","verdict":"unclear",
            "benign_hypothesis":"other",
            "evidence":[{"field":"level","text":"단계: 0"}],
            "summary_ko":"확인 필요","next_steps":[8],"confidence":40
        })
        .to_string();
        let line = serde_json::json!({"input": rgi, "prompt": p, "answer": answer, "ok": true})
            .to_string();
        assert!(check_line(&line));
    }
}

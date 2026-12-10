//! llm/prompt.py 의 try_parse 와 llm/ground.py 의 근거 검사를 그대로 옮긴다.

use std::collections::BTreeSet;

use serde_json::Value;

use super::prompt::FEATURE_NAMES;

pub const RGA_FIELDS: [&str; 8] = [
    "schema",
    "source",
    "verdict",
    "benign_hypothesis",
    "evidence",
    "summary_ko",
    "next_steps",
    "confidence",
];

const VERDICTS: [&str; 3] = ["ransom_likely", "benign_likely", "unclear"];
const HYPOTHESES: [&str; 9] = [
    "none",
    "archive",
    "backup",
    "transcode",
    "cleanup",
    "install",
    "drm",
    "sync",
    "other",
];

fn is_int(value: &Value) -> bool {
    match value {
        Value::Bool(_) => true,
        Value::Number(number) => number.is_i64() || number.is_u64(),
        _ => false,
    }
}

fn is_int_not_bool(value: &Value) -> bool {
    matches!(value, Value::Number(number) if number.is_i64() || number.is_u64())
}

fn int_value(value: &Value) -> Option<f64> {
    match value {
        Value::Bool(flag) => Some(if *flag { 1.0 } else { 0.0 }),
        Value::Number(number) => number.as_f64(),
        _ => None,
    }
}

fn key_list(keys: &BTreeSet<&str>) -> String {
    let parts: Vec<String> = keys.iter().map(|key| format!("'{key}'")).collect();
    format!("[{}]", parts.join(", "))
}

pub fn rga_schema_errors(rga: &Value) -> Vec<String> {
    let Some(obj) = rga.as_object() else {
        return vec!["schema: 답이 객체가 아님".into()];
    };
    let mut errors = Vec::new();
    let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = RGA_FIELDS.into_iter().collect();
    if keys != expected {
        let diff: BTreeSet<&str> = keys.symmetric_difference(&expected).copied().collect();
        errors.push(format!("schema: 필드가 다름 {}", key_list(&diff)));
    }
    if obj.get("schema").and_then(Value::as_str) != Some("RGA1") {
        errors.push("schema: schema 가 RGA1 이 아님".into());
    }
    if !matches!(
        obj.get("source").and_then(Value::as_str),
        Some("template" | "model")
    ) {
        errors.push("schema: source 가 template|model 이 아님".into());
    }
    if !obj
        .get("verdict")
        .and_then(Value::as_str)
        .is_some_and(|value| VERDICTS.contains(&value))
    {
        errors.push("schema: verdict 값이 잘못됨".into());
    }
    if !obj
        .get("benign_hypothesis")
        .and_then(Value::as_str)
        .is_some_and(|value| HYPOTHESES.contains(&value))
    {
        errors.push("schema: benign_hypothesis 값이 잘못됨".into());
    }

    match obj.get("evidence").and_then(Value::as_array) {
        Some(items) if (1..=5).contains(&items.len()) => {
            for item in items {
                let Some(entry) = item.as_object() else {
                    errors.push("schema: evidence 항목은 field,text 여야 함".into());
                    continue;
                };
                if entry.len() != 2 || !entry.contains_key("field") || !entry.contains_key("text") {
                    errors.push("schema: evidence 항목은 field,text 여야 함".into());
                    continue;
                }
                if !entry.get("field").is_some_and(Value::is_string)
                    || !entry.get("text").is_some_and(Value::is_string)
                {
                    errors.push("schema: evidence field,text 는 글자여야 함".into());
                }
            }
        }
        _ => errors.push("schema: evidence 는 1..5개 목록이어야 함".into()),
    }

    match obj.get("summary_ko").and_then(Value::as_str) {
        Some(summary) if summary.chars().count() <= 400 => {}
        _ => errors.push("schema: summary_ko 는 400자까지".into()),
    }

    let steps_ok = obj
        .get("next_steps")
        .and_then(Value::as_array)
        .is_some_and(|steps| {
            (1..=8).contains(&steps.len())
                && steps.iter().all(|step| {
                    is_int_not_bool(step)
                        && step.as_i64().is_some_and(|value| (1..=8).contains(&value))
                })
        });
    if !steps_ok {
        errors.push("schema: next_steps 는 1..8 가운데 1..8개".into());
    }

    let confidence_ok = obj.get("confidence").is_some_and(|value| {
        is_int_not_bool(value)
            && value
                .as_i64()
                .is_some_and(|number| (0..=100).contains(&number))
    });
    if !confidence_ok {
        errors.push("schema: confidence 는 0..100".into());
    }
    errors
}

fn strip_fence(text: &str) -> String {
    let mut stripped = text.trim().to_string();
    if stripped.starts_with("```") {
        if let Some(newline) = stripped.find('\n') {
            stripped = stripped[newline + 1..].to_string();
        }
        let right = stripped.trim_end();
        if let Some(base) = right.strip_suffix("```") {
            stripped = base.to_string();
        }
    }
    stripped.trim().to_string()
}

pub fn try_parse(text: &str) -> (bool, Option<Value>, String) {
    let stripped = strip_fence(text);
    let Some(start) = stripped.find('{') else {
        return (false, None, "JSON 객체가 없음".into());
    };
    let Some(end) = stripped.rfind('}') else {
        return (false, None, "JSON 객체가 없음".into());
    };
    if end < start {
        return (false, None, "JSON 객체가 없음".into());
    }
    if !stripped[..start].trim().is_empty() || !stripped[end + 1..].trim().is_empty() {
        return (false, None, "JSON 밖에 다른 글이 있음".into());
    }
    let value: Value = match serde_json::from_str(&stripped[start..=end]) {
        Ok(value) => value,
        Err(exc) => return (false, None, format!("JSON 이 깨짐: {exc}")),
    };
    let errors = rga_schema_errors(&value);
    if !errors.is_empty() {
        return (false, None, errors.join("; "));
    }
    if !value.is_object() {
        return (false, None, "답이 객체가 아님".into());
    }
    (true, Some(value), String::new())
}

#[allow(dead_code)]
pub fn parse_answer(text: &str) -> Option<Value> {
    let (ok, value, _) = try_parse(text);
    if ok {
        value
    } else {
        None
    }
}

#[allow(dead_code)]
pub fn parse_rga1(text: &str) -> Result<Value, String> {
    let (ok, value, error) = try_parse(text);
    match (ok, value) {
        (true, Some(value)) => Ok(value),
        _ => Err(error),
    }
}

fn is_word(ch: char) -> bool {
    ch == '_' || ch.is_alphanumeric()
}

/// 유니코드 Nd 한 글자를 수로 바꾼다. 파이썬 \d 와 같다.
fn decimal_digit_value(ch: char) -> Option<u8> {
    let code = ch as u32;
    if (0x1D7CE..=0x1D7FF).contains(&code) {
        return Some(((code - 0x1D7CE) % 10) as u8);
    }
    let zero = match code {
        0x0030..=0x0039 => 0x0030,
        0x0660..=0x0669 => 0x0660,
        0x06F0..=0x06F9 => 0x06F0,
        0x07C0..=0x07C9 => 0x07C0,
        0x0966..=0x096F => 0x0966,
        0x09E6..=0x09EF => 0x09E6,
        0x0A66..=0x0A6F => 0x0A66,
        0x0AE6..=0x0AEF => 0x0AE6,
        0x0B66..=0x0B6F => 0x0B66,
        0x0BE6..=0x0BEF => 0x0BE6,
        0x0C66..=0x0C6F => 0x0C66,
        0x0CE6..=0x0CEF => 0x0CE6,
        0x0D66..=0x0D6F => 0x0D66,
        0x0DE6..=0x0DEF => 0x0DE6,
        0x0E50..=0x0E59 => 0x0E50,
        0x0ED0..=0x0ED9 => 0x0ED0,
        0x0F20..=0x0F29 => 0x0F20,
        0x1040..=0x1049 => 0x1040,
        0x1090..=0x1099 => 0x1090,
        0x17E0..=0x17E9 => 0x17E0,
        0x1810..=0x1819 => 0x1810,
        0x1946..=0x194F => 0x1946,
        0x19D0..=0x19D9 => 0x19D0,
        0x1A80..=0x1A89 => 0x1A80,
        0x1A90..=0x1A99 => 0x1A90,
        0x1B50..=0x1B59 => 0x1B50,
        0x1BB0..=0x1BB9 => 0x1BB0,
        0x1C40..=0x1C49 => 0x1C40,
        0x1C50..=0x1C59 => 0x1C50,
        0xA620..=0xA629 => 0xA620,
        0xA8D0..=0xA8D9 => 0xA8D0,
        0xA900..=0xA909 => 0xA900,
        0xA9D0..=0xA9D9 => 0xA9D0,
        0xA9F0..=0xA9F9 => 0xA9F0,
        0xAA50..=0xAA59 => 0xAA50,
        0xABF0..=0xABF9 => 0xABF0,
        0xFF10..=0xFF19 => 0xFF10,
        0x104A0..=0x104A9 => 0x104A0,
        0x10D30..=0x10D39 => 0x10D30,
        0x11066..=0x1106F => 0x11066,
        0x110F0..=0x110F9 => 0x110F0,
        0x11136..=0x1113F => 0x11136,
        0x111D0..=0x111D9 => 0x111D0,
        0x112F0..=0x112F9 => 0x112F0,
        0x11450..=0x11459 => 0x11450,
        0x114D0..=0x114D9 => 0x114D0,
        0x11650..=0x11659 => 0x11650,
        0x116C0..=0x116C9 => 0x116C0,
        0x11730..=0x11739 => 0x11730,
        0x118E0..=0x118E9 => 0x118E0,
        0x11950..=0x11959 => 0x11950,
        0x11C50..=0x11C59 => 0x11C50,
        0x11D50..=0x11D59 => 0x11D50,
        0x11DA0..=0x11DA9 => 0x11DA0,
        0x11F50..=0x11F59 => 0x11F50,
        0x16A60..=0x16A69 => 0x16A60,
        0x16AC0..=0x16AC9 => 0x16AC0,
        0x16B50..=0x16B59 => 0x16B50,
        0x1E140..=0x1E149 => 0x1E140,
        0x1E2F0..=0x1E2F9 => 0x1E2F0,
        0x1E4F0..=0x1E4F9 => 0x1E4F0,
        0x1E950..=0x1E959 => 0x1E950,
        0x1FBF0..=0x1FBF9 => 0x1FBF0,
        _ => return None,
    };
    Some((code - zero) as u8)
}

fn push_number(chars: &[char], start: usize, end: usize, out: &mut Vec<f64>) {
    let mut text = String::new();
    for ch in &chars[start..end] {
        match decimal_digit_value(*ch) {
            Some(value) => text.push((b'0' + value) as char),
            None => text.push(*ch),
        }
    }
    if let Ok(value) = text.parse::<f64>() {
        out.push(value);
    }
}

fn numbers_in_text(text: &str) -> Vec<f64> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let lookbehind_ok = i == 0 || (!is_word(chars[i - 1]) && chars[i - 1] != '.');
        if lookbehind_ok {
            let start = i;
            let mut j = i;
            if chars[j] == '-' {
                j += 1;
            }
            let digit_start = j;
            while j < chars.len() && decimal_digit_value(chars[j]).is_some() {
                j += 1;
            }
            if j > digit_start {
                if j + 1 < chars.len()
                    && chars[j] == '.'
                    && decimal_digit_value(chars[j + 1]).is_some()
                {
                    j += 1;
                    while j < chars.len() && decimal_digit_value(chars[j]).is_some() {
                        j += 1;
                    }
                }
                push_number(&chars, start, j, &mut out);
                i = j;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn is_path_stop(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '"' | '\'' | '<' | '>' | '|')
}

fn path_candidates(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 2 < chars.len() {
        if chars[i].is_ascii_alphabetic() && chars[i + 1] == ':' && chars[i + 2] == '\\' {
            let mut j = i + 3;
            while j < chars.len() && !is_path_stop(chars[j]) {
                j += 1;
            }
            out.push(chars[i..j].iter().collect());
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

fn is_file_class(ch: char) -> bool {
    !ch.is_whitespace() && !matches!(ch, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
}

fn file_candidates(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if is_file_class(chars[i]) {
            let mut j = i;
            while j < chars.len() && is_file_class(chars[j]) {
                j += 1;
            }
            let mut k = j;
            let mut found = None;
            while k > i + 1 {
                k -= 1;
                if chars[k] != '.' {
                    continue;
                }
                let start = k + 1;
                let mut end = start;
                while end < chars.len() && end < start + 8 && chars[end].is_ascii_alphanumeric() {
                    end += 1;
                }
                if end > start {
                    found = Some((i, end));
                    break;
                }
            }
            if let Some((start, end)) = found {
                out.push(chars[start..end].iter().collect());
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn name_candidates(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for candidate in path_candidates(text)
        .into_iter()
        .chain(file_candidates(text))
    {
        let trimmed = candidate.trim_end_matches(['.', ',', ';', ':', '!', '?']);
        if !trimmed.is_empty() {
            found.push(trimmed.to_string());
        }
    }
    found
}

fn collect_numbers(value: &Value, out: &mut Vec<f64>) {
    match value {
        Value::Bool(_) | Value::Null => {}
        Value::Number(number) => {
            if let Some(value) = number.as_f64() {
                out.push(value);
            }
        }
        Value::String(text) => out.extend(numbers_in_text(text)),
        Value::Object(map) => {
            for (key, item) in map {
                out.extend(numbers_in_text(key));
                collect_numbers(item, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_numbers(item, out);
            }
        }
    }
}

fn collect_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(text) => out.push(text.clone()),
        Value::Object(map) => {
            for item in map.values() {
                collect_strings(item, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_strings(item, out);
            }
        }
        _ => {}
    }
}

fn basename(path: &str) -> String {
    let normalized = path.replace('/', "\\");
    normalized
        .rsplit('\\')
        .next()
        .unwrap_or(normalized.as_str())
        .to_string()
}

fn py_str(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Null => "None".into(),
        Value::Number(number) => {
            if number.is_i64() {
                number.as_i64().unwrap_or_default().to_string()
            } else if number.is_u64() {
                number.as_u64().unwrap_or_default().to_string()
            } else {
                super::prompt::format_python_float(number.as_f64().unwrap_or_default())
            }
        }
        Value::Array(_) | Value::Object(_) => value.to_string(),
    }
}

fn parse_index(text: &str) -> Option<i64> {
    let trimmed = text.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    let (sign, start) = match chars.first() {
        Some('+') => (1i64, 1),
        Some('-') => (-1i64, 1),
        _ => (1i64, 0),
    };
    if start >= chars.len() {
        return None;
    }
    let mut value = 0i64;
    for ch in &chars[start..] {
        let digit = decimal_digit_value(*ch)? as i64;
        value = value.checked_mul(10)?.checked_add(digit)?;
    }
    sign.checked_mul(value)
}

fn resolve_field<'a>(rgi: &'a Value, field: &str) -> Option<(&'static str, &'a Value)> {
    if let Some(name) = field.strip_prefix("feat.") {
        let index = FEATURE_NAMES
            .iter()
            .position(|candidate| *candidate == name)?;
        let feat = rgi.get("feat")?.as_array()?;
        if feat.len() != 40 {
            return None;
        }
        return Some(("number", feat.get(index)?));
    }
    if let Some(rest) = field.strip_prefix("fam.F") {
        if rest.is_empty() || !rest.chars().all(|ch| decimal_digit_value(ch).is_some()) {
            return None;
        }
        let n = parse_index(rest)?;
        if n < 0 {
            return None;
        }
        let n = n as usize;
        let fam = rgi.get("fam")?.as_array()?;
        if fam.len() != 9 || !(1..=9).contains(&n) {
            return None;
        }
        return Some(("number", fam.get(n - 1)?));
    }
    if let Some(rest) = field.strip_prefix("paths[") {
        let inside = rest.strip_suffix(']')?;
        let index = parse_index(inside)?;
        if index < 0 {
            return None;
        }
        let paths = rgi.get("paths")?.as_array()?;
        return Some(("path", paths.get(index as usize)?));
    }
    if let Some(rest) = field.strip_prefix("suspects[") {
        let (index_text, key) = rest.split_once(']')?;
        let key = key.strip_prefix('.')?;
        if !matches!(key, "image" | "pid" | "age_s" | "wr_kbps" | "loc") {
            return None;
        }
        let index = parse_index(index_text)?;
        if index < 0 {
            return None;
        }
        let suspects = rgi.get("suspects")?.as_array()?;
        let item = suspects.get(index as usize)?.as_object()?;
        let value = item.get(key)?;
        return Some((if key == "image" { "image" } else { "number" }, value));
    }
    if let Some(rest) = field.strip_prefix("cmds[") {
        let inside = rest.strip_suffix(']')?;
        let index = parse_index(inside)?;
        if index < 0 {
            return None;
        }
        let cmds = rgi.get("cmds")?.as_array()?;
        return Some(("cmd", cmds.get(index as usize)?));
    }
    if let Some(rest) = field.strip_prefix("timeline[") {
        let (index_text, key) = rest.split_once(']')?;
        if !matches!(key, ".dt_ms" | ".level") {
            return None;
        }
        let index = parse_index(index_text)?;
        if index < 0 {
            return None;
        }
        let timeline = rgi.get("timeline")?.as_array()?;
        let item = timeline.get(index as usize)?.as_object()?;
        return Some(("number", item.get(&key[1..])?));
    }
    if matches!(field, "level" | "total" | "caps" | "test_flag") {
        return Some(("number", rgi.get(field)?));
    }
    if matches!(
        field,
        "host" | "os_code" | "wall" | "incident_id" | "agent_id" | "schema"
    ) {
        return Some(("text", rgi.get(field)?));
    }
    None
}

fn field_consistent(kind: &str, expected: &Value, text: &str) -> bool {
    match kind {
        "number" => match expected {
            Value::Number(number) => number
                .as_f64()
                .is_some_and(|value| numbers_in_text(text).contains(&value)),
            _ => false,
        },
        "path" | "image" => {
            let value = py_str(expected);
            text.contains(&value) || text.contains(&basename(&value))
        }
        "cmd" => text.contains(&py_str(expected)),
        _ => text.contains(&py_str(expected)),
    }
}

fn has_number(numbers: &[f64], value: f64) -> bool {
    numbers.contains(&value)
}

fn format_g(value: f64) -> String {
    if value == 0.0 {
        return "0".into();
    }
    let abs = value.abs();
    if !(1e-4..1e6).contains(&abs) {
        let scientific = format!("{:e}", value);
        if let Some((mantissa, exponent)) = scientific.split_once('e') {
            let exponent: i32 = exponent.parse().unwrap_or(0);
            let sign = if exponent < 0 { '-' } else { '+' };
            return format!("{mantissa}e{sign}{:02}", exponent.abs());
        }
        return scientific;
    }
    let mut text = format!("{value:.6}");
    while text.contains('.') && text.ends_with('0') {
        text.pop();
    }
    if text.ends_with('.') {
        text.pop();
    }
    text
}

pub fn check(rgi: &Value, rga: &Value) -> Vec<String> {
    let mut violations = rga_schema_errors(rga);
    if !violations.is_empty() || !rga.is_object() {
        return violations;
    }
    let mut input_numbers = Vec::new();
    collect_numbers(rgi, &mut input_numbers);
    let mut parts = Vec::new();
    collect_strings(rgi, &mut parts);
    let blob = parts.join("\n").to_lowercase();

    let verdict = rga.get("verdict").and_then(Value::as_str);
    if let Some(fam) = rgi.get("fam").and_then(Value::as_array) {
        if fam.len() == 9 && fam.iter().all(is_int) {
            let strong = fam
                .iter()
                .take(5)
                .filter(|value| int_value(value).is_some_and(|number| number >= 25.0))
                .count();
            let level_three = rgi
                .get("level")
                .and_then(Value::as_f64)
                .is_some_and(|level| level == 3.0);
            if (level_three || strong >= 2) && verdict == Some("benign_likely") {
                violations.push("rule: 강한 증거인데 benign_likely".into());
            }
        }
    }

    if let Some(evidence) = rga.get("evidence").and_then(Value::as_array) {
        for item in evidence {
            let Some(entry) = item.as_object() else {
                continue;
            };
            let (Some(field), Some(text)) = (
                entry.get("field").and_then(Value::as_str),
                entry.get("text").and_then(Value::as_str),
            ) else {
                continue;
            };
            match resolve_field(rgi, field) {
                None => violations.push(format!("field: 입력에 없는 근거 {field}")),
                Some((kind, expected)) => {
                    if !field_consistent(kind, expected, text) {
                        let short: String = text.chars().take(60).collect();
                        violations.push(format!("field: {field} 의 값과 다른 근거 {short}"));
                    }
                    for number in numbers_in_text(text) {
                        if !has_number(&input_numbers, number) {
                            violations.push(format!("number: 입력에 없는 수 {}", format_g(number)));
                        }
                    }
                    for name in name_candidates(text) {
                        if !blob.contains(&name.to_lowercase()) {
                            violations.push(format!("name: 입력에 없는 이름 {name}"));
                        }
                    }
                }
            }
        }
    }

    if let Some(summary) = rga.get("summary_ko").and_then(Value::as_str) {
        for number in numbers_in_text(summary) {
            if !has_number(&input_numbers, number) {
                violations.push(format!("number: 입력에 없는 수 {}", format_g(number)));
            }
        }
        for name in name_candidates(summary) {
            if !blob.contains(&name.to_lowercase()) {
                violations.push(format!("name: 입력에 없는 이름 {name}"));
            }
        }
    }
    violations
}

pub fn violations(rgi: &Value, rga: &Value) -> Vec<String> {
    check(rgi, rga)
}

#[allow(dead_code)]
pub fn check_grounding(rgi: &Value, rga: &Value) -> Vec<String> {
    check(rgi, rga)
}

#[allow(dead_code)]
pub fn count_invented(items: &[String]) -> usize {
    items
        .iter()
        .filter(|item| item.starts_with("number:") || item.starts_with("name:"))
        .count()
}

#[allow(dead_code)]
pub fn invented(rgi: &Value, rga: &Value) -> usize {
    count_invented(&check(rgi, rga))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rgi() -> Value {
        json!({
            "schema":"RGI1","incident_id":"1a2b3c4d","agent_id":"0000000000000001",
            "host":"회계-PC3","os_code":51,"wall":1000,"level":3,"total":130,
            "fam":[50,45,0,30,0,5,0,0,0],
            "feat":[0,0,0,0,0,0,0,0,12,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],
            "timeline":[{"dt_ms":0,"level":1}],
            "paths":["C:\\Users\\%U%\\문서\\예산.xlsx"],
            "suspects":[{"image":"a.exe","pid":7,"age_s":20,"wr_kbps":900,"loc":4}],
            "cmds":["C:\\Windows\\notepad.exe"],"caps":33,"test_flag":1
        })
    }

    fn good() -> Value {
        json!({
            "schema":"RGA1","source":"model","verdict":"ransom_likely",
            "benign_hypothesis":"none",
            "evidence":[{"field":"fam.F1","text":"F1=50"},{"field":"paths[0]","text":"기록된 경로: C:\\Users\\%U%\\문서\\예산.xlsx"}],
            "summary_ko":"회계-PC3에서 단계 3 사건입니다.","next_steps":[1,2,7],"confidence":90
        })
    }

    #[test]
    fn parses_plain_and_fenced() {
        let good = good();
        let text = good.to_string();
        assert!(try_parse(&text).0);
        assert!(try_parse(&format!("```json\n{text}\n```")).0);
        assert!(try_parse("").1.is_none());
        assert!(try_parse("{").1.is_none());
        assert!(try_parse("not json").1.is_none());
        assert!(try_parse(&format!("{text} trailing")).1.is_none());
        assert!(try_parse(&format!("{text}{text}")).1.is_none());
    }

    #[test]
    fn schema_rejects_extra_and_missing() {
        let mut extra = good();
        extra["level"] = json!(0);
        assert!(!rga_schema_errors(&extra).is_empty());
        let mut missing = good();
        missing.as_object_mut().expect("obj").remove("confidence");
        assert!(!rga_schema_errors(&missing).is_empty());
        let mut empty = good();
        empty["evidence"] = json!([]);
        assert!(!rga_schema_errors(&empty).is_empty());
        let mut many = good();
        let item = json!({"field":"level","text":"1"});
        many["evidence"] = Value::Array(vec![item; 6]);
        assert!(!rga_schema_errors(&many).is_empty());
        let mut step = good();
        step["next_steps"] = json!([9]);
        assert!(!rga_schema_errors(&step).is_empty());
        let mut confidence = good();
        confidence["confidence"] = json!(true);
        assert!(!rga_schema_errors(&confidence).is_empty());
        let mut long = good();
        long["summary_ko"] = json!("가".repeat(401));
        assert!(!rga_schema_errors(&long).is_empty());
    }

    #[test]
    fn grounding_accepts_reference_values() {
        assert_eq!(check(&rgi(), &good()), Vec::<String>::new());
    }

    #[test]
    fn grounding_rejects_invented_number_and_name() {
        let mut answer = good();
        answer["summary_ko"] = json!("파일 918273개가 바뀌었습니다.");
        assert!(check(&rgi(), &answer)
            .iter()
            .any(|item| item.starts_with("number:")));
        let mut answer = good();
        answer["summary_ko"] = json!("evilcorp77.exe 가 했습니다.");
        assert!(check(&rgi(), &answer)
            .iter()
            .any(|item| item.starts_with("name:")));
    }

    #[test]
    fn grounding_checks_field_and_rule() {
        let mut answer = good();
        answer["evidence"][0]["field"] = json!("paths[19]");
        assert!(check(&rgi(), &answer)
            .iter()
            .any(|item| item.starts_with("field:")));
        let mut answer = good();
        answer["verdict"] = json!("benign_likely");
        assert!(check(&rgi(), &answer)
            .iter()
            .any(|item| item.starts_with("rule:")));
    }

    #[test]
    fn number_scan_respects_lookbehind() {
        assert_eq!(numbers_in_text("mm_60=23"), vec![23.0]);
        assert_eq!(numbers_in_text("a1.5"), Vec::<f64>::new());
        assert_eq!(numbers_in_text("x -1.5"), vec![-1.5]);
        assert_eq!(numbers_in_text("v1.2.3"), Vec::<f64>::new());
        assert_eq!(numbers_in_text("a 1.5"), vec![1.5]);
        assert_eq!(numbers_in_text("１２３"), vec![123.0]);
        assert_eq!(numbers_in_text("٣"), vec![3.0]);
        assert_eq!(numbers_in_text("²"), Vec::<f64>::new());
    }

    #[test]
    fn name_scan_matches_reference_patterns() {
        let names = name_candidates("C:\\Users\\%U%\\a.txt 와 evilcorp77.exe, mm_60=23");
        assert!(names.iter().any(|name| name == "C:\\Users\\%U%\\a.txt"));
        assert!(names.iter().any(|name| name == "evilcorp77.exe"));
    }
}

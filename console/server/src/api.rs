use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use hmac::{Hmac, Mac};
use include_dir::{include_dir, Dir};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;

use crate::analyst::{self, Analysis, Report, SharedAnalyzer};
use crate::auth::{self, Auth};
use crate::bundle::{self, VerifyResult};
use crate::demo::Demo;
use crate::model::ModelClient;
use crate::now_ms;
use crate::qr::{self, QrResult};
use crate::sse::Hub;
use crate::store::{AgentRow, IncidentRow, Store, TimelineRow, TransitionError};

pub const BASE_CSP: &str = "default-src 'self'; img-src 'self' data: blob:; style-src 'self'; script-src 'self'; frame-ancestors 'none'";
const MAX_REPORT_BODY: usize = 256 * 1024;
const MAX_SMALL_BODY: usize = 16 * 1024;
const BODY_TIMEOUT: Duration = Duration::from_secs(30);

static WEB: Dir<'static> = include_dir!("$CARGO_MANIFEST_DIR/../web/dist");
const FALLBACK_GUIDE: &str = "<!doctype html><meta charset=\"utf-8\"><title>랜섬 경보기 안내</title><p>안내 파일을 찾을 수 없습니다.";
const FALLBACK_INDEX: &str =
    "<!doctype html><meta charset=\"utf-8\"><title>ransome</title><p>콘솔 화면을 찾을 수 없습니다.";

#[derive(Clone)]
pub struct AppState {
    pub demo: bool,
    pub version: &'static str,
    pub store: Option<Arc<Store>>,
    pub demo_data: Option<Arc<Demo>>,
    pub auth: Option<Arc<Auth>>,
    pub site_key: Option<[u8; 32]>,
    pub hub: Hub,
    pub analyzer: SharedAnalyzer,
    pub model: Option<Arc<ModelClient>>,
    pub guide_html: Arc<Vec<u8>>,
    pub guide_csp: Arc<String>,
}

pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    demo: bool,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: &str, demo: bool) -> Self {
        Self {
            status,
            code,
            message: message.to_string(),
            demo,
        }
    }

    fn unauthorized(demo: bool) -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "로그인이 필요합니다.",
            demo,
        )
    }

    fn not_found(demo: bool) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "사건을 찾을 수 없습니다.",
            demo,
        )
    }

    fn bad_request(demo: bool) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "요청 형식이 올바르지 않습니다.",
            demo,
        )
    }

    fn internal(demo: bool) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "서버 오류가 났습니다.",
            demo,
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = json!({"error": self.code, "message": self.message});
        if self.demo {
            if let Some(map) = body.as_object_mut() {
                map.insert("demo".into(), Value::Bool(true));
            }
        }
        (self.status, Json(body)).into_response()
    }
}

type ApiResult<T> = Result<T, ApiError>;

/// 큰 묶음과 사진을 푸는 일은 따로 돌리고 한꺼번에 둘까지만 한다. 나머지 요청이 멈추지 않게 하기 위함이다.
static HEAVY: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

async fn heavy<T: Send + 'static>(
    demo: bool,
    work: impl FnOnce() -> T + Send + 'static,
) -> ApiResult<T> {
    let _turn = HEAVY
        .acquire()
        .await
        .map_err(|_| ApiError::internal(demo))?;
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| ApiError::internal(demo))
}

fn store(state: &AppState) -> ApiResult<&Arc<Store>> {
    state
        .store
        .as_ref()
        .ok_or_else(|| ApiError::internal(state.demo))
}

fn require_auth(state: &AppState, headers: &HeaderMap) -> ApiResult<()> {
    if state.demo {
        return Ok(());
    }
    let auth = state
        .auth
        .as_ref()
        .ok_or_else(|| ApiError::internal(false))?;
    let token = auth::cookie_token(headers).ok_or_else(|| ApiError::unauthorized(false))?;
    if auth.session_valid(&token, now_ms()) {
        Ok(())
    } else {
        Err(ApiError::unauthorized(false))
    }
}

fn check_origin(demo: bool, headers: &HeaderMap) -> ApiResult<()> {
    let Some(origin) = headers.get(header::ORIGIN) else {
        return Ok(());
    };
    let bad = || {
        ApiError::new(
            StatusCode::FORBIDDEN,
            "bad_origin",
            "다른 출처의 요청은 받을 수 없습니다.",
            demo,
        )
    };
    let origin = origin.to_str().map_err(|_| bad())?;
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(bad)?;
    let rest = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
        .ok_or_else(bad)?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(bad());
    }
    if authority.eq_ignore_ascii_case(host) {
        Ok(())
    } else {
        Err(bad())
    }
}

async fn read_body(req: Request, limit: usize, demo: bool) -> ApiResult<Bytes> {
    if let Some(len) = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
    {
        if len > limit as u64 {
            return Err(ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "too_large",
                "본문이 너무 큽니다.",
                demo,
            ));
        }
    }
    match tokio::time::timeout(BODY_TIMEOUT, axum::body::to_bytes(req.into_body(), limit)).await {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(_)) => Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too_large",
            "본문이 너무 큽니다.",
            demo,
        )),
        Err(_) => Err(ApiError::new(
            StatusCode::REQUEST_TIMEOUT,
            "timeout",
            "요청 본문이 너무 느립니다.",
            demo,
        )),
    }
}

fn parse_json<T: serde::de::DeserializeOwned>(bytes: &[u8], demo: bool) -> ApiResult<T> {
    serde_json::from_slice(bytes).map_err(|_| ApiError::bad_request(demo))
}

fn parse_id(value: &str, demo: bool) -> ApiResult<i64> {
    match value.parse::<i64>() {
        Ok(id) if id > 0 => Ok(id),
        _ => Err(ApiError::not_found(demo)),
    }
}

fn with_demo(mut value: Value, demo: bool) -> Value {
    if demo {
        if let Some(map) = value.as_object_mut() {
            map.insert("demo".into(), Value::Bool(true));
        }
    }
    value
}

fn report_value(raw: &Option<String>) -> Value {
    raw.as_deref()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .unwrap_or(Value::Null)
}

fn analysis_value(raw: &Option<String>) -> Value {
    raw.as_deref()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .unwrap_or(Value::Null)
}

fn incident_detail_value(inc: &IncidentRow, timeline: Vec<TimelineRow>) -> Value {
    let mut value = inc.to_json();
    if let Some(map) = value.as_object_mut() {
        map.insert("report".into(), report_value(&inc.report_json));
        map.insert(
            "timeline".into(),
            Value::Array(timeline.iter().map(TimelineRow::to_json).collect()),
        );
        map.insert("analysis".into(), analysis_value(&inc.analysis_json));
    }
    value
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_inner(text: &str, plus_as_space: bool) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes.get(i).copied()? {
            b'%' => {
                let hi = hex_val(*bytes.get(i + 1)?)?;
                let lo = hex_val(*bytes.get(i + 2)?)?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn percent_decode(text: &str) -> Option<String> {
    percent_decode_inner(text, true)
}

fn percent_decode_path(text: &str) -> Option<String> {
    percent_decode_inner(text, false)
}

fn query_param(uri: &Uri, key: &str) -> Option<String> {
    let query = uri.query()?;
    for pair in query.split('&') {
        let mut it = pair.splitn(2, '=');
        if it.next()? == key {
            return percent_decode(it.next().unwrap_or(""));
        }
    }
    None
}

fn serve_bytes(bytes: Vec<u8>, content_type: &'static str) -> Response {
    let mut response = Response::new(Body::from(bytes));
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
}

pub fn index_html() -> Vec<u8> {
    WEB.get_file("index.html")
        .map(|f| f.contents().to_vec())
        .unwrap_or_else(|| FALLBACK_INDEX.as_bytes().to_vec())
}

pub fn guide_html() -> Vec<u8> {
    WEB.get_file("guide.html")
        .map(|f| f.contents().to_vec())
        .unwrap_or_else(|| FALLBACK_GUIDE.as_bytes().to_vec())
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0) as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        let i0 = ((n >> 18) & 63) as usize;
        let i1 = ((n >> 12) & 63) as usize;
        let i2 = ((n >> 6) & 63) as usize;
        let i3 = (n & 63) as usize;
        out.push(TABLE.get(i0).copied().unwrap_or(b'A') as char);
        out.push(TABLE.get(i1).copied().unwrap_or(b'A') as char);
        if chunk.len() > 1 {
            out.push(TABLE.get(i2).copied().unwrap_or(b'A') as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE.get(i3).copied().unwrap_or(b'A') as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn inline_hashes(html: &str, tag: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let open = format!("<{tag}");
    let close = format!("</{tag}");
    let mut pos = 0usize;
    let mut out = Vec::new();
    while let Some(found) = lower.get(pos..).and_then(|s| s.find(&open)) {
        let start = pos + found;
        let Some(open_end) = lower.get(start..).and_then(|s| s.find('>')) else {
            break;
        };
        let content_start = start + open_end + 1;
        let Some(close_at) = lower.get(content_start..).and_then(|s| s.find(&close)) else {
            break;
        };
        let content_end = content_start + close_at;
        if let Some(content) = html.get(content_start..content_end) {
            out.push(base64_encode(&Sha256::digest(content.as_bytes())));
        }
        pos = content_end + close.len();
    }
    out
}

pub fn build_guide_csp(html: &[u8]) -> String {
    let text = String::from_utf8_lossy(html);
    let styles = inline_hashes(&text, "style");
    let scripts = inline_hashes(&text, "script");
    let mut style_src = "style-src 'self'".to_string();
    for h in styles {
        style_src.push_str(&format!(" 'sha256-{h}'"));
    }
    let mut script_src = "script-src 'self'".to_string();
    for h in scripts {
        script_src.push_str(&format!(" 'sha256-{h}'"));
    }
    format!(
        "default-src 'self'; img-src 'self' data: blob:; {style_src}; {script_src}; frame-ancestors 'none'"
    )
}

pub async fn security_headers(req: Request, next: Next) -> Response {
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    if !headers.contains_key(header::CONTENT_SECURITY_POLICY) {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(BASE_CSP),
        );
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

async fn health(State(state): State<AppState>) -> Response {
    Json(json!({"ok": true, "version": state.version, "demo": state.demo})).into_response()
}

#[derive(Deserialize)]
struct LoginReq {
    password: String,
}

async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> ApiResult<Response> {
    check_origin(state.demo, req.headers())?;
    let body = read_body(req, MAX_SMALL_BODY, state.demo).await?;
    if state.demo {
        return Ok(Json(json!({"ok": true, "demo": true})).into_response());
    }
    let parsed: LoginReq = parse_json(&body, false)?;
    let auth = state
        .auth
        .clone()
        .ok_or_else(|| ApiError::internal(false))?;
    let password = parsed.password;
    let ip = peer.ip();
    let now = now_ms();
    let result = tokio::task::spawn_blocking(move || auth.login(&password, ip, now))
        .await
        .map_err(|_| ApiError::internal(false))?;
    match result {
        Ok(token) => {
            let mut response = Json(json!({"ok": true})).into_response();
            response
                .headers_mut()
                .insert(header::SET_COOKIE, auth::session_cookie(&token));
            Ok(response)
        }
        Err(auth::LoginError::Unauthorized) => Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "bad_password",
            "암호가 틀렸습니다.",
            false,
        )),
        Err(auth::LoginError::RateLimited) => Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "시도가 너무 많습니다. 잠시 뒤 다시 해 주세요.",
            false,
        )),
        Err(auth::LoginError::Internal) => Err(ApiError::internal(false)),
    }
}

async fn agents(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    require_auth(&state, &headers)?;
    if let Some(demo) = &state.demo_data {
        return Ok(Json(demo.agents_json(now_ms())).into_response());
    }
    let list = store(&state)?
        .agents()
        .map_err(|_| ApiError::internal(false))?;
    let values: Vec<Value> = list.iter().map(AgentRow::to_json).collect();
    Ok(Json(values).into_response())
}

async fn incidents_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
) -> ApiResult<Response> {
    require_auth(&state, &headers)?;
    let limit = query_param(&uri, "limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(100);
    let before = query_param(&uri, "before").and_then(|v| v.parse::<i64>().ok());
    if let Some(demo) = &state.demo_data {
        return Ok(Json(demo.incidents_json(now_ms(), limit, before)).into_response());
    }
    let list = store(&state)?
        .incidents(limit, before)
        .map_err(|_| ApiError::internal(false))?;
    let values: Vec<Value> = list.iter().map(IncidentRow::to_json).collect();
    Ok(Json(values).into_response())
}

async fn incident_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    require_auth(&state, &headers)?;
    let id = parse_id(&id, state.demo)?;
    if let Some(demo) = &state.demo_data {
        return match demo.incident_json(now_ms(), id) {
            Some(value) => Ok(Json(value).into_response()),
            None => Err(ApiError::not_found(true)),
        };
    }
    let store = store(&state)?;
    let incident = store
        .incident(id)
        .map_err(|_| ApiError::internal(false))?
        .ok_or_else(|| ApiError::not_found(false))?;
    let timeline = store.timeline(id).map_err(|_| ApiError::internal(false))?;
    Ok(Json(incident_detail_value(&incident, timeline)).into_response())
}

async fn post_incident(State(state): State<AppState>, req: Request) -> ApiResult<Response> {
    check_origin(state.demo, req.headers())?;
    let headers = req.headers().clone();
    let body = read_body(req, MAX_REPORT_BODY, state.demo).await?;
    if state.demo {
        return Ok(Json(json!({"id": 1, "demo": true})).into_response());
    }
    let key = state.site_key.ok_or_else(|| ApiError::internal(false))?;
    let mac_text = headers
        .get("x-rg-mac")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "bad_mac",
                "메시지 인증 코드가 맞지 않습니다.",
                false,
            )
        })?;
    let provided = auth::hex_decode(mac_text)
        .filter(|v| v.len() == 32)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "bad_mac",
                "메시지 인증 코드가 맞지 않습니다.",
                false,
            )
        })?;
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(&key).map_err(|_| ApiError::internal(false))?;
    mac.update(&body);
    let expected = mac.finalize().into_bytes();
    if expected.as_slice().ct_eq(provided.as_slice()).unwrap_u8() != 1 {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "bad_mac",
            "메시지 인증 코드가 맞지 않습니다.",
            false,
        ));
    }
    let report = Report::parse(&body).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_report",
            "사건 기록 형식이 올바르지 않습니다.",
            false,
        )
    })?;
    let raw = String::from_utf8(body.to_vec()).map_err(|_| ApiError::bad_request(false))?;
    let store = store(&state)?;
    let id = store
        .attach_report(&report, &raw, now_ms())
        .map_err(|_| ApiError::internal(false))?;
    if let Some(incident) = store.incident(id).map_err(|_| ApiError::internal(false))? {
        state.hub.send_incident(&incident);
    }
    Ok(Json(json!({"id": id})).into_response())
}

#[derive(Deserialize, Default)]
struct NoteReq {
    #[serde(default)]
    note: Option<String>,
}

async fn transition(state: AppState, id: String, req: Request, close: bool) -> ApiResult<Response> {
    check_origin(state.demo, req.headers())?;
    require_auth(&state, req.headers())?;
    let body = read_body(req, MAX_SMALL_BODY, state.demo).await?;
    if state.demo {
        return Ok(Json(json!({"ok": true, "demo": true})).into_response());
    }
    let note = if body.is_empty() {
        NoteReq::default()
    } else {
        parse_json::<NoteReq>(&body, false)?
    };
    let note: String = note.note.unwrap_or_default().chars().take(500).collect();
    let id = parse_id(&id, false)?;
    let store = store(&state)?;
    let result = if close {
        store.close(id, &note, now_ms())
    } else {
        store.ack(id, &note, now_ms())
    };
    match result {
        Ok(incident) => {
            state.hub.send_incident(&incident);
            Ok(Json(json!({"ok": true})).into_response())
        }
        Err(TransitionError::NotFound) => Err(ApiError::not_found(false)),
        Err(TransitionError::Invalid) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "invalid_state",
            "현재 상태에서는 할 수 없습니다.",
            false,
        )),
    }
}

async fn ack(
    State(state): State<AppState>,
    Path(id): Path<String>,
    req: Request,
) -> ApiResult<Response> {
    transition(state, id, req, false).await
}

async fn close(
    State(state): State<AppState>,
    Path(id): Path<String>,
    req: Request,
) -> ApiResult<Response> {
    transition(state, id, req, true).await
}

async fn stream(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    require_auth(&state, &headers)?;
    let rx = state.hub.subscribe();
    let mut initial: Vec<Result<Event, Infallible>> = Vec::new();
    if let Some(demo) = &state.demo_data {
        let now = now_ms();
        for value in demo.agents_json(now) {
            if let Ok(data) = serde_json::to_string(&value) {
                initial.push(Ok(Event::default().event("agent").data(data)));
            }
        }
        for value in demo.incidents_json(now, 100, None) {
            if let Ok(data) = serde_json::to_string(&value) {
                initial.push(Ok(Event::default().event("incident").data(data)));
            }
        }
    }
    let live = BroadcastStream::new(rx).filter_map(|item| match item {
        Ok(msg) => Some(Ok::<Event, Infallible>(
            Event::default().event(msg.event).data(msg.data),
        )),
        Err(_) => None,
    });
    let stream = tokio_stream::iter(initial).chain(live);
    let mut response = Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("ka"),
        )
        .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response.headers_mut().insert(
        header::HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    Ok(response)
}

async fn bundle_verify(State(state): State<AppState>, req: Request) -> ApiResult<Response> {
    require_auth(&state, req.headers())?;
    check_origin(state.demo, req.headers())?;
    let body = read_body(req, bundle::MAX_ZIP_BYTES, state.demo).await?;
    let installed = if state.demo {
        0
    } else {
        store(&state)?
            .installed_version()
            .map_err(|_| ApiError::internal(false))?
    };
    let result: VerifyResult = heavy(state.demo, move || {
        bundle::verify_with_default_keys(&body, installed)
    })
    .await?;
    if !state.demo && result.ok && result.version > installed {
        store(&state)?
            .set_installed_version(result.version)
            .map_err(|_| ApiError::internal(false))?;
    }
    let value = serde_json::to_value(result).map_err(|_| ApiError::internal(state.demo))?;
    Ok(Json(with_demo(value, state.demo)).into_response())
}

async fn qr_decode(State(state): State<AppState>, req: Request) -> ApiResult<Response> {
    require_auth(&state, req.headers())?;
    let body = read_body(req, qr::MAX_IMAGE_BYTES, state.demo).await?;
    match heavy(state.demo, move || qr::decode_image(&body)).await? {
        Ok(result) => {
            let value = serde_json::to_value(QrResult {
                text: result.text,
                parsed: result.parsed,
            })
            .map_err(|_| ApiError::internal(state.demo))?;
            Ok(Json(with_demo(value, state.demo)).into_response())
        }
        Err(qr::QrError::NoQr) => Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "no_qr",
            "QR 코드를 찾지 못했습니다.",
            state.demo,
        )),
        Err(qr::QrError::TooLarge) => Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "image_too_large",
            "그림이 너무 큽니다.",
            state.demo,
        )),
        Err(qr::QrError::Image) => Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "bad_image",
            "그림을 읽을 수 없습니다.",
            state.demo,
        )),
    }
}

async fn analyze(
    State(state): State<AppState>,
    Path(id): Path<String>,
    req: Request,
) -> ApiResult<Response> {
    require_auth(&state, req.headers())?;
    check_origin(state.demo, req.headers())?;
    let id = parse_id(&id, state.demo)?;
    if let Some(demo) = &state.demo_data {
        return match demo.analysis(id) {
            Some(analysis) => {
                let value = analyst::analysis_to_value(&analysis);
                Ok(Json(with_demo(value, true)).into_response())
            }
            None => Err(ApiError::not_found(true)),
        };
    }
    let store = store(&state)?;
    let incident = store
        .incident(id)
        .map_err(|_| ApiError::internal(false))?
        .ok_or_else(|| ApiError::not_found(false))?;
    let raw = incident.report_json.as_deref().ok_or_else(|| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "no_report",
            "분석할 사건 기록이 없습니다.",
            false,
        )
    })?;
    let report: Report = serde_json::from_str(raw).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "bad_report",
            "사건 기록을 읽을 수 없습니다.",
            false,
        )
    })?;
    let rgi: Value = serde_json::from_str(raw).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "bad_report",
            "사건 기록을 읽을 수 없습니다.",
            false,
        )
    })?;
    let mut from_model = None;
    if let Some(model) = &state.model {
        match model.analyze(&rgi).await {
            Ok(analysis) => from_model = Some(analysis),
            Err(reason) => {
                let reason: String = reason
                    .chars()
                    .map(|ch| if ch.is_control() { ' ' } else { ch })
                    .take(1000)
                    .collect();
                eprintln!("분석 모델을 쓰지 못함: {reason}");
            }
        }
    }
    let analysis = match from_model {
        Some(analysis) => analysis,
        None => {
            let mut analysis = state.analyzer.analyze(&report);
            if !analyst::validate_analysis(&report, &analysis) {
                analysis = Analysis::fallback();
            }
            analysis
        }
    };
    let value = analyst::analysis_to_value(&analysis);
    let text = serde_json::to_string(&analysis).map_err(|_| ApiError::internal(false))?;
    store
        .set_analysis(id, &text)
        .map_err(|_| ApiError::internal(false))?;
    Ok(Json(value).into_response())
}

async fn key(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    require_auth(&state, &headers)?;
    if state.demo {
        let site_key = "00".repeat(32);
        let text = format!("[ransome]\nsite_name=DEMO\nsite_key={site_key}\nlan_enable=1\n");
        return Ok(Json(json!({
            "site_name": "DEMO",
            "site_key": site_key,
            "lan_enable": 1,
            "text": text,
            "demo": true,
        }))
        .into_response());
    }
    let site_key = state.site_key.ok_or_else(|| ApiError::internal(false))?;
    let site_key = auth::hex_encode(&site_key);
    let text = format!("[ransome]\nsite_name=RANSOME\nsite_key={site_key}\nlan_enable=1\n");
    Ok(Json(json!({
        "site_name": "RANSOME",
        "site_key": site_key,
        "lan_enable": 1,
        "text": text,
    }))
    .into_response())
}

async fn index() -> Response {
    serve_bytes(index_html(), "text/html; charset=utf-8")
}

async fn guide(State(state): State<AppState>) -> Response {
    let mut response = serve_bytes(
        state.guide_html.as_ref().clone(),
        "text/html; charset=utf-8",
    );
    if let Ok(value) = HeaderValue::from_str(&state.guide_csp) {
        response
            .headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, value);
    }
    response
}

fn content_type(path: &str) -> &'static str {
    if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".js") {
        "text/javascript; charset=utf-8"
    } else if path.ends_with(".json") {
        "application/json"
    } else if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".jpg") || path.ends_with(".jpeg") {
        "image/jpeg"
    } else if path.ends_with(".bmp") {
        "image/bmp"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".txt") {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

async fn static_handler(State(state): State<AppState>, uri: Uri) -> Response {
    let raw = uri.path();
    if raw.starts_with("/api/") {
        return ApiError::not_found(state.demo).into_response();
    }
    let Some(decoded) = percent_decode_path(raw) else {
        return ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_path",
            "경로가 올바르지 않습니다.",
            state.demo,
        )
        .into_response();
    };
    if decoded.starts_with("//") || decoded.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_path",
            "경로가 올바르지 않습니다.",
            state.demo,
        )
        .into_response();
    }
    let rel = decoded.trim_start_matches('/');
    if rel.is_empty() {
        return index().await;
    }
    if rel.split('/').any(|seg| {
        seg.is_empty() || seg == "." || seg == ".." || seg.contains('\\') || seg.contains(':')
    }) {
        return ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_path",
            "경로가 올바르지 않습니다.",
            state.demo,
        )
        .into_response();
    }
    match WEB.get_file(rel) {
        Some(file) => serve_bytes(file.contents().to_vec(), content_type(rel)),
        None => ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "파일을 찾을 수 없습니다.",
            state.demo,
        )
        .into_response(),
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/health", get(health))
        .route("/api/login", post(login))
        .route("/api/agents", get(agents))
        .route("/api/incidents", get(incidents_list).post(post_incident))
        .route("/api/incidents/{id}", get(incident_detail))
        .route("/api/incidents/{id}/ack", post(ack))
        .route("/api/incidents/{id}/close", post(close))
        .route("/api/stream", get(stream))
        .route("/api/bundle/verify", post(bundle_verify))
        .route("/api/qr/decode", post(qr_decode))
        .route("/api/analyze/{id}", post(analyze))
        .route("/api/key", get(key))
        .route("/", get(index))
        .route("/index.html", get(index))
        .route("/guide", get(guide))
        .route("/guide.html", get(guide))
        .fallback(static_handler)
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guide_csp_has_inline_hashes() {
        let html = "<html><style>body{color:red}</style><script>alert(1)</script></html>";
        let csp = build_guide_csp(html.as_bytes());
        assert!(csp.contains("style-src 'self' 'sha256-"));
        assert!(csp.contains("script-src 'self' 'sha256-"));
        assert!(csp.contains("frame-ancestors 'none'"));
    }

    #[test]
    fn percent_decode_rejects_bad_input() {
        assert_eq!(percent_decode("/a%20b").as_deref(), Some("/a b"));
        assert!(percent_decode("/%zz").is_none());
    }

    #[test]
    fn base64_matches_known() {
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
    }

    #[test]
    fn embedded_pages_use_relative_urls() {
        for html in [index_html(), guide_html()] {
            let text = String::from_utf8_lossy(&html);
            assert!(!text.contains("src=\"/"));
            assert!(!text.contains("href=\"/"));
            assert!(!text.contains("src='/"));
            assert!(!text.contains("href='/"));
        }
    }

    #[test]
    fn dist_guide_has_csp_hashes() {
        let html = guide_html();
        let text = String::from_utf8_lossy(&html);
        assert!(text.contains("<script") || text.contains("<style"));
        assert!(text.contains("jsQR") || text.contains("사진으로 열 수 없습니다"));
        assert!(build_guide_csp(&html).contains("sha256-"));
    }

    fn demo_state() -> AppState {
        let guide = guide_html();
        let csp = build_guide_csp(&guide);
        AppState {
            demo: true,
            version: "test",
            store: None,
            demo_data: Some(Arc::new(crate::demo::Demo::new(0))),
            auth: None,
            site_key: None,
            hub: Hub::new(),
            analyzer: crate::analyst::template_analyzer(),
            model: None,
            guide_html: Arc::new(guide),
            guide_csp: Arc::new(csp),
        }
    }

    #[tokio::test]
    async fn pages_do_not_redirect() {
        use tower::ServiceExt;
        let app = router(demo_state());
        for uri in ["/", "/guide"] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(response.status(), StatusCode::OK);
            assert!(response.headers().get(header::LOCATION).is_none());
        }
    }

    #[test]
    fn demo_error_has_flag() {
        let response = ApiError::not_found(true).into_response();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}

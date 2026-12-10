//! loopback llama.cpp 한 곳에만 묻는 작은 HTTP 클라이언트.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::Instant;

use super::{ground, prompt, rga_json_schema};
use crate::analyst::Analysis;

pub const MAX_RESPONSE: usize = 256 * 1024;
const MAX_HEADER: usize = 16 * 1024;
const READ_CHUNK: usize = 8 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelHost {
    Ipv4,
    Localhost,
    Ipv6,
}

#[derive(Clone, Debug)]
pub struct ModelConfig {
    pub host: ModelHost,
    pub port: u16,
    pub timeout: Duration,
}

impl ModelConfig {
    pub fn parse(url: &str, timeout: Duration) -> Result<Self, String> {
        let rest = url
            .strip_prefix("http://")
            .ok_or_else(|| format!("모델 주소는 http 의 loopback 이어야 합니다: {url}"))?;
        if rest.is_empty() || rest.chars().any(|ch| matches!(ch, '/' | '?' | '#' | '@')) {
            return Err(format!("모델 주소가 올바르지 않습니다: {url}"));
        }
        let (host, port_text) = if let Some(port) = rest.strip_prefix("[::1]:") {
            (ModelHost::Ipv6, port)
        } else {
            let (host, port) = rest
                .rsplit_once(':')
                .ok_or_else(|| format!("모델 주소에 포트가 없습니다: {url}"))?;
            let host = match host {
                "127.0.0.1" => ModelHost::Ipv4,
                "localhost" => ModelHost::Localhost,
                _ => return Err(format!("모델 주소는 loopback 만 됩니다: {url}")),
            };
            (host, port)
        };
        if port_text.is_empty() || !port_text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("모델 포트가 올바르지 않습니다: {url}"));
        }
        let port: u32 = port_text
            .parse()
            .map_err(|_| format!("모델 포트가 올바르지 않습니다: {url}"))?;
        if port == 0 || port > u16::MAX as u32 {
            return Err(format!("모델 포트가 올바르지 않습니다: {url}"));
        }
        Ok(Self {
            host,
            port: port as u16,
            timeout,
        })
    }

    fn addrs(&self) -> Vec<IpAddr> {
        match self.host {
            ModelHost::Ipv4 => vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ModelHost::Localhost => vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ],
            ModelHost::Ipv6 => vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
        }
    }

    fn host_header(&self) -> String {
        match self.host {
            ModelHost::Ipv4 => format!("127.0.0.1:{}", self.port),
            ModelHost::Localhost => format!("localhost:{}", self.port),
            ModelHost::Ipv6 => format!("[::1]:{}", self.port),
        }
    }
}

pub struct ModelClient {
    config: ModelConfig,
    gate: Mutex<()>,
}

impl ModelClient {
    pub fn new(config: ModelConfig) -> Self {
        Self {
            config,
            gate: Mutex::new(()),
        }
    }

    pub async fn analyze(&self, rgi: &Value) -> Result<Analysis, String> {
        let rgi = &prompt::normalize_rgi(rgi);
        let messages = prompt::build_messages(rgi);
        let rendered = prompt::render_chat(&messages);
        let body = serde_json::to_vec(&json!({
            "prompt": rendered,
            "n_predict": 700,
            "temperature": 0,
            "cache_prompt": true,
            "stop": ["<|im_end|>"],
            "json_schema": rga_json_schema(),
        }))
        .map_err(|e| format!("물음 만들기 실패: {e}"))?;

        let deadline = Instant::now()
            .checked_add(self.config.timeout)
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(86_400));
        let _turn = tokio::time::timeout_at(deadline, self.gate.lock())
            .await
            .map_err(|_| "다른 분석을 기다리다 시간이 넘음".to_string())?;
        let content = tokio::time::timeout_at(deadline, request_completion(&self.config, &body))
            .await
            .map_err(|_| "모델 응답 시간이 넘음".to_string())??;

        let (ok, value, error) = ground::try_parse(&content);
        if !ok {
            return Err(format!("모델 답 해석 실패: {error}"));
        }
        let value = value.ok_or_else(|| "모델 답이 비었음".to_string())?;
        let found = ground::violations(rgi, &value);
        if !found.is_empty() {
            return Err(format!("모델 답 근거 검사 실패: {}", found.join("; ")));
        }
        serde_json::from_value(value).map_err(|e| format!("RGA1 변환 실패: {e}"))
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

async fn read_more<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
) -> Result<usize, String> {
    let mut chunk = [0u8; READ_CHUNK];
    let n = stream
        .read(&mut chunk)
        .await
        .map_err(|e| format!("응답 읽기 실패: {e}"))?;
    if n > 0 {
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(n)
}

async fn read_chunked<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut buf: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let line_end = loop {
            if let Some(found) = find_bytes(&buf[pos..], b"\r\n") {
                break pos + found;
            }
            if buf.len().saturating_sub(pos) > 1024 {
                return Err("청크 크기 줄이 너무 깁니다".into());
            }
            if read_more(stream, &mut buf).await? == 0 {
                return Err("청크 응답이 끊겼습니다".into());
            }
        };
        let size_text = std::str::from_utf8(&buf[pos..line_end])
            .map_err(|_| "청크 크기 글자가 잘못됐습니다".to_string())?;
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| "청크 크기가 잘못됐습니다".to_string())?;
        pos = line_end + 2;
        if size == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(size) > MAX_RESPONSE {
            return Err("모델 응답이 256KB 를 넘었습니다".into());
        }
        while buf.len() < pos.saturating_add(size).saturating_add(2) {
            if read_more(stream, &mut buf).await? == 0 {
                return Err("청크 응답이 끊겼습니다".into());
            }
            if buf.len() > MAX_RESPONSE + MAX_HEADER + 64 * 1024 {
                return Err("모델 응답이 너무 깁니다".into());
            }
        }
        out.extend_from_slice(&buf[pos..pos + size]);
        if &buf[pos + size..pos + size + 2] != b"\r\n" {
            return Err("청크 끝 형식이 잘못됐습니다".into());
        }
        pos += size + 2;
    }
}

async fn read_response<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let header_end = loop {
        if let Some(found) = find_bytes(&buf, b"\r\n\r\n") {
            break found + 4;
        }
        if buf.len() > MAX_HEADER {
            return Err("응답 머리글이 너무 깁니다".into());
        }
        if read_more(stream, &mut buf).await? == 0 {
            return Err("응답 머리글이 끊겼습니다".into());
        }
    };
    if header_end > MAX_HEADER {
        return Err("응답 머리글이 너무 깁니다".into());
    }
    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| "응답 머리글 글자가 잘못됐습니다".to_string())?;
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("");
    let mut parts = status.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err("HTTP 응답이 아닙니다".into());
    }
    let code: u16 = parts
        .next()
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| "HTTP 상태가 잘못됐습니다".to_string())?;
    if code != 200 {
        return Err(format!("모델 서버가 HTTP {code} 를 냈습니다"));
    }
    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| "응답 머리글 형식이 잘못됐습니다".to_string())?;
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "transfer-encoding" {
            if value
                .split(',')
                .any(|item| item.trim().eq_ignore_ascii_case("chunked"))
            {
                chunked = true;
            }
        } else if name == "content-length" {
            content_length = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| "Content-Length 가 잘못됐습니다".to_string())?,
            );
        }
    }
    let body = buf[header_end..].to_vec();
    if chunked {
        return read_chunked(stream, body).await;
    }
    if let Some(length) = content_length {
        if length > MAX_RESPONSE {
            return Err("모델 응답이 256KB 를 넘었습니다".into());
        }
        let mut body = body;
        while body.len() < length {
            if read_more(stream, &mut body).await? == 0 {
                return Err("모델 응답 본문이 끊겼습니다".into());
            }
        }
        body.truncate(length);
        return Ok(body);
    }
    let mut body = body;
    loop {
        if body.len() > MAX_RESPONSE {
            return Err("모델 응답이 256KB 를 넘었습니다".into());
        }
        if read_more(stream, &mut body).await? == 0 {
            break;
        }
    }
    if body.len() > MAX_RESPONSE {
        return Err("모델 응답이 256KB 를 넘었습니다".into());
    }
    Ok(body)
}

async fn connect(config: &ModelConfig) -> Result<TcpStream, String> {
    let mut last_error = None;
    for addr in config.addrs() {
        match TcpStream::connect((addr, config.port)).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_error = Some(e),
        }
    }
    Err(format!(
        "모델 서버에 연결하지 못했습니다: {}",
        last_error
            .map(|e| e.to_string())
            .unwrap_or_else(|| "주소가 없습니다".into())
    ))
}

async fn request_completion(config: &ModelConfig, body: &[u8]) -> Result<String, String> {
    let mut stream = connect(config).await?;
    let head = format!(
        "POST /completion HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        config.host_header(),
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| format!("모델에 묻지 못했습니다: {e}"))?;
    stream
        .write_all(body)
        .await
        .map_err(|e| format!("모델에 묻지 못했습니다: {e}"))?;
    let response = read_response(&mut stream).await?;
    let value: Value =
        serde_json::from_slice(&response).map_err(|e| format!("모델 응답 JSON 오류: {e}"))?;
    value
        .get("content")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| "모델 응답에 content 가 없습니다".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(url: &str) -> Result<ModelConfig, String> {
        ModelConfig::parse(url, Duration::from_secs(3))
    }

    #[test]
    fn model_url_accepts_only_loopback_literals() {
        assert_eq!(
            config("http://127.0.0.1:8080").expect("v4").host,
            ModelHost::Ipv4
        );
        assert_eq!(
            config("http://localhost:8080").expect("name").host,
            ModelHost::Localhost
        );
        assert_eq!(
            config("http://[::1]:8080").expect("v6").host,
            ModelHost::Ipv6
        );
        for bad in [
            "http://192.0.2.1:80",
            "http://example.com:80",
            "https://127.0.0.1:1",
            "http://127.0.0.1.example.com:80",
            "http://127.0.0.1:80/",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://user@127.0.0.1:80",
        ] {
            assert!(config(bad).is_err(), "{bad}");
        }
    }

    async fn response_of(bytes: &[u8]) -> Result<Vec<u8>, String> {
        let mut slice = bytes;
        read_response(&mut slice).await
    }

    #[tokio::test]
    async fn response_size_cutoffs() {
        let mut exact = b"HTTP/1.1 200 OK\r\nContent-Length: 262144\r\n\r\n".to_vec();
        exact.extend(std::iter::repeat_n(b'a', MAX_RESPONSE));
        assert_eq!(
            response_of(&exact).await.expect("exact").len(),
            MAX_RESPONSE
        );

        let mut over = b"HTTP/1.1 200 OK\r\nContent-Length: 262145\r\n\r\n".to_vec();
        over.extend(std::iter::repeat_n(b'a', MAX_RESPONSE + 1));
        assert!(response_of(&over).await.is_err());

        let mut chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n40001\r\n".to_vec();
        chunked.extend(std::iter::repeat_n(b'b', 0x40001));
        chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        assert!(response_of(&chunked).await.is_err());
    }

    #[tokio::test]
    async fn chunked_and_redirect_handling() {
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n1\r\n \r\n0\r\n\r\n";
        assert_eq!(
            response_of(chunked).await.expect("chunked"),
            b"hello ".to_vec()
        );
        let redirect =
            b"HTTP/1.1 302 Found\r\nLocation: http://example.com/\r\nContent-Length: 0\r\n\r\n";
        assert!(response_of(redirect).await.is_err());
    }
}

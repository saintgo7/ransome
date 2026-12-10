use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Mutex;

use axum::http::{header, HeaderMap, HeaderValue};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;

pub const PBKDF2_ROUNDS: u32 = 600_000;
pub const SESSION_MS: i64 = 12 * 60 * 60 * 1000;
pub const COOKIE_NAME: &str = "rg_session";
const SALT_LEN: usize = 16;
const HASH_LEN: usize = 32;
const WINDOW_MS: i64 = 60_000;
const MAX_FAILURES: usize = 5;

#[derive(Clone)]
pub struct AdminAuth {
    salt: [u8; SALT_LEN],
    hash: [u8; HASH_LEN],
}

#[derive(Serialize, Deserialize)]
struct AdminFile {
    algo: String,
    rounds: u32,
    salt: String,
    hash: String,
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let hi = HEX.get((b >> 4) as usize).copied().unwrap_or(b'0');
        let lo = HEX.get((b & 15) as usize).copied().unwrap_or(b'0');
        out.push(hi as char);
        out.push(lo as char);
    }
    out
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(*bytes.get(i)?)?;
        let lo = hex_val(*bytes.get(i + 1)?)?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| format!("난수 생성 실패: {e}"))?;
    Ok(out)
}

pub fn random_password() -> Result<String, String> {
    const CHARS: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::with_capacity(12);
    while out.len() < 12 {
        let buf = random_bytes::<24>()?;
        for b in buf {
            if b >= 248 {
                continue;
            }
            let idx = (b as usize) % CHARS.len();
            if let Some(&c) = CHARS.get(idx) {
                out.push(c as char);
            }
            if out.len() == 12 {
                break;
            }
        }
    }
    Ok(out)
}

fn pbkdf2_sha256(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    out: &mut [u8; HASH_LEN],
) -> Result<(), String> {
    let mut base = <Hmac<Sha256> as Mac>::new_from_slice(password)
        .map_err(|_| "HMAC 열쇠 오류".to_string())?;
    base.update(salt);
    base.update(&1u32.to_be_bytes());
    let mut u = base.finalize().into_bytes();
    out.copy_from_slice(&u);
    let mac_base = <Hmac<Sha256> as Mac>::new_from_slice(password)
        .map_err(|_| "HMAC 열쇠 오류".to_string())?;
    for _ in 1..rounds {
        let mut mac = mac_base.clone();
        mac.update(&u);
        u = mac.finalize().into_bytes();
        for (dst, src) in out.iter_mut().zip(u.iter()) {
            *dst ^= src;
        }
    }
    Ok(())
}

pub fn hash_password(password: &[u8], salt: &[u8; SALT_LEN]) -> Result<[u8; HASH_LEN], String> {
    let mut out = [0u8; HASH_LEN];
    pbkdf2_sha256(password, salt, PBKDF2_ROUNDS, &mut out)?;
    Ok(out)
}

pub fn verify_password(password: &[u8], salt: &[u8; SALT_LEN], expected: &[u8; HASH_LEN]) -> bool {
    let mut got = [0u8; HASH_LEN];
    if pbkdf2_sha256(password, salt, PBKDF2_ROUNDS, &mut got).is_err() {
        return false;
    }
    got.ct_eq(expected).unwrap_u8() == 1
}

#[cfg(unix)]
fn open_private(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn open_private(path: &Path) -> std::io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

pub fn load_or_create_admin(path: &Path) -> Result<(AdminAuth, Option<String>), String> {
    if path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        let text =
            fs::read_to_string(path).map_err(|e| format!("관리자 암호 파일 읽기 실패: {e}"))?;
        let parsed: AdminFile =
            serde_json::from_str(&text).map_err(|e| format!("관리자 암호 파일 형식 오류: {e}"))?;
        if parsed.algo != "pbkdf2-sha256" || parsed.rounds != PBKDF2_ROUNDS {
            return Err("관리자 암호 파일의 알고리즘이 맞지 않습니다".into());
        }
        let salt_vec = hex_decode(&parsed.salt).ok_or("관리자 암호 소금 형식 오류")?;
        let hash_vec = hex_decode(&parsed.hash).ok_or("관리자 암호 해시 형식 오류")?;
        let salt: [u8; SALT_LEN] = salt_vec
            .try_into()
            .map_err(|_| "관리자 암호 소금 길이 오류")?;
        let hash: [u8; HASH_LEN] = hash_vec
            .try_into()
            .map_err(|_| "관리자 암호 해시 길이 오류")?;
        return Ok((AdminAuth { salt, hash }, None));
    }

    let password = random_password()?;
    let salt = random_bytes::<SALT_LEN>()?;
    let hash = hash_password(password.as_bytes(), &salt)?;
    let data = AdminFile {
        algo: "pbkdf2-sha256".into(),
        rounds: PBKDF2_ROUNDS,
        salt: hex_encode(&salt),
        hash: hex_encode(&hash),
    };
    let text =
        serde_json::to_string(&data).map_err(|e| format!("관리자 암호 저장 형식 오류: {e}"))?;
    match open_private(path) {
        Ok(mut file) => {
            file.write_all(text.as_bytes())
                .and_then(|_| file.write_all(b"\n"))
                .map_err(|e| format!("관리자 암호 저장 실패: {e}"))?;
            Ok((AdminAuth { salt, hash }, Some(password)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => load_or_create_admin(path),
        Err(e) => Err(format!("관리자 암호 파일 만들기 실패: {e}")),
    }
}

pub fn load_or_create_site_key(path: &Path) -> Result<[u8; 32], String> {
    if path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        let data = fs::read(path).map_err(|e| format!("site.key 읽기 실패: {e}"))?;
        return data
            .try_into()
            .map_err(|_| "site.key 는 32바이트여야 합니다".to_string());
    }
    let key = random_bytes::<32>()?;
    match open_private(path) {
        Ok(mut file) => {
            file.write_all(&key)
                .map_err(|e| format!("site.key 저장 실패: {e}"))?;
            Ok(key)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => load_or_create_site_key(path),
        Err(e) => Err(format!("site.key 만들기 실패: {e}")),
    }
}

#[derive(Default)]
struct LoginLimiter {
    failures: Mutex<HashMap<IpAddr, Vec<i64>>>,
}

impl LoginLimiter {
    fn check(&self, ip: IpAddr, now: i64) -> bool {
        let Ok(mut map) = self.failures.lock() else {
            return false;
        };
        let entries = map.entry(ip).or_default();
        entries.retain(|t| now.saturating_sub(*t) < WINDOW_MS);
        entries.len() < MAX_FAILURES
    }

    fn fail(&self, ip: IpAddr, now: i64) {
        if let Ok(mut map) = self.failures.lock() {
            let entries = map.entry(ip).or_default();
            entries.retain(|t| now.saturating_sub(*t) < WINDOW_MS);
            entries.push(now);
        }
    }

    fn clear(&self, ip: IpAddr) {
        if let Ok(mut map) = self.failures.lock() {
            map.remove(&ip);
        }
    }
}

pub enum LoginError {
    Unauthorized,
    RateLimited,
    Internal,
}

pub struct Auth {
    admin: AdminAuth,
    sessions: Mutex<HashMap<String, i64>>,
    limiter: LoginLimiter,
    one_at_a_time: Mutex<()>,
}

impl Auth {
    pub fn new(admin: AdminAuth) -> Self {
        Self {
            admin,
            sessions: Mutex::new(HashMap::new()),
            limiter: LoginLimiter::default(),
            one_at_a_time: Mutex::new(()),
        }
    }

    pub fn login(&self, password: &str, ip: IpAddr, now: i64) -> Result<String, LoginError> {
        // 암호 확인은 한 번에 하나. 한꺼번에 던져 횟수 제한을 넘거나 CPU 를 다 쓰는 것을 막는다.
        let _gate = self
            .one_at_a_time
            .lock()
            .map_err(|_| LoginError::Internal)?;
        if !self.limiter.check(ip, now) {
            return Err(LoginError::RateLimited);
        }
        if !verify_password(password.as_bytes(), &self.admin.salt, &self.admin.hash) {
            self.limiter.fail(ip, now);
            return Err(LoginError::Unauthorized);
        }
        self.limiter.clear(ip);
        let token = hex_encode(&random_bytes::<32>().map_err(|_| LoginError::Internal)?);
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.insert(token.clone(), now.saturating_add(SESSION_MS));
        }
        Ok(token)
    }

    pub fn session_valid(&self, token: &str, now: i64) -> bool {
        let Ok(mut sessions) = self.sessions.lock() else {
            return false;
        };
        sessions.retain(|_, exp| *exp > now);
        sessions.get(token).is_some_and(|exp| *exp > now)
    }
}

pub fn session_cookie(token: &str) -> HeaderValue {
    let value = format!("{COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200");
    HeaderValue::from_str(&value).unwrap_or_else(|_| HeaderValue::from_static(""))
}

pub fn cookie_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let mut it = part.trim().splitn(2, '=');
        if it.next()? == COOKIE_NAME {
            return it.next().map(str::to_owned);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn pbkdf2_standard_vector() {
        let mut out = [0u8; HASH_LEN];
        pbkdf2_sha256(b"password", b"salt", 1, &mut out).expect("pbkdf2");
        assert_eq!(
            hex_encode(&out),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        pbkdf2_sha256(b"password", b"salt", 2, &mut out).expect("pbkdf2");
        assert_eq!(
            hex_encode(&out),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
    }

    #[test]
    fn pbkdf2_hash_roundtrip() {
        let salt = [7u8; SALT_LEN];
        let hash = hash_password(b"correct horse", &salt).expect("hash");
        assert!(verify_password(b"correct horse", &salt, &hash));
        assert!(!verify_password(b"wrong", &salt, &hash));
    }

    #[test]
    fn login_limit_blocks_after_five_failures() {
        let limiter = LoginLimiter::default();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for _ in 0..5 {
            assert!(limiter.check(ip, 1_000));
            limiter.fail(ip, 1_000);
        }
        assert!(!limiter.check(ip, 2_000));
        assert!(limiter.check(ip, 1_000 + WINDOW_MS));
    }

    #[test]
    fn admin_file_is_created_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("admin.json");
        let (_, pw) = load_or_create_admin(&path).expect("create");
        assert!(pw.is_some());
        let (_, pw2) = load_or_create_admin(&path).expect("load");
        assert!(pw2.is_none());
    }
}

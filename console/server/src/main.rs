mod analyst;
mod api;
mod auth;
mod bundle;
mod demo;
mod model;
mod msg;
mod qr;
mod sse;
mod store;

use std::ffi::OsString;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::ConnectInfo;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::{TcpListener, UdpSocket};
use tower::Service;

use crate::analyst::template_analyzer;
use crate::api::AppState;
use crate::auth::Auth;
use crate::demo::Demo;
use crate::model::{ModelClient, ModelConfig};
use crate::msg::PeerTable;
use crate::sse::Hub;
use crate::store::Store;

const USAGE: &str =
    "사용법: rg-console [--data <폴더>] [--http <주소:포트>] [--udp <포트>] [--demo] [--open-lan] [--model <주소>] [--model-timeout <초>] [--check-analyst <견본.jsonl>]";

pub fn now_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis().min(i64::MAX as u128) as i64,
        Err(_) => 0,
    }
}

struct Args {
    data: PathBuf,
    http: SocketAddr,
    udp_port: u16,
    demo: bool,
    open_lan: bool,
    model: Option<ModelConfig>,
    check_analyst: Option<PathBuf>,
}

fn need_value(it: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<OsString, String> {
    it.next()
        .ok_or_else(|| format!("{flag} 값이 없습니다\n{USAGE}"))
}

fn parse_args() -> Result<Args, String> {
    let mut data = PathBuf::from("rg-data");
    let mut http = SocketAddr::from(([127, 0, 0, 1], 8478));
    let mut udp_port = 47821u16;
    let mut demo = false;
    let mut open_lan = false;
    let mut model_url: Option<String> = None;
    let mut model_timeout = 60u64;
    let mut check_analyst: Option<PathBuf> = None;
    let mut it = std::env::args_os().skip(1);
    while let Some(arg) = it.next() {
        let text = arg
            .to_str()
            .ok_or_else(|| format!("인자를 읽을 수 없습니다\n{USAGE}"))?;
        match text {
            "--data" => data = PathBuf::from(need_value(&mut it, "--data")?),
            "--http" => {
                let value = need_value(&mut it, "--http")?;
                let value = value
                    .to_str()
                    .ok_or_else(|| format!("--http 값이 올바르지 않습니다\n{USAGE}"))?;
                http = value
                    .parse()
                    .map_err(|_| format!("--http 값이 올바르지 않습니다: {value}\n{USAGE}"))?;
            }
            "--udp" => {
                let value = need_value(&mut it, "--udp")?;
                let value = value
                    .to_str()
                    .ok_or_else(|| format!("--udp 값이 올바르지 않습니다\n{USAGE}"))?;
                udp_port = value
                    .parse()
                    .map_err(|_| format!("--udp 값이 올바르지 않습니다: {value}\n{USAGE}"))?;
            }
            "--demo" => demo = true,
            "--open-lan" => open_lan = true,
            "--model" => {
                let value = need_value(&mut it, "--model")?;
                let value = value
                    .to_str()
                    .ok_or_else(|| format!("--model 값이 올바르지 않습니다\n{USAGE}"))?;
                model_url = Some(value.to_string());
            }
            "--model-timeout" => {
                let value = need_value(&mut it, "--model-timeout")?;
                let value = value
                    .to_str()
                    .ok_or_else(|| format!("--model-timeout 값이 올바르지 않습니다\n{USAGE}"))?;
                model_timeout = value.parse().map_err(|_| {
                    format!("--model-timeout 값이 올바르지 않습니다: {value}\n{USAGE}")
                })?;
            }
            "--check-analyst" => {
                check_analyst = Some(PathBuf::from(need_value(&mut it, "--check-analyst")?));
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            _ => return Err(format!("모르는 인자: {text}\n{USAGE}")),
        }
    }
    if open_lan {
        http = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), http.port());
    }
    let model = match model_url {
        Some(url) => Some(ModelConfig::parse(
            &url,
            Duration::from_secs(model_timeout),
        )?),
        None => None,
    };
    Ok(Args {
        data,
        http,
        udp_port,
        demo,
        open_lan,
        model,
        check_analyst,
    })
}

fn create_data_dir(path: &Path) -> Result<(), String> {
    if path.exists() {
        if path.is_dir() {
            return Ok(());
        }
        return Err(format!("데이터 경로가 폴더가 아닙니다: {}", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        builder.mode(0o700);
        builder
            .create(path)
            .map_err(|e| format!("데이터 폴더 만들기 실패: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path).map_err(|e| format!("데이터 폴더 만들기 실패: {e}"))?;
    }
    Ok(())
}

fn agent_id_from_hex(text: &str) -> Option<[u8; 8]> {
    let bytes = auth::hex_decode(text)?;
    if bytes.len() != 8 {
        return None;
    }
    bytes.try_into().ok()
}

async fn udp_loop(
    socket: UdpSocket,
    key: [u8; 32],
    store: Arc<Store>,
    hub: Hub,
    peers: Arc<Mutex<PeerTable>>,
) {
    let mut buf = [0u8; 2048];
    loop {
        let (n, _peer) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
        };
        if n != msg::PACKET_LEN {
            continue;
        }
        let Some(packet) = buf.get(..n) else {
            continue;
        };
        let parsed = match msg::parse(packet, &key) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let now = now_ms();
        let accepted = match peers.lock() {
            Ok(mut table) => table.accept(&parsed, now),
            Err(_) => false,
        };
        if !accepted {
            continue;
        }
        if let Ok((agent, incident)) = store.apply_msg(&parsed, now) {
            hub.send_agent(&agent);
            if let Some(incident) = incident {
                hub.send_incident(&incident);
            }
        }
    }
}

#[tokio::main]
async fn run(args: Args) -> Result<(), String> {
    let guide_html = api::guide_html();
    let guide_csp = api::build_guide_csp(&guide_html);
    let hub = Hub::new();
    let analyzer = template_analyzer();
    let model = args
        .model
        .as_ref()
        .map(|config| Arc::new(ModelClient::new(config.clone())));

    let (store, auth, site_key, demo_data, peers) = if args.demo {
        (
            None,
            None,
            None,
            Some(Arc::new(Demo::new(now_ms()))),
            PeerTable::new(),
        )
    } else {
        create_data_dir(&args.data)?;
        let key_path = args.data.join("site.key");
        let key = auth::load_or_create_site_key(&key_path)?;
        let admin_path = args.data.join("admin.json");
        let (admin, new_password) =
            tokio::task::spawn_blocking(move || auth::load_or_create_admin(&admin_path))
                .await
                .map_err(|e| format!("관리자 암호 준비 실패: {e}"))??;
        if let Some(password) = new_password {
            println!("관리자 암호: {password}");
            use std::io::Write;
            let _ = std::io::stdout().flush();
        }
        let store = Arc::new(Store::open(&args.data.join("console.db"))?);
        store.purge(now_ms())?;
        let mut peers = PeerTable::new();
        for (agent_id, boot_id, seq, old_boot) in store.peer_state()? {
            if let Some(id) = agent_id_from_hex(&agent_id) {
                peers.load(id, boot_id, seq, old_boot);
            }
        }
        (
            Some(store),
            Some(Arc::new(Auth::new(admin))),
            Some(key),
            None,
            peers,
        )
    };

    let state = AppState {
        demo: args.demo,
        version: env!("CARGO_PKG_VERSION"),
        store,
        demo_data,
        auth,
        site_key,
        hub: hub.clone(),
        analyzer,
        model,
        guide_html: Arc::new(guide_html),
        guide_csp: Arc::new(guide_csp),
    };
    let app = api::router(state.clone());

    let udp_socket = if args.demo {
        None
    } else {
        Some(
            UdpSocket::bind(("0.0.0.0", args.udp_port))
                .await
                .map_err(|e| format!("UDP 포트 {} 열기 실패: {e}", args.udp_port))?,
        )
    };

    if let (Some(socket), Some(store), Some(key)) =
        (udp_socket, state.store.clone(), state.site_key)
    {
        let peers = Arc::new(Mutex::new(peers));
        tokio::spawn(udp_loop(socket, key, store, hub.clone(), peers));
    }

    if let Some(store) = state.store.clone() {
        let hub = hub.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            let mut last_purge = now_ms();
            loop {
                ticker.tick().await;
                let now = now_ms();
                if let Ok(changed) = store.check_silence(now) {
                    for (agent, incident) in changed {
                        hub.send_agent(&agent);
                        if let Some(incident) = incident {
                            hub.send_incident(&incident);
                        }
                    }
                }
                if now.saturating_sub(last_purge) >= 3_600_000 {
                    let _ = store.purge(now);
                    last_purge = now;
                }
            }
        });
    }

    let listener = TcpListener::bind(args.http)
        .await
        .map_err(|e| format!("HTTP 주소 {} 열기 실패: {e}", args.http))?;
    let bound = listener
        .local_addr()
        .map_err(|e| format!("HTTP 주소 확인 실패: {e}"))?;
    let local_ip = match bound.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(_) if bound.ip().is_unspecified() => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    let shown = if local_ip.is_ipv6() {
        format!("http://[{local_ip}]:{}/", bound.port())
    } else {
        format!("http://{local_ip}:{}/", bound.port())
    };
    println!("브라우저에서 열기: {shown}");
    if args.open_lan {
        println!(
            "다른 PC 에서도 이 PC 의 주소로 열 수 있습니다 (포트 {}).",
            bound.port()
        );
    }
    {
        use std::io::Write;
        let _ = std::io::stdout().flush();
    }
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => {
                // 열 수 있는 연결 수를 다 쓴 때. 쉬지 않으면 CPU 를 다 쓴다.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let app = app.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let service = tower::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                let app = app.clone();
                async move {
                    let (parts, body) = req.into_parts();
                    let mut req =
                        axum::http::Request::from_parts(parts, axum::body::Body::new(body));
                    req.extensions_mut().insert(ConnectInfo(peer));
                    let mut app = app;
                    app.call(req).await
                }
            });
            let service = TowerToHyperService::new(service);
            let mut builder = http1::Builder::new();
            builder.timer(TokioTimer::new());
            builder.header_read_timeout(Duration::from_secs(20));
            let _ = builder.serve_connection(io, service).await;
        });
    }
}

fn main() {
    let args = match parse_args() {
        Ok(args) => args,
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(2);
        }
    };
    if let Some(path) = &args.check_analyst {
        match model::check_analyst_file(path) {
            Ok(true) => return,
            Ok(false) => std::process::exit(1),
            Err(message) => {
                eprintln!("rg-console: {message}");
                std::process::exit(1);
            }
        }
    }
    if let Err(message) = run(args) {
        eprintln!("rg-console: {message}");
        std::process::exit(1);
    }
}

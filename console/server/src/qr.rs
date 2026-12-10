use std::time::{Duration, Instant};

use serde::Serialize;

pub const MAX_IMAGE_BYTES: usize = 12 * 1024 * 1024;
pub const MAX_PIXELS: u64 = 40_000_000;
const QR_BUDGET: Duration = Duration::from_secs(3);

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct QrParsed {
    pub level: u8,
    pub time: String,
    pub host: String,
    pub fam: String,
    pub files: u64,
    pub id: String,
    pub crc_ok: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct QrResult {
    pub text: String,
    pub parsed: Option<QrParsed>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QrError {
    Image,
    TooLarge,
    NoQr,
}

pub fn crc16_ccitt_false(data: &[u8]) -> u16 {
    let mut crc = 0xffffu16;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn valid_date(date: &str) -> bool {
    let b = date.as_bytes();
    b.len() == 10
        && b.get(4) == Some(&b'-')
        && b.get(7) == Some(&b'-')
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}

fn valid_time(time: &str) -> bool {
    let b = time.as_bytes();
    b.len() == 5
        && b.get(2) == Some(&b':')
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 2 || c.is_ascii_digit())
}

pub fn parse_rgq1(text: &str) -> Option<QrParsed> {
    if text.is_empty() || text.len() > 300 || !text.ends_with('\n') {
        return None;
    }
    let lines: Vec<&str> = text.split('\n').collect();
    if lines.len() != 7 || lines.last() != Some(&"") {
        return None;
    }
    let line1 = *lines.first()?;
    let line2 = *lines.get(1)?;
    let rest = line1.strip_prefix("RG1 L")?;
    let (level_s, rest) = rest.split_once(' ')?;
    let level: u8 = level_s.parse().ok()?;
    if level > 3 {
        return None;
    }
    let (date, rest) = rest.split_once(' ')?;
    let (clock, host) = rest.split_once(' ')?;
    if !valid_date(date) || !valid_time(clock) || host.is_empty() {
        return None;
    }
    let c_at = line2.rfind(" C:")?;
    let prefix = line2.get(..c_at)?;
    let crc_text = line2.get(c_at + 3..)?;
    if crc_text.len() != 4 || !crc_text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let crc_given = u16::from_str_radix(crc_text, 16).ok()?;
    let mut parts = prefix.split(' ');
    let fam = parts.next()?.strip_prefix("F:")?;
    let files_s = parts.next()?.strip_prefix("N:")?;
    let id = parts.next()?.strip_prefix("ID:")?;
    let fam_ok = fam == "0"
        || (!fam.is_empty()
            && fam.len() <= 9
            && fam.bytes().all(|b| b.is_ascii_digit() && b != b'0')
            && fam.as_bytes().windows(2).all(|w| w[0] < w[1]));
    if parts.next().is_some()
        || !fam_ok
        || files_s.is_empty()
        || !files_s.bytes().all(|b| b.is_ascii_digit())
        || id.len() != 8
        || !id.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let files: u64 = files_s.parse().ok()?;
    let mut crc_input = Vec::with_capacity(line1.len() + 1 + prefix.len());
    crc_input.extend_from_slice(line1.as_bytes());
    crc_input.push(b'\n');
    crc_input.extend_from_slice(prefix.as_bytes());
    let crc_ok = crc16_ccitt_false(&crc_input) == crc_given;
    Some(QrParsed {
        level,
        time: format!("{date} {clock}"),
        host: host.to_string(),
        fam: fam.to_string(),
        files,
        id: id.to_string(),
        crc_ok,
    })
}

#[derive(Clone, Copy, Debug)]
struct BoxFrac {
    x: f32,
    y: f32,
    w: f32,
    h: f32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tone {
    Raw,
    Soft,
    Sharp,
    Ink,
}

#[derive(Clone, Copy, Debug)]
struct Attempt {
    size: u32,
    tone: Tone,
    rot: f32,
    area: Option<BoxFrac>,
}

fn decode_limited(bytes: &[u8]) -> Result<image::GrayImage, QrError> {
    let make_reader = || {
        image::ImageReader::new(std::io::Cursor::new(bytes))
            .with_guessed_format()
            .map_err(|_| QrError::Image)
    };
    let (w, h) = make_reader()?
        .into_dimensions()
        .map_err(|_| QrError::Image)?;
    if w == 0 || h == 0 || (w as u64).saturating_mul(h as u64) > MAX_PIXELS {
        return Err(QrError::TooLarge);
    }
    let mut reader = make_reader()?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(w);
    limits.max_image_height = Some(h);
    limits.max_alloc = Some(MAX_PIXELS.saturating_mul(4).saturating_add(1024 * 1024));
    reader.limits(limits);
    let image = reader.decode().map_err(|_| QrError::Image)?;
    Ok(image.to_luma8())
}

fn resize_max(gray: &image::GrayImage, size: u32) -> image::GrayImage {
    let (w, h) = gray.dimensions();
    let longest = w.max(h);
    if longest == 0 || size == 0 {
        return gray.clone();
    }
    let scale = (size as f32 / longest as f32).min(3.0);
    let nw = ((w as f32 * scale).round() as u32).max(1);
    let nh = ((h as f32 * scale).round() as u32).max(1);
    if nw == w && nh == h {
        return gray.clone();
    }
    image::imageops::thumbnail(gray, nw, nh)
}

fn crop_frac(gray: &image::GrayImage, area: BoxFrac) -> image::GrayImage {
    let (w, h) = gray.dimensions();
    if w == 0 || h == 0 {
        return gray.clone();
    }
    let x0 = (area.x.clamp(0.0, 1.0) * w as f32) as u32;
    let y0 = (area.y.clamp(0.0, 1.0) * h as f32) as u32;
    let x1 = ((area.x + area.w).clamp(0.0, 1.0) * w as f32) as u32;
    let y1 = ((area.y + area.h).clamp(0.0, 1.0) * h as f32) as u32;
    let x1 = x1.max(x0.saturating_add(1)).min(w);
    let y1 = y1.max(y0.saturating_add(1)).min(h);
    if x0 >= w || y0 >= h {
        return gray.clone();
    }
    image::imageops::crop_imm(gray, x0, y0, x1 - x0, y1 - y0).to_image()
}

fn stretch(gray: &mut image::GrayImage) {
    let mut hist = [0u32; 256];
    for p in gray.pixels() {
        if let Some(slot) = hist.get_mut(p[0] as usize) {
            *slot = slot.saturating_add(1);
        }
    }
    let n = gray.width().saturating_mul(gray.height());
    let target = (n as f64 * 0.02) as u64;
    let mut lo = 0usize;
    let mut sum = 0u64;
    while lo < 255 {
        sum = sum.saturating_add(hist.get(lo).copied().unwrap_or(0) as u64);
        if sum >= target {
            break;
        }
        lo += 1;
    }
    let mut hi = 255usize;
    let mut sum = 0u64;
    while hi > 0 {
        sum = sum.saturating_add(hist.get(hi).copied().unwrap_or(0) as u64);
        if sum >= target {
            break;
        }
        hi -= 1;
    }
    let span = hi.saturating_sub(lo).max(1) as f32;
    for p in gray.pixels_mut() {
        let v = ((p[0] as f32 - lo as f32) * 255.0 / span).clamp(0.0, 255.0);
        p[0] = v as u8;
    }
}

fn blur3(gray: &image::GrayImage) -> image::GrayImage {
    let (w, h) = gray.dimensions();
    if w < 3 || h < 3 {
        return gray.clone();
    }
    let w = w as usize;
    let h = h as usize;
    let raw = gray.as_raw();
    let mut out = raw.clone();
    for y in 1..h - 1 {
        for x in 1..w - 1 {
            let mut sum = 0u32;
            for dy in 0..3 {
                let row = (y + dy - 1) * w;
                for dx in 0..3 {
                    sum = sum.saturating_add(raw[row + x + dx - 1] as u32);
                }
            }
            out[y * w + x] = (sum / 9) as u8;
        }
    }
    image::GrayImage::from_raw(w as u32, h as u32, out).unwrap_or_else(|| gray.clone())
}

fn local_ink(gray: &image::GrayImage) -> image::GrayImage {
    let (w, h) = gray.dimensions();
    let w = w as usize;
    let h = h as usize;
    if w == 0 || h == 0 {
        return gray.clone();
    }
    let stride = w.saturating_add(1);
    let mut integral = vec![0u32; stride.saturating_mul(h.saturating_add(1))];
    let raw = gray.as_raw();
    for y in 0..h {
        let mut line = 0u32;
        for x in 0..w {
            line = line.saturating_add(raw[y * w + x] as u32);
            let idx = (y + 1) * stride + x + 1;
            integral[idx] = integral[y * stride + x + 1].saturating_add(line);
        }
    }
    let radius = (w.max(h) / 24).max(8);
    let mut out = vec![255u8; w.saturating_mul(h)];
    for y in 0..h {
        for x in 0..w {
            let x0 = x.saturating_sub(radius);
            let y0 = y.saturating_sub(radius);
            let x1 = (x + radius).min(w);
            let y1 = (y + radius).min(h);
            let area = (x1 - x0).saturating_mul(y1 - y0).max(1) as u32;
            let a = integral[y0 * stride + x0];
            let b = integral[y0 * stride + x1];
            let c = integral[y1 * stride + x0];
            let d = integral[y1 * stride + x1];
            let sum = d.saturating_sub(b).saturating_sub(c).saturating_add(a);
            let mean = sum / area;
            let src = raw[y * w + x] as u32;
            out[y * w + x] = if src < mean.saturating_sub(40) {
                0
            } else {
                255
            };
        }
    }
    image::GrayImage::from_raw(w as u32, h as u32, out).unwrap_or_else(|| gray.clone())
}

fn apply_tone(gray: image::GrayImage, tone: Tone) -> image::GrayImage {
    match tone {
        Tone::Raw => gray,
        Tone::Soft => {
            let mut soft = blur3(&gray);
            stretch(&mut soft);
            soft
        }
        Tone::Sharp => {
            let soft = blur3(&gray);
            let wide = blur3(&blur3(&soft));
            let mut out = vec![0u8; soft.as_raw().len()];
            for (i, slot) in out.iter_mut().enumerate() {
                let s = soft.as_raw().get(i).copied().unwrap_or(0) as i32;
                let w = wide.as_raw().get(i).copied().unwrap_or(0) as i32;
                *slot = (s + 2 * (s - w)).clamp(0, 255) as u8;
            }
            let mut out = image::GrayImage::from_raw(gray.width(), gray.height(), out)
                .unwrap_or_else(|| gray.clone());
            stretch(&mut out);
            out
        }
        Tone::Ink => {
            let soft = blur3(&blur3(&gray));
            let mut stretched = soft;
            stretch(&mut stretched);
            local_ink(&stretched)
        }
    }
}

fn sample_bilinear(gray: &image::GrayImage, x: f32, y: f32) -> u8 {
    let (w, h) = gray.dimensions();
    if w == 0 || h == 0 || x < 0.0 || y < 0.0 || x > (w - 1) as f32 || y > (h - 1) as f32 {
        return 255;
    }
    let x0 = x.floor() as u32;
    let y0 = y.floor() as u32;
    let x1 = (x0 + 1).min(w - 1);
    let y1 = (y0 + 1).min(h - 1);
    let fx = x - x0 as f32;
    let fy = y - y0 as f32;
    let p00 = gray.get_pixel(x0, y0)[0] as f32;
    let p10 = gray.get_pixel(x1, y0)[0] as f32;
    let p01 = gray.get_pixel(x0, y1)[0] as f32;
    let p11 = gray.get_pixel(x1, y1)[0] as f32;
    let top = p00 + (p10 - p00) * fx;
    let bottom = p01 + (p11 - p01) * fx;
    (top + (bottom - top) * fy).clamp(0.0, 255.0) as u8
}

fn rotate(gray: &image::GrayImage, degrees: f32) -> image::GrayImage {
    if degrees == 0.0 {
        return gray.clone();
    }
    let (w, h) = gray.dimensions();
    if w == 0 || h == 0 {
        return gray.clone();
    }
    let radians = degrees.to_radians();
    let cos = radians.cos();
    let sin = radians.sin();
    let nw = ((w as f32 * cos.abs() + h as f32 * sin.abs()).ceil() as u32).max(1);
    let nh = ((w as f32 * sin.abs() + h as f32 * cos.abs()).ceil() as u32).max(1);
    let mut out = image::GrayImage::from_pixel(nw, nh, image::Luma([255]));
    let scx = (w as f32 - 1.0) / 2.0;
    let scy = (h as f32 - 1.0) / 2.0;
    let dcx = (nw as f32 - 1.0) / 2.0;
    let dcy = (nh as f32 - 1.0) / 2.0;
    for y in 0..nh {
        for x in 0..nw {
            let dx = x as f32 - dcx;
            let dy = y as f32 - dcy;
            let sx = cos * dx + sin * dy + scx;
            let sy = -sin * dx + cos * dy + scy;
            let value = sample_bilinear(gray, sx, sy);
            out.put_pixel(x, y, image::Luma([value]));
        }
    }
    out
}

fn decode_rqrr(gray: &image::GrayImage) -> Option<String> {
    let (w, h) = gray.dimensions();
    if w == 0 || h == 0 {
        return None;
    }
    let raw = gray.as_raw();
    let width = w as usize;
    let mut prepared =
        rqrr::PreparedImage::prepare_from_greyscale(w as usize, h as usize, |x, y| {
            raw.get(y.saturating_mul(width).saturating_add(x))
                .copied()
                .unwrap_or(255)
        });
    for grid in prepared.detect_grids() {
        if let Ok((_meta, text)) = grid.decode() {
            if !text.is_empty() {
                return Some(text);
            }
        }
    }
    None
}

fn attempt_sized(gray: &image::GrayImage, a: Attempt, deadline: Instant) -> Option<String> {
    if Instant::now() >= deadline {
        return None;
    }
    let rotated = rotate(gray, a.rot);
    let toned = apply_tone(rotated, a.tone);
    if Instant::now() >= deadline {
        return None;
    }
    decode_rqrr(&toned)
}

fn attempt(gray: &image::GrayImage, a: Attempt, deadline: Instant) -> Option<String> {
    if Instant::now() >= deadline {
        return None;
    }
    let cropped = match a.area {
        Some(area) => crop_frac(gray, area),
        None => gray.clone(),
    };
    let resized = resize_max(&cropped, a.size);
    attempt_sized(&resized, a, deadline)
}

fn near_boxes(gray: &image::GrayImage, deadline: Instant) -> Vec<BoxFrac> {
    if Instant::now() >= deadline {
        return Vec::new();
    }
    let ink = apply_tone(gray.clone(), Tone::Ink);
    if Instant::now() >= deadline {
        return Vec::new();
    }
    let (w, h) = ink.dimensions();
    if w == 0 || h == 0 {
        return Vec::new();
    }
    let cell = ((w.max(h) as f32 / 45.0).ceil() as u32).max(1);
    let cw = w.div_ceil(cell);
    let ch = h.div_ceil(cell);
    let mut mix = vec![0f32; (cw as usize).saturating_mul(ch as usize)];
    let raw = ink.as_raw();
    for cy in 0..ch {
        for cx in 0..cw {
            let mut dark = 0u32;
            let mut total = 0u32;
            for y in cy * cell..((cy + 1) * cell).min(h) {
                for x in cx * cell..((cx + 1) * cell).min(w) {
                    total += 1;
                    if raw.get(y as usize * w as usize + x as usize) == Some(&0) {
                        dark += 1;
                    }
                }
            }
            let f = dark as f32 / total.max(1) as f32;
            if let Some(slot) = mix.get_mut(cy as usize * cw as usize + cx as usize) {
                *slot = f * (1.0 - f) * 4.0;
            }
        }
    }
    let cw = cw as usize;
    let ch = ch as usize;
    let stride = cw.saturating_add(1);
    let mut integral = vec![0f32; stride.saturating_mul(ch.saturating_add(1))];
    for y in 0..ch {
        for x in 0..cw {
            let v = mix.get(y * cw + x).copied().unwrap_or(0.0) - 0.62;
            let above = integral.get(y * stride + x + 1).copied().unwrap_or(0.0);
            let left = integral.get((y + 1) * stride + x).copied().unwrap_or(0.0);
            let diag = integral.get(y * stride + x).copied().unwrap_or(0.0);
            if let Some(slot) = integral.get_mut((y + 1) * stride + x + 1) {
                *slot = v + above + left - diag;
            }
        }
    }
    let max_side = cw.min(ch);
    let mut found: Vec<(f32, usize, usize, usize)> = Vec::new();
    for side in 4..=max_side {
        if Instant::now() >= deadline {
            return Vec::new();
        }
        for y in 0..=ch - side {
            for x in 0..=cw - side {
                let a = integral.get(y * stride + x).copied().unwrap_or(0.0);
                let b = integral.get(y * stride + x + side).copied().unwrap_or(0.0);
                let c = integral
                    .get((y + side) * stride + x)
                    .copied()
                    .unwrap_or(0.0);
                let d = integral
                    .get((y + side) * stride + x + side)
                    .copied()
                    .unwrap_or(0.0);
                let score = d - b - c + a;
                if score > 0.0 {
                    found.push((score, x, y, side));
                }
            }
        }
    }
    found.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    let mut best: Vec<(usize, usize, usize)> = Vec::new();
    for (_, x, y, side) in found {
        if best.len() >= 2 {
            break;
        }
        if best.iter().any(|&(bx, by, bs)| {
            (bx as i64 - x as i64).unsigned_abs() < bs.max(side) as u64
                && (by as i64 - y as i64).unsigned_abs() < bs.max(side) as u64
        }) {
            continue;
        }
        best.push((x, y, side));
    }
    let mut out = Vec::new();
    for (x, y, side) in best {
        for pad in [0.3f32, 0.12] {
            let pad = side as f32 * pad;
            let x0 = ((x as f32 - pad).max(0.0) * cell as f32 / w as f32).clamp(0.0, 1.0);
            let y0 = ((y as f32 - pad).max(0.0) * cell as f32 / h as f32).clamp(0.0, 1.0);
            let x1 = (((x + side) as f32 + pad) * cell as f32 / w as f32).clamp(0.0, 1.0);
            let y1 = (((y + side) as f32 + pad) * cell as f32 / h as f32).clamp(0.0, 1.0);
            if x1 > x0 && y1 > y0 {
                out.push(BoxFrac {
                    x: x0,
                    y: y0,
                    w: x1 - x0,
                    h: y1 - y0,
                });
            }
        }
    }
    out
}

fn accept_text(text: String, other: &mut Option<String>) -> Option<QrResult> {
    let parsed = parse_rgq1(&text);
    if parsed.is_some() {
        return Some(QrResult { text, parsed });
    }
    match other {
        Some(previous) if *previous == text => Some(QrResult { text, parsed: None }),
        Some(_) => None,
        None => {
            *other = Some(text);
            None
        }
    }
}

fn run_attempt(
    gray: &image::GrayImage,
    a: Attempt,
    deadline: Instant,
    other: &mut Option<String>,
) -> Option<QrResult> {
    let text = attempt(gray, a, deadline)?;
    if Instant::now() >= deadline {
        return None;
    }
    accept_text(text, other)
}

fn tile(x: f32, y: f32) -> BoxFrac {
    BoxFrac {
        x,
        y,
        w: 0.5,
        h: 0.5,
    }
}

fn region_right() -> BoxFrac {
    BoxFrac {
        x: 0.35,
        y: 0.1,
        w: 0.65,
        h: 0.8,
    }
}

pub fn decode_image(bytes: &[u8]) -> Result<QrResult, QrError> {
    let start = Instant::now();
    // 마지막 시도가 3초를 넘기지 않도록 여유를 둔다.
    let deadline = start + QR_BUDGET.saturating_sub(Duration::from_millis(100));
    let gray = decode_limited(bytes)?;
    let mut other: Option<String> = None;
    let right = region_right();
    let mid_right = tile(0.5, 0.25);
    let mut plan: Vec<Attempt> = vec![
        Attempt {
            size: 700,
            tone: Tone::Raw,
            rot: 0.0,
            area: None,
        },
        Attempt {
            size: 900,
            tone: Tone::Raw,
            rot: 0.0,
            area: None,
        },
        Attempt {
            size: 1000,
            tone: Tone::Raw,
            rot: 0.0,
            area: Some(right),
        },
        Attempt {
            size: 700,
            tone: Tone::Sharp,
            rot: 0.0,
            area: Some(mid_right),
        },
        Attempt {
            size: 700,
            tone: Tone::Soft,
            rot: 0.0,
            area: Some(mid_right),
        },
        Attempt {
            size: 1000,
            tone: Tone::Sharp,
            rot: 0.0,
            area: Some(right),
        },
        Attempt {
            size: 1000,
            tone: Tone::Soft,
            rot: 0.0,
            area: Some(right),
        },
        Attempt {
            size: 1200,
            tone: Tone::Sharp,
            rot: 0.0,
            area: Some(right),
        },
        Attempt {
            size: 1200,
            tone: Tone::Soft,
            rot: 0.0,
            area: Some(right),
        },
        Attempt {
            size: 1000,
            tone: Tone::Raw,
            rot: 0.0,
            area: Some(mid_right),
        },
        Attempt {
            size: 1000,
            tone: Tone::Sharp,
            rot: 0.0,
            area: Some(mid_right),
        },
        Attempt {
            size: 1000,
            tone: Tone::Soft,
            rot: 0.0,
            area: Some(mid_right),
        },
        Attempt {
            size: 1200,
            tone: Tone::Raw,
            rot: 0.0,
            area: None,
        },
        Attempt {
            size: 2200,
            tone: Tone::Soft,
            rot: 0.0,
            area: None,
        },
        Attempt {
            size: 3000,
            tone: Tone::Raw,
            rot: 0.0,
            area: None,
        },
    ];
    for area in [
        BoxFrac {
            x: 0.0,
            y: 0.1,
            w: 0.65,
            h: 0.8,
        },
        BoxFrac {
            x: 0.2,
            y: 0.0,
            w: 0.6,
            h: 1.0,
        },
    ] {
        for (size, tone) in [
            (700, Tone::Raw),
            (700, Tone::Sharp),
            (1000, Tone::Raw),
            (1000, Tone::Sharp),
            (1000, Tone::Soft),
        ] {
            plan.push(Attempt {
                size,
                tone,
                rot: 0.0,
                area: Some(area),
            });
        }
    }
    for (x, y) in [
        (0.5, 0.0),
        (0.5, 0.5),
        (0.25, 0.25),
        (0.0, 0.25),
        (0.25, 0.0),
        (0.25, 0.5),
        (0.0, 0.0),
        (0.0, 0.5),
    ] {
        for (size, tone) in [
            (700, Tone::Raw),
            (700, Tone::Sharp),
            (1000, Tone::Raw),
            (1000, Tone::Ink),
            (1000, Tone::Sharp),
        ] {
            plan.push(Attempt {
                size,
                tone,
                rot: 0.0,
                area: Some(tile(x, y)),
            });
        }
    }
    for (size, tone) in [
        (2200, Tone::Raw),
        (1400, Tone::Raw),
        (1400, Tone::Ink),
        (1800, Tone::Sharp),
        (2200, Tone::Ink),
    ] {
        plan.push(Attempt {
            size,
            tone,
            rot: 0.0,
            area: None,
        });
    }
    let mut avg_cost = Duration::from_millis(500);
    for a in plan {
        let now = Instant::now();
        if now >= deadline || now + avg_cost > deadline {
            break;
        }
        let started = Instant::now();
        let done = run_attempt(&gray, a, deadline, &mut other);
        avg_cost = ((avg_cost * 3 + started.elapsed()) / 4).max(Duration::from_millis(400));
        if let Some(done) = done {
            return Ok(done);
        }
    }

    for rot in [90.0, 180.0, 270.0] {
        let now = Instant::now();
        if now >= deadline || now + avg_cost > deadline {
            break;
        }
        let a = Attempt {
            size: 1000,
            tone: Tone::Raw,
            rot,
            area: None,
        };
        let started = Instant::now();
        let done = run_attempt(&gray, a, deadline, &mut other);
        avg_cost = ((avg_cost * 3 + started.elapsed()) / 4).max(Duration::from_millis(400));
        if let Some(done) = done {
            return Ok(done);
        }
    }

    if Instant::now() < deadline {
        let base900 = resize_max(&gray, 900);
        let boxes = near_boxes(&base900, deadline);
        let mut plan: Vec<Attempt> = Vec::new();
        for area in boxes.iter().copied() {
            for (size, tone) in [
                (520, Tone::Raw),
                (520, Tone::Ink),
                (760, Tone::Ink),
                (1000, Tone::Sharp),
                (400, Tone::Soft),
            ] {
                plan.push(Attempt {
                    size,
                    tone,
                    rot: 0.0,
                    area: Some(area),
                });
            }
        }
        if let Some(area) = boxes.first().copied() {
            for (size, tone, rot) in [
                (640, Tone::Ink, 25.0),
                (640, Tone::Ink, -25.0),
                (640, Tone::Sharp, 45.0),
                (760, Tone::Raw, 25.0),
                (760, Tone::Raw, -25.0),
                (880, Tone::Sharp, 15.0),
                (880, Tone::Sharp, -15.0),
            ] {
                plan.push(Attempt {
                    size,
                    tone,
                    rot,
                    area: Some(area),
                });
            }
        }
        for a in plan {
            let now = Instant::now();
            if now >= deadline || now + avg_cost > deadline {
                break;
            }
            let started = Instant::now();
            let done = run_attempt(&gray, a, deadline, &mut other);
            avg_cost = ((avg_cost * 3 + started.elapsed()) / 4).max(Duration::from_millis(400));
            if let Some(done) = done {
                return Ok(done);
            }
        }
    }

    match other {
        Some(text) => Ok(QrResult { text, parsed: None }),
        None => Err(QrError::NoQr),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{GrayImage, ImageEncoder, Luma, Rgb, RgbImage};

    const PAYLOAD: &str = "RG1 L3 2026-12-10 08:30 사무실-PC3\nF:124 N:37 ID:1A2B3C4D C:6412\n1 그 PC 를 멈춥니다\n2 랜선을 뽑습니다\n3 118 에 상담합니다\n02-1234-5678\n";
    const QR_MATRIX: &str = include_str!("../web/qr-matrix.txt");

    #[test]
    fn crc_matches_standard_vector() {
        assert_eq!(crc16_ccitt_false(b"123456789"), 0x29b1);
    }

    #[test]
    fn rgq1_parse_checks_crc() {
        let parsed = parse_rgq1(PAYLOAD).expect("parsed");
        assert_eq!(parsed.level, 3);
        assert_eq!(parsed.time, "2026-12-10 08:30");
        assert_eq!(parsed.host, "사무실-PC3");
        assert_eq!(parsed.fam, "124");
        assert_eq!(parsed.files, 37);
        assert_eq!(parsed.id, "1A2B3C4D");
        assert!(parsed.crc_ok);
        let bad = PAYLOAD.replace("C:6412", "C:0000");
        let parsed = parse_rgq1(&bad).expect("parsed");
        assert!(!parsed.crc_ok);
        assert!(parse_rgq1("not a qr").is_none());
    }

    fn fill_gray(img: &mut GrayImage, x: u32, y: u32, w: u32, h: u32, value: u8) {
        let (iw, ih) = img.dimensions();
        for yy in y..y.saturating_add(h).min(ih) {
            for xx in x..x.saturating_add(w).min(iw) {
                img.put_pixel(xx, yy, Luma([value]));
            }
        }
    }

    fn fill_rgb(img: &mut RgbImage, x: u32, y: u32, w: u32, h: u32, color: Rgb<u8>) {
        let (iw, ih) = img.dimensions();
        for yy in y..y.saturating_add(h).min(ih) {
            for xx in x..x.saturating_add(w).min(iw) {
                img.put_pixel(xx, yy, color);
            }
        }
    }

    fn blit(dst: &mut RgbImage, src: &RgbImage, ox: i64, oy: i64) {
        let (dw, dh) = dst.dimensions();
        for y in 0..src.height() {
            let dy = oy + y as i64;
            if dy < 0 || dy >= dh as i64 {
                continue;
            }
            for x in 0..src.width() {
                let dx = ox + x as i64;
                if dx < 0 || dx >= dw as i64 {
                    continue;
                }
                dst.put_pixel(dx as u32, dy as u32, *src.get_pixel(x, y));
            }
        }
    }

    fn render_qr_size(size: u32) -> GrayImage {
        let rows: Vec<&str> = QR_MATRIX.lines().collect();
        let n = rows.len() as u32;
        let mut img = GrayImage::from_pixel(size, size, Luma([255]));
        let module = size as f32 / (n + 8) as f32;
        for (y, row) in rows.iter().enumerate() {
            for (x, ch) in row.chars().enumerate() {
                if ch == '#' {
                    let x0 = ((x as u32 + 4) as f32 * module).round() as u32;
                    let x1 = ((x as u32 + 5) as f32 * module).round() as u32;
                    let y0 = ((y as u32 + 4) as f32 * module).round() as u32;
                    let y1 = ((y as u32 + 5) as f32 * module).round() as u32;
                    fill_gray(
                        &mut img,
                        x0,
                        y0,
                        x1.saturating_sub(x0),
                        y1.saturating_sub(y0),
                        0,
                    );
                }
            }
        }
        img
    }

    fn scene(dpr: u32) -> RgbImage {
        let (w, h) = (800 * dpr, 1060 * dpr);
        let mut img = RgbImage::from_pixel(w, h, Rgb([125, 117, 102]));
        fill_rgb(
            &mut img,
            40 * dpr,
            80 * dpr,
            720 * dpr,
            820 * dpr,
            Rgb([255, 255, 255]),
        );
        fill_rgb(
            &mut img,
            40 * dpr,
            80 * dpr,
            720 * dpr,
            60 * dpr,
            Rgb([196, 22, 28]),
        );
        for i in 0..7u32 {
            fill_rgb(
                &mut img,
                80 * dpr,
                (190 + i * 55) * dpr,
                320 * dpr,
                20 * dpr,
                Rgb([30, 30, 30]),
            );
        }
        let qr = render_qr_size(300 * dpr);
        let qr = image::DynamicImage::ImageLuma8(qr).to_rgb8();
        blit(&mut img, &qr, (430 * dpr) as i64, (330 * dpr) as i64);
        img
    }

    fn sample_rgb(img: &RgbImage, x: f32, y: f32, bg: Rgb<u8>) -> Rgb<u8> {
        let (w, h) = img.dimensions();
        if w == 0 || h == 0 || x < 0.0 || y < 0.0 || x > (w - 1) as f32 || y > (h - 1) as f32 {
            return bg;
        }
        let x0 = x.floor() as u32;
        let y0 = y.floor() as u32;
        let x1 = (x0 + 1).min(w - 1);
        let y1 = (y0 + 1).min(h - 1);
        let fx = x - x0 as f32;
        let fy = y - y0 as f32;
        let p00 = img.get_pixel(x0, y0).0;
        let p10 = img.get_pixel(x1, y0).0;
        let p01 = img.get_pixel(x0, y1).0;
        let p11 = img.get_pixel(x1, y1).0;
        let mut out = [0u8; 3];
        for (c, slot) in out.iter_mut().enumerate() {
            let top = p00[c] as f32 + (p10[c] as f32 - p00[c] as f32) * fx;
            let bottom = p01[c] as f32 + (p11[c] as f32 - p01[c] as f32) * fx;
            *slot = (top + (bottom - top) * fy).clamp(0.0, 255.0) as u8;
        }
        Rgb(out)
    }

    fn rotate_rgb(img: &RgbImage, degrees: f32, bg: Rgb<u8>) -> RgbImage {
        let (w, h) = img.dimensions();
        let radians = degrees.to_radians();
        let cos = radians.cos();
        let sin = radians.sin();
        let nw = ((w as f32 * cos.abs() + h as f32 * sin.abs()).ceil() as u32).max(1);
        let nh = ((w as f32 * sin.abs() + h as f32 * cos.abs()).ceil() as u32).max(1);
        let mut out = RgbImage::from_pixel(nw, nh, bg);
        let scx = (w as f32 - 1.0) / 2.0;
        let scy = (h as f32 - 1.0) / 2.0;
        let dcx = (nw as f32 - 1.0) / 2.0;
        let dcy = (nh as f32 - 1.0) / 2.0;
        for y in 0..nh {
            for x in 0..nw {
                let dx = x as f32 - dcx;
                let dy = y as f32 - dcy;
                let sx = cos * dx + sin * dy + scx;
                let sy = -sin * dx + cos * dy + scy;
                out.put_pixel(x, y, sample_rgb(img, sx, sy, bg));
            }
        }
        out
    }

    fn place_center(img: &RgbImage, w: u32, h: u32, bg: Rgb<u8>) -> RgbImage {
        let mut out = RgbImage::from_pixel(w, h, bg);
        let ox = (w as i64 - img.width() as i64) / 2;
        let oy = (h as i64 - img.height() as i64) / 2;
        blit(&mut out, img, ox, oy);
        out
    }

    fn scale_rgb(img: &RgbImage, factor: f32) -> RgbImage {
        let nw = ((img.width() as f32 * factor).round() as u32).max(1);
        let nh = ((img.height() as f32 * factor).round() as u32).max(1);
        image::imageops::resize(img, nw, nh, image::imageops::FilterType::Triangle)
    }

    fn perspective(img: &RgbImage, bg: Rgb<u8>) -> RgbImage {
        let (w, h) = img.dimensions();
        let src = [
            (0.0, 0.0),
            (w as f32, 0.0),
            (w as f32, h as f32),
            (0.0, h as f32),
        ];
        let dst = [
            (0.0, 0.0),
            (w as f32 * 0.86, h as f32 * 0.10),
            (w as f32 * 0.92, h as f32 * 0.88),
            (0.0, h as f32),
        ];
        let coeff = perspective_coeff(dst, src);
        let mut out = RgbImage::from_pixel(w, h, bg);
        for y in 0..h {
            for x in 0..w {
                let (a, b, c, d, e, f, g, hh) = coeff;
                let den = g * x as f32 + hh * y as f32 + 1.0;
                if den.abs() < 1e-6 {
                    continue;
                }
                let sx = (a * x as f32 + b * y as f32 + c) / den;
                let sy = (d * x as f32 + e * y as f32 + f) / den;
                out.put_pixel(x, y, sample_rgb(img, sx, sy, bg));
            }
        }
        out
    }

    fn perspective_coeff(
        from: [(f32, f32); 4],
        to: [(f32, f32); 4],
    ) -> (f32, f32, f32, f32, f32, f32, f32, f32) {
        let mut a = [[0f64; 9]; 8];
        for i in 0..4 {
            let (x, y) = (from[i].0 as f64, from[i].1 as f64);
            let (u, v) = (to[i].0 as f64, to[i].1 as f64);
            a[i * 2] = [x, y, 1.0, 0.0, 0.0, 0.0, -u * x, -u * y, u];
            a[i * 2 + 1] = [0.0, 0.0, 0.0, x, y, 1.0, -v * x, -v * y, v];
        }
        for col in 0..8 {
            let mut pivot = col;
            for row in col + 1..8 {
                if a[row][col].abs() > a[pivot][col].abs() {
                    pivot = row;
                }
            }
            a.swap(col, pivot);
            let div = a[col][col];
            if div.abs() < 1e-9 {
                return (1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0);
            }
            for item in a[col].iter_mut().skip(col) {
                *item /= div;
            }
            let pivot = a[col];
            for (row, values) in a.iter_mut().enumerate() {
                if row == col {
                    continue;
                }
                let factor = values[col];
                for (dst, src) in values.iter_mut().skip(col).zip(pivot.iter().skip(col)) {
                    *dst -= factor * *src;
                }
            }
        }
        (
            a[0][8] as f32,
            a[1][8] as f32,
            a[2][8] as f32,
            a[3][8] as f32,
            a[4][8] as f32,
            a[5][8] as f32,
            a[6][8] as f32,
            a[7][8] as f32,
        )
    }

    fn adjust(img: &RgbImage, brightness: f32, contrast: f32) -> RgbImage {
        let mut out = img.clone();
        for p in out.pixels_mut() {
            for c in 0..3 {
                let v = p[c] as f32 / 255.0 * brightness;
                let v = (v - 0.5) * contrast + 0.5;
                p[c] = (v.clamp(0.0, 1.0) * 255.0) as u8;
            }
        }
        out
    }

    fn add_noise(img: &RgbImage, amount: f32, seed: u32) -> RgbImage {
        let (w, h) = img.dimensions();
        let mut state = seed;
        let mut small = GrayImage::new((w / 2).max(1), (h / 2).max(1));
        for p in small.pixels_mut() {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            p[0] = ((state >> 16) & 255) as u8;
        }
        let noise = image::imageops::resize(&small, w, h, image::imageops::FilterType::Triangle);
        let mut out = img.clone();
        for (p, n) in out.pixels_mut().zip(noise.pixels()) {
            for c in 0..3 {
                let v = p[c] as f32 * (1.0 - amount) + n[0] as f32 * amount;
                p[c] = v.clamp(0.0, 255.0) as u8;
            }
        }
        out
    }

    fn jpeg(img: &RgbImage) -> Vec<u8> {
        let mut out = Vec::new();
        let encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 72);
        encoder
            .write_image(
                img.as_raw(),
                img.width(),
                img.height(),
                image::ExtendedColorType::Rgb8,
            )
            .expect("jpeg");
        out
    }

    #[derive(Clone, Copy)]
    enum Shot {
        Tilted,
        Blurred,
        Dim,
        Perspective,
        Small,
        Noisy,
    }

    fn photo(shot: Shot) -> Vec<u8> {
        let dpr = 1;
        let bg = Rgb([125, 117, 102]);
        let base = scene(dpr);
        let (w, h) = (base.width(), base.height());
        let frame = match shot {
            Shot::Tilted => {
                let moved = rotate_rgb(&base, 5.0, bg);
                let scaled = scale_rgb(&moved, 0.92);
                place_center(&scaled, w, h, bg)
            }
            Shot::Blurred => {
                let moved = rotate_rgb(&base, -4.0, bg);
                let scaled = scale_rgb(&moved, 1.05);
                let blurred = image::imageops::blur(&scaled, 1.0 * dpr as f32);
                place_center(&blurred, w, h, bg)
            }
            Shot::Dim => {
                let moved = rotate_rgb(&base, 3.0, bg);
                let frame = place_center(&moved, w, h, bg);
                adjust(&frame, 0.6, 0.9)
            }
            Shot::Perspective => {
                let moved = rotate_rgb(&base, -5.0, bg);
                let warped = perspective(&moved, bg);
                place_center(&warped, w, h, bg)
            }
            Shot::Small => {
                let moved = rotate_rgb(&base, -6.0, bg);
                let scaled = scale_rgb(&moved, 0.42);
                place_center(&scaled, w, h, bg)
            }
            Shot::Noisy => {
                let moved = rotate_rgb(&base, 7.0, bg);
                let scaled = scale_rgb(&moved, 0.95);
                let blurred = image::imageops::blur(&scaled, 0.6 * dpr as f32);
                place_center(&blurred, w, h, bg)
            }
        };
        let amount = match shot {
            Shot::Tilted | Shot::Blurred | Shot::Small => 0.08,
            Shot::Dim => 0.15,
            Shot::Perspective => 0.10,
            Shot::Noisy => 0.1,
        };
        jpeg(&add_noise(&frame, amount, 12_345))
    }

    fn check_photo(name: &str, bytes: &[u8]) {
        let at = Instant::now();
        let result = decode_image(bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert!(
            at.elapsed() < Duration::from_secs(3),
            "{name}: {} ms",
            at.elapsed().as_millis()
        );
        assert_eq!(result.text, PAYLOAD, "{name}");
        let parsed = result.parsed.unwrap_or_else(|| panic!("{name}: parsed"));
        assert!(parsed.crc_ok, "{name}");
        assert_eq!(parsed.id, "1A2B3C4D", "{name}");
    }

    #[test]
    fn decodes_six_photo_like_images() {
        for (name, shot) in [
            ("perspective", Shot::Perspective),
            ("blurred", Shot::Blurred),
            ("noisy", Shot::Noisy),
            ("dim", Shot::Dim),
            ("tilted", Shot::Tilted),
            ("small", Shot::Small),
        ] {
            check_photo(name, &photo(shot));
        }
    }

    fn render_qr() -> GrayImage {
        let rows: Vec<&str> = QR_MATRIX.lines().collect();
        let n = rows.len() as u32;
        assert!(rows.iter().all(|r| r.len() as u32 == n));
        let scale = 6u32;
        let quiet = 4u32;
        let dim = (n + quiet * 2) * scale;
        let mut img = GrayImage::from_pixel(dim, dim, Luma([255u8]));
        for (y, row) in rows.iter().enumerate() {
            for (x, ch) in row.chars().enumerate() {
                if ch == '#' {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            let px = (x as u32 + quiet) * scale + dx;
                            let py = (y as u32 + quiet) * scale + dy;
                            img.put_pixel(px, py, Luma([0u8]));
                        }
                    }
                }
            }
        }
        img
    }

    fn check_image(bytes: &[u8]) {
        let result = decode_image(bytes).expect("decode");
        assert_eq!(result.text, PAYLOAD);
        let parsed = result.parsed.expect("parsed");
        assert_eq!(parsed.id, "1A2B3C4D");
        assert!(parsed.crc_ok);
    }

    #[test]
    fn decodes_rendered_qr_image() {
        let img = render_qr();
        let mut png = Vec::new();
        image::DynamicImage::ImageLuma8(img.clone())
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .expect("png");
        check_image(&png);

        let mut bmp = Vec::new();
        image::DynamicImage::ImageLuma8(img.clone())
            .write_to(&mut std::io::Cursor::new(&mut bmp), image::ImageFormat::Bmp)
            .expect("bmp");
        check_image(&bmp);

        let mut jpg = Vec::new();
        let encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpg, 95);
        image::ImageEncoder::write_image(
            encoder,
            img.as_raw(),
            img.width(),
            img.height(),
            image::ExtendedColorType::L8,
        )
        .expect("jpeg");
        check_image(&jpg);
    }
}

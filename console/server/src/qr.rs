use serde::Serialize;

pub const MAX_IMAGE_BYTES: usize = 12 * 1024 * 1024;
pub const MAX_PIXELS: u64 = 40_000_000;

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
    if parts.next().is_some()
        || fam.is_empty()
        || !fam.bytes().all(|b| b.is_ascii_digit())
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

pub fn decode_image(bytes: &[u8]) -> Result<QrResult, QrError> {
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
    let gray = image.to_luma8();
    let (gw, gh) = gray.dimensions();
    let raw = gray.as_raw();
    let width = gw as usize;
    let mut prepared =
        rqrr::PreparedImage::prepare_from_greyscale(gw as usize, gh as usize, |x, y| {
            raw.get(y.saturating_mul(width).saturating_add(x))
                .copied()
                .unwrap_or(255)
        });
    for grid in prepared.detect_grids() {
        if let Ok((_meta, text)) = grid.decode() {
            if !text.is_empty() {
                let parsed = parse_rgq1(&text);
                return Ok(QrResult { text, parsed });
            }
        }
    }
    Err(QrError::NoQr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{GrayImage, Luma};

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

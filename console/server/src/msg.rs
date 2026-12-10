use std::collections::VecDeque;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

pub const PACKET_LEN: usize = 128;
pub const MAX_PEERS: usize = 256;
pub const MAX_PER_SECOND: u32 = 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Msg {
    pub typ: u8,
    pub level: u8,
    pub flags: u8,
    pub site_id: u32,
    pub agent_id: [u8; 8],
    pub boot_id: u32,
    pub seq: u32,
    pub unix_time: u32,
    pub fam_mask: u16,
    pub total: u16,
    pub mm_60: u16,
    pub files_est: u16,
    pub os_code: u8,
    pub src_caps: u8,
    pub agent_ver: u16,
    pub host: String,
    pub note: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsgError {
    Length,
    Header,
    Mac,
    Range,
}

fn take<const N: usize>(buf: &[u8], off: usize) -> Result<[u8; N], MsgError> {
    let end = off.checked_add(N).ok_or(MsgError::Length)?;
    let src = buf.get(off..end).ok_or(MsgError::Length)?;
    src.try_into().map_err(|_| MsgError::Length)
}

fn text_field(bytes: &[u8]) -> Result<String, MsgError> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    if bytes
        .get(end..)
        .is_some_and(|rest| rest.iter().any(|&b| b != 0))
    {
        return Err(MsgError::Range);
    }
    let raw = bytes.get(..end).ok_or(MsgError::Range)?;
    std::str::from_utf8(raw)
        .map(str::to_owned)
        .map_err(|_| MsgError::Range)
}

pub fn parse(packet: &[u8], key: &[u8; 32]) -> Result<Msg, MsgError> {
    if packet.len() != PACKET_LEN {
        return Err(MsgError::Length);
    }
    if packet.get(..4) != Some(b"RGM1") || packet.get(4) != Some(&1) {
        return Err(MsgError::Header);
    }
    let body = packet.get(..112).ok_or(MsgError::Length)?;
    let tag = packet.get(112..128).ok_or(MsgError::Length)?;
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| MsgError::Mac)?;
    mac.update(body);
    let full = mac.finalize().into_bytes();
    let expected = full.get(..16).ok_or(MsgError::Mac)?;
    if expected.ct_eq(tag).unwrap_u8() != 1 {
        return Err(MsgError::Mac);
    }

    let typ = *packet.get(5).ok_or(MsgError::Header)?;
    let level = *packet.get(6).ok_or(MsgError::Header)?;
    let flags = *packet.get(7).ok_or(MsgError::Header)?;
    if !(1..=5).contains(&typ) || level > 3 || flags & !3 != 0 {
        return Err(MsgError::Range);
    }
    let os_code = *packet.get(40).ok_or(MsgError::Range)?;
    if !matches!(os_code, 0 | 51 | 61 | 62 | 63 | 100) {
        return Err(MsgError::Range);
    }
    let fam_mask = u16::from_le_bytes(take::<2>(packet, 32)?);
    if fam_mask & !0x01ff != 0 {
        return Err(MsgError::Range);
    }
    let host = text_field(&take::<32>(packet, 44)?)?;
    let note = text_field(&take::<36>(packet, 76)?)?;

    Ok(Msg {
        typ,
        level,
        flags,
        site_id: u32::from_le_bytes(take::<4>(packet, 8)?),
        agent_id: take::<8>(packet, 12)?,
        boot_id: u32::from_le_bytes(take::<4>(packet, 20)?),
        seq: u32::from_le_bytes(take::<4>(packet, 24)?),
        unix_time: u32::from_le_bytes(take::<4>(packet, 28)?),
        fam_mask,
        total: u16::from_le_bytes(take::<2>(packet, 34)?),
        mm_60: u16::from_le_bytes(take::<2>(packet, 36)?),
        files_est: u16::from_le_bytes(take::<2>(packet, 38)?),
        os_code,
        src_caps: *packet.get(41).ok_or(MsgError::Range)?,
        agent_ver: u16::from_le_bytes(take::<2>(packet, 42)?),
        host,
        note,
    })
}

pub fn agent_id_hex(id: &[u8; 8]) -> String {
    let mut out = String::with_capacity(16);
    for b in id {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[derive(Clone, Debug)]
pub struct Peer {
    pub agent_id: [u8; 8],
    pub boot_id: u32,
    pub seq: u32,
    pub last_ms: i64,
    seen_boots: Vec<u32>,
    recent: VecDeque<i64>,
}

#[derive(Clone, Debug, Default)]
pub struct PeerTable {
    peers: Vec<Peer>,
}

impl PeerTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load(&mut self, agent_id: [u8; 8], boot_id: u32, seq: u32, old_boot: Option<u32>) {
        let mut seen = vec![boot_id];
        if let Some(old) = old_boot {
            if old != boot_id {
                seen.push(old);
            }
        }
        let peer = Peer {
            agent_id,
            boot_id,
            seq,
            last_ms: 0,
            seen_boots: seen,
            recent: VecDeque::new(),
        };
        if self.peers.len() < MAX_PEERS {
            self.peers.push(peer);
        } else if let Some(slot) = self.peers.first_mut() {
            *slot = peer;
        }
    }

    pub fn accept(&mut self, m: &Msg, now_ms: i64) -> bool {
        if m.seq == 0 {
            return false;
        }
        let idx = self.peers.iter().position(|p| p.agent_id == m.agent_id);
        let idx = match idx {
            Some(i) => i,
            None => {
                let peer = Peer {
                    agent_id: m.agent_id,
                    boot_id: m.boot_id,
                    seq: m.seq,
                    last_ms: now_ms,
                    seen_boots: vec![m.boot_id],
                    recent: VecDeque::from([now_ms]),
                };
                if self.peers.len() < MAX_PEERS {
                    self.peers.push(peer);
                } else {
                    let mut oldest = 0;
                    for i in 1..self.peers.len() {
                        if self.peers.get(i).is_some_and(|p| {
                            self.peers
                                .get(oldest)
                                .is_some_and(|o| p.last_ms < o.last_ms)
                        }) {
                            oldest = i;
                        }
                    }
                    if let Some(slot) = self.peers.get_mut(oldest) {
                        *slot = peer;
                    }
                }
                return true;
            }
        };
        let Some(peer) = self.peers.get_mut(idx) else {
            return false;
        };
        let new_boot = m.boot_id != peer.boot_id;
        if new_boot {
            if peer.seen_boots.contains(&m.boot_id) {
                return false;
            }
        } else if m.seq <= peer.seq {
            return false;
        }
        while peer
            .recent
            .front()
            .is_some_and(|t| now_ms.saturating_sub(*t) >= 1000)
        {
            peer.recent.pop_front();
        }
        if peer.recent.len() >= MAX_PER_SECOND as usize {
            return false;
        }
        peer.recent.push_back(now_ms);
        if new_boot {
            if !peer.seen_boots.contains(&peer.boot_id) {
                if peer.seen_boots.len() >= 16 {
                    peer.seen_boots.remove(0);
                }
                peer.seen_boots.push(peer.boot_id);
            }
            peer.boot_id = m.boot_id;
        }
        peer.seq = m.seq;
        peer.last_ms = now_ms;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(seq: u32, boot: u32) -> Msg {
        Msg {
            typ: 1,
            level: 0,
            flags: 0,
            site_id: 0,
            agent_id: [1, 2, 3, 4, 5, 6, 7, 8],
            boot_id: boot,
            seq,
            unix_time: 0,
            fam_mask: 0,
            total: 0,
            mm_60: 0,
            files_est: 0,
            os_code: 100,
            src_caps: 0,
            agent_ver: 1,
            host: "pc".into(),
            note: String::new(),
        }
    }

    #[test]
    fn vector_packets_parse() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../../contracts/vectors/rgm1.json"))
                .expect("vector json");
        let key_hex = v.get("site_key").and_then(|x| x.as_str()).expect("key");
        let key_bytes = hex_to_32(key_hex);
        let vectors = v
            .get("vectors")
            .and_then(|x| x.as_array())
            .expect("vectors");
        for item in vectors {
            let packet_hex = item.get("packet").and_then(|x| x.as_str()).expect("packet");
            let packet = hex_bytes(packet_hex);
            let msg = parse(&packet, &key_bytes).expect("parse vector");
            let f = item.get("fields").expect("fields");
            assert_eq!(
                msg.typ,
                f.get("type").and_then(|x| x.as_u64()).expect("type") as u8
            );
            assert_eq!(
                msg.level,
                f.get("level").and_then(|x| x.as_u64()).expect("level") as u8
            );
            assert_eq!(
                msg.flags,
                f.get("flags").and_then(|x| x.as_u64()).expect("flags") as u8
            );
            assert_eq!(
                msg.boot_id,
                f.get("boot_id").and_then(|x| x.as_u64()).expect("boot") as u32
            );
            assert_eq!(
                msg.seq,
                f.get("seq").and_then(|x| x.as_u64()).expect("seq") as u32
            );
            assert_eq!(
                msg.fam_mask,
                f.get("fam_mask").and_then(|x| x.as_u64()).expect("fam") as u16
            );
            assert_eq!(
                msg.total,
                f.get("total").and_then(|x| x.as_u64()).expect("total") as u16
            );
            assert_eq!(
                msg.mm_60,
                f.get("mm_60").and_then(|x| x.as_u64()).expect("mm") as u16
            );
            assert_eq!(
                msg.files_est,
                f.get("files_est").and_then(|x| x.as_u64()).expect("files") as u16
            );
            assert_eq!(
                msg.os_code,
                f.get("os_code").and_then(|x| x.as_u64()).expect("os") as u8
            );
            assert_eq!(
                msg.agent_ver,
                f.get("agent_ver").and_then(|x| x.as_u64()).expect("ver") as u16
            );
            assert_eq!(
                msg.host,
                f.get("host").and_then(|x| x.as_str()).expect("host")
            );
            assert_eq!(
                msg.note,
                f.get("note").and_then(|x| x.as_str()).expect("note")
            );
            let aid = f.get("agent_id").and_then(|x| x.as_str()).expect("aid");
            assert_eq!(agent_id_hex(&msg.agent_id), aid);
            let site = f.get("site").and_then(|x| x.as_str()).expect("site");
            assert_eq!(msg.site_id, crc32fast::hash(site.as_bytes()));
        }
    }

    #[test]
    fn bad_packets_are_rejected() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../../contracts/vectors/rgm1.json"))
                .expect("vector json");
        let key_bytes = hex_to_32(v.get("site_key").and_then(|x| x.as_str()).expect("key"));
        let packet = hex_bytes(
            v.get("vectors")
                .and_then(|x| x.as_array())
                .and_then(|a| a.first())
                .and_then(|x| x.get("packet"))
                .and_then(|x| x.as_str())
                .expect("packet"),
        );
        assert_eq!(parse(&packet[..127], &key_bytes), Err(MsgError::Length));
        let mut bad = packet.clone();
        if let Some(b) = bad.get_mut(0) {
            *b ^= 1;
        }
        assert_eq!(parse(&bad, &key_bytes), Err(MsgError::Header));
        let mut bad = packet;
        if let Some(b) = bad.get_mut(112) {
            *b ^= 1;
        }
        assert_eq!(parse(&bad, &key_bytes), Err(MsgError::Mac));
    }

    #[test]
    fn replay_and_boot_rules() {
        let mut t = PeerTable::new();
        let mut m = sample(1, 10);
        assert!(t.accept(&m, 1000));
        assert!(!t.accept(&m, 1001));
        m.seq = 2;
        assert!(t.accept(&m, 1002));
        m.boot_id = 11;
        m.seq = 1;
        assert!(t.accept(&m, 1003));
        m.boot_id = 10;
        m.seq = 99;
        assert!(!t.accept(&m, 1004));
        m.boot_id = 12;
        m.seq = 1;
        assert!(t.accept(&m, 1005));
        m.boot_id = 10;
        assert!(!t.accept(&m, 1006));
        m.boot_id = 12;
        m.seq = 0;
        assert!(!t.accept(&m, 1007));
    }

    #[test]
    fn rate_limit_is_per_agent_per_second() {
        let mut t = PeerTable::new();
        for seq in 1..=25u32 {
            let m = sample(seq, 1);
            assert_eq!(t.accept(&m, 5_000), seq <= MAX_PER_SECOND);
        }
        let m = sample(26, 1);
        assert!(t.accept(&m, 6_000));
    }

    fn hex_bytes(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let bytes = s.as_bytes();
        let mut i = 0;
        while i + 1 < bytes.len() {
            let hi = (bytes.get(i).copied().unwrap_or(0) as char)
                .to_digit(16)
                .unwrap_or(0);
            let lo = (bytes.get(i + 1).copied().unwrap_or(0) as char)
                .to_digit(16)
                .unwrap_or(0);
            out.push((hi * 16 + lo) as u8);
            i += 2;
        }
        out
    }

    fn hex_to_32(s: &str) -> [u8; 32] {
        let v = hex_bytes(s);
        let mut out = [0u8; 32];
        for (i, b) in v.into_iter().take(32).enumerate() {
            if let Some(slot) = out.get_mut(i) {
                *slot = b;
            }
        }
        out
    }
}

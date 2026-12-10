use std::sync::Mutex;

use rusqlite::{params, Connection, Row};
use serde_json::{json, Value};

use crate::analyst::Report;
use crate::msg::{agent_id_hex, Msg};

pub type PeerState = (String, u32, u32, Option<u32>);

pub const SILENCE_MS: i64 = 180_000;
pub const REPORT_ATTACH_MS: i64 = 10 * 60 * 1000;
const YEAR_MS: i64 = 365 * 24 * 60 * 60 * 1000;

#[derive(Clone, Debug)]
pub struct AgentRow {
    pub agent_id: String,
    pub boot_id: u32,
    pub seq: u32,
    pub old_boot: Option<u32>,
    pub host: String,
    pub os_code: u8,
    pub level: u8,
    pub state: String,
    pub flags: u8,
    pub total: u16,
    pub fam_mask: u16,
    pub files_est: u16,
    pub mm_60: u16,
    pub agent_ver: u16,
    pub src_caps: u8,
    pub site_id: u32,
    pub first_seen: i64,
    pub last_seen: i64,
    pub note: String,
}

impl AgentRow {
    pub fn sticky(&self) -> bool {
        self.state == "silent" && self.level >= 2
    }

    pub fn os_name(&self) -> &'static str {
        match self.os_code {
            51 | 52 => "Windows XP",
            60 => "Windows Vista",
            61 => "Windows 7",
            62 => "Windows 8",
            63 => "Windows 8.1",
            100 => "Windows 10 / 11",
            _ => "알 수 없음",
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "agent_id": self.agent_id,
            "host": self.host,
            "os": self.os_name(),
            "level": self.level,
            "state": self.state,
            "total": self.total,
            "fam_mask": self.fam_mask,
            "files_est": self.files_est,
            "mm_60": self.mm_60,
            "agent_ver": self.agent_ver,
            "portable": self.flags & 2 != 0,
            "test": self.flags & 1 != 0,
            "last_seen": self.last_seen,
            "first_seen": self.first_seen,
            "note": self.note,
        })
    }
}

#[derive(Clone, Debug)]
pub struct IncidentRow {
    pub id: i64,
    pub agent_id: String,
    pub host: String,
    pub opened: i64,
    pub updated: i64,
    pub level: u8,
    pub state: String,
    pub files_est: u16,
    pub fam_mask: u16,
    pub summary: String,
    pub report_json: Option<String>,
    pub analysis_json: Option<String>,
}

impl IncidentRow {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "agent_id": self.agent_id,
            "host": self.host,
            "opened": self.opened,
            "updated": self.updated,
            "level": self.level,
            "state": self.state,
            "files_est": self.files_est,
            "fam_mask": self.fam_mask,
            "summary": self.summary,
        })
    }
}

#[derive(Clone, Debug)]
pub struct TimelineRow {
    pub at: i64,
    pub kind: String,
    pub level: u8,
    pub text: String,
}

impl TimelineRow {
    pub fn to_json(&self) -> Value {
        json!({"at": self.at, "kind": self.kind, "level": self.level, "text": self.text})
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransitionError {
    NotFound,
    Invalid,
}

pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    pub fn open(path: &std::path::Path) -> Result<Self, String> {
        let conn = Connection::open(path).map_err(|e| format!("DB 열기 실패: {e}"))?;
        Self::init(conn)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory().map_err(|e| format!("DB 만들기 실패: {e}"))?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, String> {
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| format!("DB WAL 설정 실패: {e}"))?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(|e| format!("DB 동기화 설정 실패: {e}"))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| format!("DB 대기 설정 실패: {e}"))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS agents(
               agent_id TEXT PRIMARY KEY,
               boot_id INTEGER NOT NULL,
               seq INTEGER NOT NULL,
               old_boot INTEGER,
               host TEXT NOT NULL,
               os_code INTEGER NOT NULL,
               level INTEGER NOT NULL,
               state TEXT NOT NULL,
               flags INTEGER NOT NULL,
               total INTEGER NOT NULL,
               fam_mask INTEGER NOT NULL,
               files_est INTEGER NOT NULL,
               mm_60 INTEGER NOT NULL,
               agent_ver INTEGER NOT NULL,
               src_caps INTEGER NOT NULL,
               site_id INTEGER NOT NULL,
               first_seen INTEGER NOT NULL,
               last_seen INTEGER NOT NULL,
               note TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_agents_seen ON agents(last_seen);
             CREATE TABLE IF NOT EXISTS incidents(
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               agent_id TEXT NOT NULL,
               host TEXT NOT NULL,
               opened INTEGER NOT NULL,
               updated INTEGER NOT NULL,
               level INTEGER NOT NULL,
               state TEXT NOT NULL,
               files_est INTEGER NOT NULL,
               fam_mask INTEGER NOT NULL,
               summary TEXT NOT NULL,
               report_json TEXT,
               report_incident_id TEXT,
               analysis_json TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_incidents_agent ON incidents(agent_id, id);
             CREATE UNIQUE INDEX IF NOT EXISTS idx_incidents_report ON incidents(agent_id, report_incident_id);
             CREATE TABLE IF NOT EXISTS timeline(
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               incident_id INTEGER NOT NULL,
               at INTEGER NOT NULL,
               kind TEXT NOT NULL,
               level INTEGER NOT NULL,
               text TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_timeline_incident ON timeline(incident_id, id);",
        )
        .map_err(|e| format!("DB 표 만들기 실패: {e}"))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, String> {
        self.conn.lock().map_err(|_| "DB 잠금 실패".to_string())
    }

    pub fn purge(&self, now: i64) -> Result<(), String> {
        let cutoff = now.saturating_sub(YEAR_MS);
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM timeline WHERE incident_id IN (SELECT id FROM incidents WHERE updated < ?1)",
            params![cutoff],
        )
        .map_err(|e| e.to_string())?;
        conn.execute("DELETE FROM incidents WHERE updated < ?1", params![cutoff])
            .map_err(|e| e.to_string())?;
        conn.execute("DELETE FROM timeline WHERE at < ?1", params![cutoff])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn meta_get(&self, key: &str) -> Result<Option<String>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare("SELECT value FROM meta WHERE key = ?1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query(params![key]).map_err(|e| e.to_string())?;
        match rows.next().map_err(|e| e.to_string())? {
            Some(row) => row.get::<_, String>(0).map(Some).map_err(|e| e.to_string()),
            None => Ok(None),
        }
    }

    pub fn meta_set(&self, key: &str, value: &str) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO meta(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value = ?2",
            params![key, value],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn installed_version(&self) -> Result<u64, String> {
        Ok(self
            .meta_get("bundle_version")?
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0))
    }

    pub fn set_installed_version(&self, version: u64) -> Result<(), String> {
        self.meta_set("bundle_version", &version.to_string())
    }

    fn agent_from_row(row: &Row<'_>) -> rusqlite::Result<AgentRow> {
        Ok(AgentRow {
            agent_id: row.get(0)?,
            boot_id: row.get::<_, i64>(1)? as u32,
            seq: row.get::<_, i64>(2)? as u32,
            old_boot: row.get::<_, Option<i64>>(3)?.map(|v| v as u32),
            host: row.get(4)?,
            os_code: row.get::<_, i64>(5)? as u8,
            level: row.get::<_, i64>(6)? as u8,
            state: row.get(7)?,
            flags: row.get::<_, i64>(8)? as u8,
            total: row.get::<_, i64>(9)? as u16,
            fam_mask: row.get::<_, i64>(10)? as u16,
            files_est: row.get::<_, i64>(11)? as u16,
            mm_60: row.get::<_, i64>(12)? as u16,
            agent_ver: row.get::<_, i64>(13)? as u16,
            src_caps: row.get::<_, i64>(14)? as u8,
            site_id: row.get::<_, i64>(15)? as u32,
            first_seen: row.get(16)?,
            last_seen: row.get(17)?,
            note: row.get(18)?,
        })
    }

    pub fn agents(&self) -> Result<Vec<AgentRow>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare("SELECT agent_id, boot_id, seq, old_boot, host, os_code, level, state, flags, total, fam_mask, files_est, mm_60, agent_ver, src_caps, site_id, first_seen, last_seen, note FROM agents")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], Self::agent_from_row)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        out.sort_by(|a, b| {
            b.sticky()
                .cmp(&a.sticky())
                .then_with(|| b.last_seen.cmp(&a.last_seen))
                .then_with(|| a.agent_id.cmp(&b.agent_id))
        });
        Ok(out)
    }

    pub fn peer_state(&self) -> Result<Vec<PeerState>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare("SELECT agent_id, boot_id, seq, old_boot FROM agents")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)? as u32,
                    row.get::<_, i64>(2)? as u32,
                    row.get::<_, Option<i64>>(3)?.map(|v| v as u32),
                ))
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    fn upsert_agent(conn: &Connection, a: &AgentRow) -> Result<(), String> {
        conn.execute(
            "INSERT INTO agents(agent_id, boot_id, seq, old_boot, host, os_code, level, state, flags, total, fam_mask, files_est, mm_60, agent_ver, src_caps, site_id, first_seen, last_seen, note)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)
             ON CONFLICT(agent_id) DO UPDATE SET
               boot_id=?2, seq=?3, old_boot=?4, host=?5, os_code=?6, level=?7, state=?8,
               flags=?9, total=?10, fam_mask=?11, files_est=?12, mm_60=?13, agent_ver=?14,
               src_caps=?15, site_id=?16, first_seen=?17, last_seen=?18, note=?19",
            params![
                a.agent_id,
                a.boot_id as i64,
                a.seq as i64,
                a.old_boot.map(|v| v as i64),
                a.host,
                a.os_code as i64,
                a.level as i64,
                a.state,
                a.flags as i64,
                a.total as i64,
                a.fam_mask as i64,
                a.files_est as i64,
                a.mm_60 as i64,
                a.agent_ver as i64,
                a.src_caps as i64,
                a.site_id as i64,
                a.first_seen,
                a.last_seen,
                a.note,
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn apply_msg(&self, m: &Msg, now: i64) -> Result<(AgentRow, Option<IncidentRow>), String> {
        let agent_id = agent_id_hex(&m.agent_id);
        let conn = self.lock()?;
        let existing = {
            let mut stmt = conn
                .prepare("SELECT agent_id, boot_id, seq, old_boot, host, os_code, level, state, flags, total, fam_mask, files_est, mm_60, agent_ver, src_caps, site_id, first_seen, last_seen, note FROM agents WHERE agent_id = ?1")
                .map_err(|e| e.to_string())?;
            let mut rows = stmt.query(params![agent_id]).map_err(|e| e.to_string())?;
            match rows.next().map_err(|e| e.to_string())? {
                Some(row) => Some(Self::agent_from_row(row).map_err(|e| e.to_string())?),
                None => None,
            }
        };
        let first_seen = existing.as_ref().map_or(now, |a| a.first_seen);
        let mut host = m.host.clone();
        if host.is_empty() {
            if let Some(old) = existing.as_ref() {
                host = old.host.clone();
            }
        }
        let old_boot = match existing.as_ref() {
            Some(old) if old.boot_id != m.boot_id => Some(old.boot_id),
            Some(old) => old.old_boot,
            None => None,
        };
        let (level, state) = if m.typ == 4 {
            (m.level, "stopped".to_string())
        } else if m.typ == 3 {
            (0, "ok".to_string())
        } else {
            let state = match m.level {
                0 => "ok",
                1 => "caution",
                2 => "warning",
                _ => "danger",
            };
            (m.level, state.to_string())
        };
        let agent = AgentRow {
            agent_id: agent_id.clone(),
            boot_id: m.boot_id,
            seq: m.seq,
            old_boot,
            host: host.clone(),
            os_code: m.os_code,
            level,
            state,
            flags: m.flags,
            total: m.total,
            fam_mask: m.fam_mask,
            files_est: m.files_est,
            mm_60: m.mm_60,
            agent_ver: m.agent_ver,
            src_caps: m.src_caps,
            site_id: m.site_id,
            first_seen,
            last_seen: now,
            note: m.note.clone(),
        };
        Self::upsert_agent(&conn, &agent)?;
        let incident = if m.typ == 2 {
            Some(Self::alert_incident(
                &conn,
                &agent_id,
                &host,
                m.level,
                m.files_est,
                m.fam_mask,
                now,
            )?)
        } else {
            None
        };
        Ok((agent, incident))
    }

    fn alert_incident(
        conn: &Connection,
        agent_id: &str,
        host: &str,
        level: u8,
        files_est: u16,
        fam_mask: u16,
        now: i64,
    ) -> Result<IncidentRow, String> {
        let existing = {
            let mut stmt = conn
                .prepare("SELECT id FROM incidents WHERE agent_id = ?1 AND state != 'closed' AND updated >= ?2 ORDER BY id DESC LIMIT 1")
                .map_err(|e| e.to_string())?;
            let mut rows = stmt
                .query(params![agent_id, now.saturating_sub(REPORT_ATTACH_MS)])
                .map_err(|e| e.to_string())?;
            match rows.next().map_err(|e| e.to_string())? {
                Some(row) => Some(row.get::<_, i64>(0).map_err(|e| e.to_string())?),
                None => None,
            }
        };
        let summary = format!(
            "{} 에서 단계 {} 경보",
            if host.is_empty() {
                "이름 없는 PC"
            } else {
                host
            },
            level
        );
        let id = match existing {
            Some(id) => {
                conn.execute(
                    "UPDATE incidents SET updated=?2, level=MAX(level,?3), files_est=MAX(files_est,?4), fam_mask=fam_mask|?5, summary=?6 WHERE id=?1",
                    params![id, now, level as i64, files_est as i64, fam_mask as i64, summary],
                )
                .map_err(|e| e.to_string())?;
                id
            }
            None => {
                conn.execute(
                    "INSERT INTO incidents(agent_id, host, opened, updated, level, state, files_est, fam_mask, summary) VALUES(?1,?2,?3,?3,?4,'open',?5,?6,?7)",
                    params![agent_id, host, now, level as i64, files_est as i64, fam_mask as i64, summary],
                )
                .map_err(|e| e.to_string())?;
                conn.last_insert_rowid()
            }
        };
        Self::add_timeline(conn, id, now, "alert", level, &summary)?;
        Self::incident_by_id(conn, id)?.ok_or_else(|| "사건을 찾을 수 없습니다".to_string())
    }

    pub fn attach_report(&self, report: &Report, raw: &str, now: i64) -> Result<i64, String> {
        let conn = self.lock()?;
        let fam_mask = report.fam_mask();
        let host = report.host.clone();
        let summary = format!(
            "{} 사건 기록 접수 (단계 {})",
            if host.is_empty() {
                "이름 없는 PC"
            } else {
                &host
            },
            report.level
        );
        let existing_by_report = {
            let mut stmt = conn
                .prepare("SELECT id, report_json FROM incidents WHERE report_incident_id = ?1 AND agent_id = ?2")
                .map_err(|e| e.to_string())?;
            let mut rows = stmt
                .query(params![report.incident_id, report.agent_id])
                .map_err(|e| e.to_string())?;
            match rows.next().map_err(|e| e.to_string())? {
                Some(row) => Some((
                    row.get::<_, i64>(0).map_err(|e| e.to_string())?,
                    row.get::<_, Option<String>>(1).map_err(|e| e.to_string())?,
                )),
                None => None,
            }
        };
        let (id, changed) = match existing_by_report {
            Some((id, old)) => {
                let changed = old.as_deref() != Some(raw);
                conn.execute(
                    "UPDATE incidents SET updated=?2, host=?3, level=?4, fam_mask=?5, summary=?6, report_json=?7, analysis_json=NULL WHERE id=?1",
                    params![id, now, host, report.level as i64, fam_mask as i64, summary, raw],
                )
                .map_err(|e| e.to_string())?;
                (id, changed)
            }
            None => {
                let open = {
                    let mut stmt = conn
                        .prepare("SELECT id FROM incidents WHERE agent_id = ?1 AND report_incident_id IS NULL AND updated >= ?2 ORDER BY id DESC LIMIT 1")
                        .map_err(|e| e.to_string())?;
                    let mut rows = stmt
                        .query(params![
                            report.agent_id,
                            now.saturating_sub(REPORT_ATTACH_MS)
                        ])
                        .map_err(|e| e.to_string())?;
                    match rows.next().map_err(|e| e.to_string())? {
                        Some(row) => Some(row.get::<_, i64>(0).map_err(|e| e.to_string())?),
                        None => None,
                    }
                };
                match open {
                    Some(id) => {
                        conn.execute(
                            "UPDATE incidents SET updated=?2, host=?3, level=?4, fam_mask=?5, summary=?6, report_json=?7, report_incident_id=?8, analysis_json=NULL WHERE id=?1",
                            params![id, now, host, report.level as i64, fam_mask as i64, summary, raw, report.incident_id],
                        )
                        .map_err(|e| e.to_string())?;
                        (id, true)
                    }
                    None => {
                        conn.execute(
                            "INSERT INTO incidents(agent_id, host, opened, updated, level, state, files_est, fam_mask, summary, report_json, report_incident_id) VALUES(?1,?2,?3,?3,?4,'open',0,?5,?6,?7,?8)",
                            params![report.agent_id, host, now, report.level as i64, fam_mask as i64, summary, raw, report.incident_id],
                        )
                        .map_err(|e| e.to_string())?;
                        (conn.last_insert_rowid(), true)
                    }
                }
            }
        };
        if changed {
            Self::replace_report_timeline(&conn, id, report, now)?;
            Self::add_timeline(&conn, id, now, "report", report.level, &summary)?;
        }
        Ok(id)
    }

    fn replace_report_timeline(
        conn: &Connection,
        id: i64,
        report: &Report,
        now: i64,
    ) -> Result<(), String> {
        conn.execute(
            "DELETE FROM timeline WHERE incident_id = ?1 AND kind = 'level'",
            params![id],
        )
        .map_err(|e| e.to_string())?;
        let last_dt = report.timeline.iter().map(|t| t.dt_ms).max().unwrap_or(0);
        for entry in &report.timeline {
            let delta = last_dt.saturating_sub(entry.dt_ms);
            let at = now.saturating_sub(delta.min(i64::MAX as u64) as i64);
            let text = format!("단계 {} 기록", entry.level);
            Self::add_timeline(conn, id, at, "level", entry.level, &text)?;
        }
        Ok(())
    }

    fn incident_from_row(row: &Row<'_>) -> rusqlite::Result<IncidentRow> {
        Ok(IncidentRow {
            id: row.get(0)?,
            agent_id: row.get(1)?,
            host: row.get(2)?,
            opened: row.get(3)?,
            updated: row.get(4)?,
            level: row.get::<_, i64>(5)? as u8,
            state: row.get(6)?,
            files_est: row.get::<_, i64>(7)? as u16,
            fam_mask: row.get::<_, i64>(8)? as u16,
            summary: row.get(9)?,
            report_json: row.get(10)?,
            analysis_json: row.get(12)?,
        })
    }

    const INCIDENT_COLS: &'static str = "id, agent_id, host, opened, updated, level, state, files_est, fam_mask, summary, report_json, report_incident_id, analysis_json";

    fn incident_by_id(conn: &Connection, id: i64) -> Result<Option<IncidentRow>, String> {
        let sql = format!(
            "SELECT {} FROM incidents WHERE id = ?1",
            Self::INCIDENT_COLS
        );
        let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
        let mut rows = stmt.query(params![id]).map_err(|e| e.to_string())?;
        match rows.next().map_err(|e| e.to_string())? {
            Some(row) => Self::incident_from_row(row)
                .map(Some)
                .map_err(|e| e.to_string()),
            None => Ok(None),
        }
    }

    pub fn incident(&self, id: i64) -> Result<Option<IncidentRow>, String> {
        let conn = self.lock()?;
        Self::incident_by_id(&conn, id)
    }

    pub fn incidents(&self, limit: usize, before: Option<i64>) -> Result<Vec<IncidentRow>, String> {
        let conn = self.lock()?;
        let limit = limit.clamp(1, 500) as i64;
        let mut out = Vec::new();
        match before {
            Some(before) => {
                let sql = format!(
                    "SELECT {} FROM incidents WHERE id < ?1 ORDER BY id DESC LIMIT ?2",
                    Self::INCIDENT_COLS
                );
                let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map(params![before, limit], Self::incident_from_row)
                    .map_err(|e| e.to_string())?;
                for row in rows {
                    out.push(row.map_err(|e| e.to_string())?);
                }
            }
            None => {
                let sql = format!(
                    "SELECT {} FROM incidents ORDER BY id DESC LIMIT ?1",
                    Self::INCIDENT_COLS
                );
                let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map(params![limit], Self::incident_from_row)
                    .map_err(|e| e.to_string())?;
                for row in rows {
                    out.push(row.map_err(|e| e.to_string())?);
                }
            }
        }
        Ok(out)
    }

    pub fn timeline(&self, incident_id: i64) -> Result<Vec<TimelineRow>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT at, kind, level, text FROM timeline WHERE incident_id = ?1 ORDER BY id",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![incident_id], |row| {
                Ok(TimelineRow {
                    at: row.get(0)?,
                    kind: row.get(1)?,
                    level: row.get::<_, i64>(2)? as u8,
                    text: row.get(3)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    fn add_timeline(
        conn: &Connection,
        incident_id: i64,
        at: i64,
        kind: &str,
        level: u8,
        text: &str,
    ) -> Result<(), String> {
        conn.execute(
            "INSERT INTO timeline(incident_id, at, kind, level, text) VALUES(?1,?2,?3,?4,?5)",
            params![incident_id, at, kind, level as i64, text],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    fn transition(
        &self,
        id: i64,
        note: &str,
        now: i64,
        close: bool,
    ) -> Result<IncidentRow, TransitionError> {
        let conn = self.lock().map_err(|_| TransitionError::Invalid)?;
        let incident = Self::incident_by_id(&conn, id)
            .map_err(|_| TransitionError::Invalid)?
            .ok_or(TransitionError::NotFound)?;
        let new_state = if close {
            if incident.state == "closed" {
                return Ok(incident);
            }
            "closed"
        } else {
            if incident.state == "closed" {
                return Err(TransitionError::Invalid);
            }
            "acked"
        };
        conn.execute(
            "UPDATE incidents SET state=?2, updated=?3 WHERE id=?1",
            params![id, new_state, now],
        )
        .map_err(|_| TransitionError::Invalid)?;
        let kind = if close { "close" } else { "ack" };
        let text = if note.is_empty() {
            if close {
                "사건을 닫았습니다."
            } else {
                "확인했습니다."
            }
        } else {
            note
        };
        Self::add_timeline(&conn, id, now, kind, incident.level, text)
            .map_err(|_| TransitionError::Invalid)?;
        Self::incident_by_id(&conn, id)
            .map_err(|_| TransitionError::Invalid)?
            .ok_or(TransitionError::NotFound)
    }

    pub fn ack(&self, id: i64, note: &str, now: i64) -> Result<IncidentRow, TransitionError> {
        self.transition(id, note, now, false)
    }

    pub fn close(&self, id: i64, note: &str, now: i64) -> Result<IncidentRow, TransitionError> {
        self.transition(id, note, now, true)
    }

    pub fn set_analysis(&self, id: i64, analysis_json: &str) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE incidents SET analysis_json=?2 WHERE id=?1",
            params![id, analysis_json],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn check_silence(&self, now: i64) -> Result<Vec<(AgentRow, Option<IncidentRow>)>, String> {
        let conn = self.lock()?;
        let cutoff = now.saturating_sub(SILENCE_MS);
        let mut stmt = conn
            .prepare("SELECT agent_id, boot_id, seq, old_boot, host, os_code, level, state, flags, total, fam_mask, files_est, mm_60, agent_ver, src_caps, site_id, first_seen, last_seen, note FROM agents WHERE state != 'silent' AND state != 'stopped' AND last_seen <= ?1")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![cutoff], Self::agent_from_row)
            .map_err(|e| e.to_string())?;
        let mut stale = Vec::new();
        for row in rows {
            stale.push(row.map_err(|e| e.to_string())?);
        }
        drop(stmt);
        let mut out = Vec::new();
        for mut agent in stale {
            agent.state = "silent".into();
            Self::upsert_agent(&conn, &agent)?;
            let mut incident = None;
            if agent.level >= 2 {
                let found = {
                    let mut stmt = conn
                        .prepare("SELECT id FROM incidents WHERE agent_id = ?1 AND state != 'closed' ORDER BY id DESC LIMIT 1")
                        .map_err(|e| e.to_string())?;
                    let mut rows = stmt
                        .query(params![agent.agent_id])
                        .map_err(|e| e.to_string())?;
                    match rows.next().map_err(|e| e.to_string())? {
                        Some(row) => Some(row.get::<_, i64>(0).map_err(|e| e.to_string())?),
                        None => None,
                    }
                };
                if let Some(id) = found {
                    let text = "오래 소식이 없어 조용함 상태로 바뀌었습니다.";
                    Self::add_timeline(&conn, id, now, "silence", agent.level, text)?;
                    conn.execute(
                        "UPDATE incidents SET updated=?2 WHERE id=?1",
                        params![id, now],
                    )
                    .map_err(|e| e.to_string())?;
                    incident = Self::incident_by_id(&conn, id)?;
                }
            }
            out.push((agent, incident));
        }
        Ok(out)
    }
}

pub fn report_fam_mask(fam: &[u32]) -> u16 {
    let mut mask = 0u16;
    for (i, score) in fam.iter().enumerate().take(9) {
        if *score > 0 {
            mask |= 1u16 << i;
        }
    }
    mask
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyst::Report;

    fn msg(seq: u32, typ: u8, level: u8) -> Msg {
        Msg {
            typ,
            level,
            flags: 1,
            site_id: 0,
            agent_id: [0, 0, 0, 0, 0, 0, 0, 1],
            boot_id: 1,
            seq,
            unix_time: 0,
            fam_mask: if level > 0 { 11 } else { 0 },
            total: if level > 0 { 130 } else { 0 },
            mm_60: 12,
            files_est: 37,
            os_code: 51,
            src_caps: 33,
            agent_ver: 1,
            host: "회계-PC3".into(),
            note: "backup_tool.exe".into(),
        }
    }

    fn report() -> Report {
        serde_json::from_value(json!({
            "schema":"RGI1",
            "incident_id":"1a2b3c4d",
            "agent_id":"0000000000000001",
            "host":"회계-PC3",
            "os_code":51,
            "wall":1000,
            "level":3,
            "total":130,
            "fam":[50,45,0,30,0,5,0,0,0],
            "feat":[0,0,0,0,0,0,0,0,12],
            "timeline":[{"dt_ms":0,"level":1}],
            "paths":["C:\\Users\\%U%\\문서\\예산.xlsx"],
            "suspects":[{"image":"a.exe","pid":7,"age_s":20,"wr_kbps":900,"loc":4}],
            "cmds":[],
            "caps":33,
            "test_flag":1
        }))
        .expect("report")
    }

    #[test]
    fn alert_then_report_makes_one_incident() {
        let store = Store::open_in_memory().expect("store");
        let (_, inc) = store.apply_msg(&msg(1, 2, 3), 1_000).expect("alert");
        assert!(inc.is_some());
        assert_eq!(store.incidents(100, None).expect("list").len(), 1);
        let rep = report();
        let raw = serde_json::to_string(&rep).expect("raw");
        let id = store.attach_report(&rep, &raw, 2_000).expect("attach");
        let list = store.incidents(100, None).expect("list");
        assert_eq!(list.len(), 1);
        assert_eq!(list.first().map(|i| i.id), Some(id));
        let detail = store.incident(id).expect("get").expect("incident");
        assert!(detail.report_json.is_some());

        // 기록이 먼저 붙은 뒤에 온 경보도 같은 사건이다
        store.apply_msg(&msg(2, 2, 3), 3_000).expect("alert again");
        assert_eq!(store.incidents(100, None).expect("list").len(), 1);

        // 다른 PC 가 같은 사건 번호를 보내도 남의 사건을 덮지 않는다
        let mut other = report();
        other.agent_id = "0000000000000002".into();
        let raw = serde_json::to_string(&other).expect("raw");
        store.attach_report(&other, &raw, 4_000).expect("attach");
        assert_eq!(store.incidents(100, None).expect("list").len(), 2);
    }

    #[test]
    fn silence_uses_injected_clock_and_pins_agent() {
        let store = Store::open_in_memory().expect("store");
        store.apply_msg(&msg(1, 2, 2), 1_000).expect("alert");
        assert!(store
            .check_silence(1_000 + SILENCE_MS - 1)
            .expect("check")
            .is_empty());
        let changed = store.check_silence(1_000 + SILENCE_MS).expect("check");
        assert_eq!(changed.len(), 1);
        let agents = store.agents().expect("agents");
        assert_eq!(agents.first().map(|a| a.state.as_str()), Some("silent"));
        assert!(agents.first().is_some_and(|a| a.sticky()));
        let inc = store.incidents(10, None).expect("list");
        let first = inc.first().expect("incident");
        let timeline = store.timeline(first.id).expect("timeline");
        assert!(timeline.iter().any(|t| t.kind == "silence"));
        assert!(store
            .check_silence(2_000 + SILENCE_MS)
            .expect("check")
            .is_empty());
    }

    #[test]
    fn state_machine_and_persistence() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("console.db");
        let store = Store::open(&path).expect("open");
        store.apply_msg(&msg(1, 2, 2), 1_000).expect("alert");
        let id = store
            .incidents(10, None)
            .expect("list")
            .first()
            .expect("inc")
            .id;
        let acked = store.ack(id, "확인", 2_000).expect("ack");
        assert_eq!(acked.state, "acked");
        let acked_again = store.ack(id, "", 3_000).expect("ack again");
        assert_eq!(acked_again.state, "acked");
        let closed = store.close(id, "", 4_000).expect("close");
        assert_eq!(closed.state, "closed");
        assert!(store.ack(id, "", 5_000).is_err());
        drop(store);
        let store = Store::open(&path).expect("reopen");
        assert_eq!(
            store.incident(id).expect("get").expect("inc").state,
            "closed"
        );
        assert_eq!(store.agents().expect("agents").len(), 1);
    }

    #[test]
    fn report_after_ten_minutes_is_new_incident() {
        let store = Store::open_in_memory().expect("store");
        store.apply_msg(&msg(1, 2, 3), 1_000).expect("alert");
        let rep = report();
        let raw = serde_json::to_string(&rep).expect("raw");
        store
            .attach_report(&rep, &raw, 1_000 + REPORT_ATTACH_MS + 1)
            .expect("attach");
        assert_eq!(store.incidents(100, None).expect("list").len(), 2);
    }

    #[test]
    fn installed_version_roundtrip() {
        let store = Store::open_in_memory().expect("store");
        assert_eq!(store.installed_version().expect("version"), 0);
        store.set_installed_version(7).expect("set");
        assert_eq!(store.installed_version().expect("version"), 7);
        store.set_installed_version(9).expect("set");
        assert_eq!(store.installed_version().expect("version"), 9);
    }

    #[test]
    fn fam_mask_from_report() {
        assert_eq!(report_fam_mask(&[50, 45, 0, 30, 0, 5, 0, 0, 0]), 0b101011);
    }
}

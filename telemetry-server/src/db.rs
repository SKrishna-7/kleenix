use crate::config::RETENTION_SECS;
use rusqlite::{params, Connection};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

/// Stores **only** hashed `install_id`, `app_version`, `distro`, `arch`, `first_seen`, `last_seen`.
/// Never stores IPs, User-Agent strings, hostnames, emails, or scan data.
#[derive(Clone)]
pub struct TelemetryDb {
    conn: Arc<Mutex<Connection>>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CountEntry {
    pub label: String,
    pub count: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct StatsReport {
    pub daily_active_installs: i64,
    pub monthly_active_installs: i64,
    pub total_installs: i64,
    pub versions: Vec<CountEntry>,
    pub distros: Vec<CountEntry>,
    pub arches: Vec<CountEntry>,
}

pub fn hash_install_id(install_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(install_id.as_bytes());
    hex::encode(h.finalize())
}

impl TelemetryDb {
    pub fn open(path: &str) -> Result<Self, rusqlite::Error> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS installs (
               install_hash TEXT PRIMARY KEY,
               app_version TEXT NOT NULL,
               distro TEXT NOT NULL,
               arch TEXT NOT NULL,
               first_seen INTEGER NOT NULL,
               last_seen INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_installs_last_seen ON installs(last_seen);",
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [
                path.to_string(),
                format!("{path}-wal"),
                format!("{path}-shm"),
            ] {
                if let Ok(meta) = std::fs::symlink_metadata(&p) {
                    if meta.is_file() && !meta.file_type().is_symlink() {
                        let _ =
                            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
                    }
                }
            }
        }
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn upsert_ping(
        &self,
        install_id: &str,
        app_version: &str,
        distro: &str,
        arch: &str,
        now_secs: i64,
    ) -> Result<(), String> {
        let install_hash = hash_install_id(install_id);
        let guard = self
            .conn
            .lock()
            .map_err(|_| "DB lock poisoned".to_string())?;
        guard
            .execute(
                "INSERT INTO installs (install_hash, app_version, distro, arch, first_seen, last_seen)
                 VALUES (?, ?, ?, ?, ?, ?)
                 ON CONFLICT(install_hash) DO UPDATE SET
                   app_version = excluded.app_version,
                   distro = excluded.distro,
                   arch = excluded.arch,
                   last_seen = excluded.last_seen",
                params![install_hash, app_version, distro, arch, now_secs, now_secs],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Deletes records not seen for 12 months (365 days). Returns number of rows removed.
    pub fn prune_stale(&self, now_secs: i64) -> Result<usize, String> {
        let cutoff = now_secs.saturating_sub(RETENTION_SECS);
        let guard = self
            .conn
            .lock()
            .map_err(|_| "DB lock poisoned".to_string())?;
        guard
            .execute("DELETE FROM installs WHERE last_seen < ?", params![cutoff])
            .map_err(|e| e.to_string())
    }

    pub fn stats(&self, now_secs: i64) -> Result<StatsReport, String> {
        let day_cutoff = now_secs.saturating_sub(24 * 60 * 60);
        let month_cutoff = now_secs.saturating_sub(30 * 24 * 60 * 60);
        let guard = self
            .conn
            .lock()
            .map_err(|_| "DB lock poisoned".to_string())?;

        let daily: i64 = guard
            .query_row(
                "SELECT COUNT(*) FROM installs WHERE last_seen >= ?",
                params![day_cutoff],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        let monthly: i64 = guard
            .query_row(
                "SELECT COUNT(*) FROM installs WHERE last_seen >= ?",
                params![month_cutoff],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        let total: i64 = guard
            .query_row("SELECT COUNT(*) FROM installs", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;

        let query_counts = |col: &str| -> Result<Vec<CountEntry>, String> {
            let sql = format!(
                "SELECT {col}, COUNT(*) AS cnt FROM installs WHERE last_seen >= ? GROUP BY {col} ORDER BY cnt DESC, {col} ASC LIMIT 50"
            );
            let mut stmt = guard.prepare(&sql).map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![month_cutoff], |r| {
                    Ok(CountEntry {
                        label: r.get(0)?,
                        count: r.get(1)?,
                    })
                })
                .map_err(|e| e.to_string())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;
            Ok(rows)
        };

        Ok(StatsReport {
            daily_active_installs: daily,
            monthly_active_installs: monthly,
            total_installs: total,
            versions: query_counts("app_version")?,
            distros: query_counts("distro")?,
            arches: query_counts("arch")?,
        })
    }
}

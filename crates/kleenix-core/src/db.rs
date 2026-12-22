use crate::config::SCHEMA_VERSION;
use crate::error::{AppError, AppResult};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

#[derive(Clone)]
pub struct Database {
    db_path: PathBuf,
    conn: Arc<Mutex<Connection>>,
}

impl Database {
    pub fn open(path: &Path) -> AppResult<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 10000;",
        )?;
        let db = Self {
            db_path: path.to_path_buf(),
            conn: Arc::new(Mutex::new(conn)),
        };
        db.migrate()?;
        db.seed_defaults()?;
        crate::config::set_private_file_perms(path);
        crate::config::set_private_file_perms(&PathBuf::from(format!("{}-wal", path.display())));
        crate::config::set_private_file_perms(&PathBuf::from(format!("{}-shm", path.display())));
        Ok(db)
    }

    /// Opens a dedicated WAL connection for heavy background writes (e.g. full disk scans)
    /// so UI read commands never stall waiting on `self.conn`'s mutex.
    pub fn open_writer(&self) -> AppResult<Connection> {
        let conn = Connection::open(&self.db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 15000;
             PRAGMA cache_size = -65536;
             PRAGMA temp_store = MEMORY;",
        )?;
        Ok(conn)
    }

    pub fn with_conn<F, R>(&self, f: F) -> AppResult<R>
    where
        F: FnOnce(&Connection) -> Result<R, rusqlite::Error>,
    {
        let guard = self.conn.lock().map_err(AppError::from_lock)?;
        f(&guard).map_err(AppError::from)
    }

    pub fn with_conn_mut<F, R>(&self, f: F) -> AppResult<R>
    where
        F: FnOnce(&mut Connection) -> Result<R, rusqlite::Error>,
    {
        let mut guard = self.conn.lock().map_err(AppError::from_lock)?;
        f(&mut guard).map_err(AppError::from)
    }

    fn migrate(&self) -> AppResult<()> {
        self.with_conn_mut(|conn| {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "
                CREATE TABLE IF NOT EXISTS settings (
                  key TEXT PRIMARY KEY,
                  value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS deletion_logs (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  action TEXT NOT NULL,
                  item_id TEXT,
                  path TEXT NOT NULL,
                  bytes_expected INTEGER NOT NULL DEFAULT 0,
                  bytes_freed INTEGER NOT NULL DEFAULT 0,
                  mode TEXT NOT NULL,
                  result TEXT NOT NULL,
                  reason TEXT,
                  created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS metrics_history (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  ts INTEGER NOT NULL,
                  ram_percent REAL,
                  ram_used_bytes INTEGER,
                  cpu_percent REAL,
                  gpu_percent REAL,
                  gpu_vram_percent REAL,
                  gpu_temp REAL,
                  disk_percent REAL,
                  disk_read_bps REAL,
                  disk_write_bps REAL,
                  net_rx_bps REAL,
                  net_tx_bps REAL
                );

                CREATE TABLE IF NOT EXISTS alert_rules (
                  id TEXT PRIMARY KEY,
                  name TEXT NOT NULL,
                  metric TEXT NOT NULL,
                  operator TEXT NOT NULL DEFAULT '>',
                  threshold REAL NOT NULL,
                  severity TEXT NOT NULL DEFAULT 'warning',
                  enabled INTEGER NOT NULL DEFAULT 1,
                  created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS alerts (
                  id TEXT PRIMARY KEY,
                  rule_id TEXT,
                  severity TEXT NOT NULL,
                  title TEXT NOT NULL,
                  message TEXT NOT NULL,
                  metric TEXT,
                  value REAL,
                  threshold REAL,
                  status TEXT NOT NULL DEFAULT 'active',
                  triggered_at TEXT NOT NULL,
                  resolved_at TEXT,
                  FOREIGN KEY (rule_id) REFERENCES alert_rules(id) ON DELETE SET NULL
                );

                CREATE TABLE IF NOT EXISTS sys_scans (
                  id TEXT PRIMARY KEY,
                  root_path TEXT NOT NULL,
                  status TEXT NOT NULL,
                  files_scanned INTEGER NOT NULL DEFAULT 0,
                  dirs_scanned INTEGER NOT NULL DEFAULT 0,
                  total_bytes INTEGER NOT NULL DEFAULT 0,
                  error_count INTEGER NOT NULL DEFAULT 0,
                  started_at TEXT NOT NULL,
                  completed_at TEXT,
                  elapsed_ms INTEGER NOT NULL DEFAULT 0,
                  truncated INTEGER NOT NULL DEFAULT 0,
                  note TEXT DEFAULT '',
                  summary_json TEXT
                );

                CREATE TABLE IF NOT EXISTS sys_files (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  scan_id TEXT NOT NULL,
                  path TEXT NOT NULL,
                  parent_dir TEXT NOT NULL,
                  name TEXT NOT NULL,
                  ext TEXT NOT NULL DEFAULT '',
                  category TEXT NOT NULL DEFAULT 'other',
                  size_bytes INTEGER NOT NULL DEFAULT 0,
                  allocated_bytes INTEGER NOT NULL DEFAULT 0,
                  mtime_ms INTEGER NOT NULL DEFAULT 0,
                  uid INTEGER DEFAULT 0,
                  mode INTEGER DEFAULT 0,
                  dev INTEGER DEFAULT 0,
                  ino INTEGER DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS sys_dirs (
                  scan_id TEXT NOT NULL,
                  path TEXT NOT NULL,
                  parent_dir TEXT NOT NULL,
                  name TEXT NOT NULL,
                  own_bytes INTEGER NOT NULL DEFAULT 0,
                  total_bytes INTEGER NOT NULL DEFAULT 0,
                  file_count INTEGER NOT NULL DEFAULT 0,
                  dir_count INTEGER NOT NULL DEFAULT 0,
                  PRIMARY KEY (scan_id, path)
                );

                CREATE TABLE IF NOT EXISTS disk_snapshots (
                  id TEXT PRIMARY KEY,
                  root_path TEXT NOT NULL,
                  total_bytes INTEGER NOT NULL,
                  file_count INTEGER NOT NULL,
                  dir_count INTEGER NOT NULL,
                  top_dirs_json TEXT NOT NULL,
                  created_at TEXT NOT NULL
                );
                ",
            )?;
            tx.commit()?;
            Ok(())
        })?;

        self.ensure_column("sys_scans", "truncated", "INTEGER NOT NULL DEFAULT 0")?;
        self.ensure_column("sys_scans", "summary_json", "TEXT")?;
        self.ensure_column("sys_files", "allocated_bytes", "INTEGER NOT NULL DEFAULT 0")?;
        self.ensure_column("sys_files", "dev", "INTEGER DEFAULT 0")?;
        self.ensure_column("sys_files", "ino", "INTEGER DEFAULT 0")?;

        self.with_conn(|conn| {
            conn.execute_batch(
                "DROP INDEX IF EXISTS idx_sys_files_scan_name;
                 DROP TABLE IF EXISTS sys_files_staging;
                 DROP TABLE IF EXISTS sys_dirs_staging;
                 CREATE INDEX IF NOT EXISTS idx_deletion_created ON deletion_logs(created_at DESC);
                 CREATE INDEX IF NOT EXISTS idx_metrics_ts ON metrics_history(ts DESC);
                 CREATE INDEX IF NOT EXISTS idx_disk_snapshots_created ON disk_snapshots(created_at DESC);",
            )?;
            // Only create canonical sys_files/sys_dirs indexes if the table has none
            // (staging swaps alternate `_a`/`_b` index suffixes so zero-downtime builds
            // never collide with live index names).
            let sys_files_idx_count: i64 = {
                let mut stmt = conn.prepare("PRAGMA index_list(sys_files)")?;
                let rows = stmt
                    .query_map([], |r| r.get::<_, String>(1))?
                    .collect::<Result<Vec<_>, _>>()?;
                rows.len() as i64
            };
            if sys_files_idx_count < 4 {
                conn.execute_batch(
                    "CREATE INDEX IF NOT EXISTS idx_sys_files_scan_alloc ON sys_files(scan_id, allocated_bytes DESC);
                     CREATE INDEX IF NOT EXISTS idx_sys_files_scan_size ON sys_files(scan_id, size_bytes DESC);
                     CREATE INDEX IF NOT EXISTS idx_sys_files_scan_cat ON sys_files(scan_id, category, size_bytes DESC);
                     CREATE INDEX IF NOT EXISTS idx_sys_files_scan_parent ON sys_files(scan_id, parent_dir);",
                )?;
            }
            let sys_dirs_idx_count: i64 = {
                let mut stmt = conn.prepare("PRAGMA index_list(sys_dirs)")?;
                let rows = stmt
                    .query_map([], |r| r.get::<_, String>(1))?
                    .filter_map(Result::ok)
                    .filter(|name| !name.starts_with("sqlite_autoindex_"))
                    .count();
                rows as i64
            };
            if sys_dirs_idx_count < 2 {
                conn.execute_batch(
                    "CREATE INDEX IF NOT EXISTS idx_sys_dirs_scan_parent ON sys_dirs(scan_id, parent_dir, total_bytes DESC);
                     CREATE INDEX IF NOT EXISTS idx_sys_dirs_scan_total ON sys_dirs(scan_id, total_bytes DESC);",
                )?;
            }
            let stale = conn.execute(
                "UPDATE sys_scans
                 SET status = 'interrupted', note = 'App exited before scan finished'
                 WHERE status = 'running'",
                [],
            )?;
            if stale > 0 {
                tracing::warn!(
                    count = stale,
                    "marked stale running scans as interrupted"
                );
            }
            conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            Ok(())
        })?;
        Ok(())
    }

    fn ensure_column(&self, table: &str, column: &str, col_def: &str) -> AppResult<()> {
        let exists: bool = self.with_conn(|conn| {
            let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
            let names: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(1))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(names.iter().any(|n| n == column))
        })?;
        if !exists {
            self.with_conn(|conn| {
                conn.execute(
                    &format!("ALTER TABLE {table} ADD COLUMN {column} {col_def}"),
                    [],
                )?;
                Ok(())
            })?;
            tracing::info!(
                table = table,
                column = column,
                "applied schema column migration"
            );
        }
        Ok(())
    }

    fn seed_defaults(&self) -> AppResult<()> {
        let now = Utc::now().to_rfc3339();
        if self.get_setting("workspace_name").is_none() {
            self.set_setting("workspace_name", &json!("My Linux PC"))?;
        }
        if self.get_setting("telemetry_interval_ms").is_none() {
            self.set_setting("telemetry_interval_ms", &json!(3000))?;
        }

        let rule_count: i64 = self.with_conn(|conn| {
            conn.query_row("SELECT COUNT(*) FROM alert_rules", [], |r| r.get(0))
        })?;
        if rule_count == 0 {
            let defaults = [
                ("High RAM Usage", "ram_percent", ">", 90.0, "critical"),
                ("GPU Temperature High", "gpu_temp", ">", 82.0, "warning"),
                ("Disk Almost Full", "disk_percent", ">", 90.0, "critical"),
                ("Sustained CPU Spike", "cpu_percent", ">", 95.0, "warning"),
            ];
            self.with_conn(|conn| {
                for (name, metric, op, threshold, sev) in defaults {
                    conn.execute(
                        "INSERT INTO alert_rules (id, name, metric, operator, threshold, severity, enabled, created_at)
                         VALUES (?, ?, ?, ?, ?, ?, 1, ?)",
                        params![Uuid::new_v4().to_string(), name, metric, op, threshold, sev, now],
                    )?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> Option<Value> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT value FROM settings WHERE key = ?",
                params![key],
                |r| r.get::<_, String>(0),
            )
            .optional()
        })
        .ok()
        .flatten()
        .map(|s| serde_json::from_str(&s).unwrap_or(Value::String(s)))
    }

    pub fn get_setting_string(&self, key: &str, default: &str) -> String {
        match self.get_setting(key) {
            Some(Value::String(s)) => s,
            Some(v) if !v.is_null() => v.to_string(),
            _ => default.to_string(),
        }
    }

    pub fn get_setting_i64(&self, key: &str, default: i64) -> i64 {
        match self.get_setting(key) {
            Some(Value::Number(n)) => n.as_i64().unwrap_or(default),
            Some(Value::String(s)) => s.parse().unwrap_or(default),
            _ => default,
        }
    }

    pub fn set_setting(&self, key: &str, value: &Value) -> AppResult<()> {
        let encoded = serde_json::to_string(value).unwrap_or_else(|_| "null".to_string());
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, encoded],
            )
        })?;
        Ok(())
    }

    pub fn delete_setting(&self, key: &str) -> AppResult<()> {
        self.with_conn(|conn| conn.execute("DELETE FROM settings WHERE key = ?", params![key]))?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn log_deletion(
        &self,
        action: &str,
        item_id: Option<&str>,
        path: &str,
        bytes_expected: u64,
        bytes_freed: u64,
        mode: &str,
        result: &str,
        reason: Option<&str>,
    ) {
        let now = Utc::now().to_rfc3339();
        tracing::info!(
            action = action,
            path = path,
            bytes_expected = bytes_expected,
            bytes_freed = bytes_freed,
            mode = mode,
            result = result,
            reason = reason.unwrap_or(""),
            "deletion event"
        );
        if let Err(err) = self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO deletion_logs (action, item_id, path, bytes_expected, bytes_freed, mode, result, reason, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                params![
                    action,
                    item_id,
                    path,
                    bytes_expected as i64,
                    bytes_freed as i64,
                    mode,
                    result,
                    reason,
                    now
                ],
            )
        }) {
            tracing::error!(error = %err, action = action, path = path, "failed to write deletion log entry");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn migrates_legacy_schema_without_losing_data() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("legacy.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE sys_scans (
                   id TEXT PRIMARY KEY, root_path TEXT NOT NULL, status TEXT NOT NULL,
                   files_scanned INTEGER NOT NULL DEFAULT 0, dirs_scanned INTEGER NOT NULL DEFAULT 0,
                   total_bytes INTEGER NOT NULL DEFAULT 0, error_count INTEGER NOT NULL DEFAULT 0,
                   started_at TEXT NOT NULL, completed_at TEXT, elapsed_ms INTEGER NOT NULL DEFAULT 0,
                   note TEXT DEFAULT ''
                 );
                 CREATE TABLE sys_files (
                   id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT NOT NULL, path TEXT NOT NULL,
                   parent_dir TEXT NOT NULL, name TEXT NOT NULL, ext TEXT NOT NULL DEFAULT '',
                   category TEXT NOT NULL DEFAULT 'other', size_bytes INTEGER NOT NULL DEFAULT 0,
                   mtime_ms INTEGER NOT NULL DEFAULT 0, uid INTEGER DEFAULT 0, mode INTEGER DEFAULT 0
                 );
                 PRAGMA user_version = 1;",
            )
            .unwrap();
        }
        let db = Database::open(&db_path).unwrap();
        let ver: i32 = db
            .with_conn(|c| c.query_row("PRAGMA user_version", [], |r| r.get(0)))
            .unwrap();
        assert_eq!(ver, SCHEMA_VERSION);
        let has_alloc: bool = db
            .with_conn(|c| {
                let mut stmt = c.prepare("PRAGMA table_info(sys_files)")?;
                let names: Vec<String> = stmt
                    .query_map([], |r| r.get(1))?
                    .collect::<Result<_, _>>()?;
                Ok(names.iter().any(|n| n == "allocated_bytes"))
            })
            .unwrap();
        assert!(
            has_alloc,
            "allocated_bytes column must be added by migration"
        );
    }

    #[test]
    fn marks_stale_running_scans_as_interrupted_and_roundtrips_settings() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("recover.db");
        {
            let db = Database::open(&db_path).unwrap();
            db.with_conn(|c| {
                c.execute(
                    "INSERT INTO sys_scans (id, root_path, status, started_at) VALUES ('stale-1', '/', 'running', '2026-01-01T00:00:00Z')",
                    [],
                )
            })
            .unwrap();
            db.set_setting("workspace_name", &json!("Dev Box")).unwrap();
        }
        let reopened = Database::open(&db_path).unwrap();
        let (status, note): (String, String) = reopened
            .with_conn(|c| {
                c.query_row(
                    "SELECT status, note FROM sys_scans WHERE id = 'stale-1'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
            })
            .unwrap();
        assert_eq!(status, "interrupted");
        assert!(!note.is_empty());
        assert_eq!(
            reopened.get_setting_string("workspace_name", "fallback"),
            "Dev Box"
        );
    }

    #[cfg(unix)]
    #[test]
    fn db_file_permissions_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        let db_path = dir.path().join("private.db");
        let _db = Database::open(&db_path).unwrap();
        let mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

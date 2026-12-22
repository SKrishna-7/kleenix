pub mod cleaner;
pub mod config;
pub mod db;
pub mod error;
pub mod innovations;
pub mod ping;
pub mod process;
pub mod safety;
pub mod scanner;
pub mod telemetry;
pub mod updates;

use cleaner::JunkCleaner;
use config::{init_logging, AppConfig};
use db::Database;
use error::AppResult;
use innovations::InnovationsService;
use ping::UsagePingService;
use safety::SafetyPolicy;
use scanner::SystemScanner;
use std::sync::Arc;
use telemetry::TelemetryService;
use updates::UpdateChecker;

/// In-process Rust engine consumed directly via Tauri IPC (zero HTTP server, zero open ports).
#[derive(Clone)]
pub struct KleenixEngine {
    pub cfg: AppConfig,
    pub db: Database,
    pub telemetry: TelemetryService,
    pub scanner: SystemScanner,
    pub cleaner: JunkCleaner,
    pub innovations: InnovationsService,
    pub updates: UpdateChecker,
    pub ping: UsagePingService,
    pub policy: SafetyPolicy,
}

impl KleenixEngine {
    pub fn bootstrap() -> AppResult<Self> {
        let cfg = AppConfig::load();
        init_logging(&cfg.logs_dir);
        tracing::info!(
            version = config::APP_VERSION,
            "starting kleenix-core engine"
        );

        let db = Database::open(&cfg.db_path)?;
        let policy = SafetyPolicy::new(cfg.home_dir.clone(), cfg.data_dir.clone());
        let telemetry = TelemetryService::new(db.clone());
        let scanner = SystemScanner::new(db.clone(), policy.clone());
        let cleaner = JunkCleaner::new(cfg.home_dir.clone(), cfg.data_dir.clone(), db.clone());
        let innovations = InnovationsService::new(
            db.clone(),
            scanner.clone(),
            telemetry.clone(),
            cleaner.clone(),
            cfg.home_dir.clone(),
            cfg.data_dir.clone(),
        );
        let updates = UpdateChecker::new();
        let ping = UsagePingService::new(db.clone());

        let inno_hook = innovations.clone();
        scanner.set_on_complete(Arc::new(move || {
            if let Err(err) = inno_hook.record_snapshot() {
                tracing::warn!(error = %err, "failed to record post-scan storage snapshot");
            }
        }));

        Ok(Self {
            cfg,
            db,
            telemetry,
            scanner,
            cleaner,
            innovations,
            updates,
            ping,
            policy,
        })
    }
}

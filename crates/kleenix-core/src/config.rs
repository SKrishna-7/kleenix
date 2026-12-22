use std::fs;
use std::path::{Path, PathBuf};

pub const APP_VERSION: &str = "2.0.0";
pub const SCHEMA_VERSION: i32 = 2;
/// Single HTTPS endpoint for opt-in anonymous usage pings.
/// Left empty intentionally until the telemetry backend is deployed; when empty, nothing is sent.
pub const USAGE_PING_ENDPOINT: &str = "";

#[derive(Clone, Debug)]
pub struct AppConfig {
    pub data_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub db_path: PathBuf,
    pub home_dir: PathBuf,
}

impl AppConfig {
    pub fn load() -> Self {
        let home_dir = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/tmp"));
        let base_dir = if let Ok(custom) = std::env::var("KLEENIX_DATA_DIR") {
            PathBuf::from(custom)
        } else {
            dirs::data_local_dir()
                .unwrap_or_else(|| home_dir.join(".local/share"))
                .join("kleenix")
        };

        let data_dir = base_dir.join("data");
        let logs_dir = base_dir.join("logs");
        let _ = fs::create_dir_all(&data_dir);
        let _ = fs::create_dir_all(&logs_dir);
        let db_path = data_dir.join("kleenix.db");

        Self {
            data_dir,
            logs_dir,
            db_path,
            home_dir,
        }
    }
}

/// Initializes local rotating structured logging via `tracing`.
/// Never writes secrets or user file contents.
pub fn init_logging(logs_dir: &Path) {
    let _ = fs::create_dir_all(logs_dir);
    let file_appender = tracing_appender::rolling::daily(logs_dir, "kleenix.log");
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_writer(file_appender)
        .try_init();
}

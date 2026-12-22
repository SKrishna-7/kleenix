use chrono::Utc;
use kleenix_telemetry_server::config::ServerConfig;
use kleenix_telemetry_server::db::TelemetryDb;
use kleenix_telemetry_server::{build_router, AppState};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let config = match ServerConfig::from_env() {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("Configuration error: {msg}");
            std::process::exit(1);
        }
    };

    let db = match TelemetryDb::open(&config.db_path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!(
                "Failed to open telemetry database at '{}': {e}",
                config.db_path
            );
            std::process::exit(1);
        }
    };

    if let Ok(removed) = db.prune_stale(Utc::now().timestamp()) {
        if removed > 0 {
            tracing::info!("pruned {removed} stale install records older than 12 months");
        }
    }

    // Hourly retention sweep for records inactive for >12 months.
    let db_prune = db.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60 * 60));
        interval.tick().await;
        loop {
            interval.tick().await;
            match db_prune.prune_stale(Utc::now().timestamp()) {
                Ok(n) if n > 0 => tracing::info!("pruned {n} stale install records"),
                Ok(_) => {}
                Err(e) => tracing::error!("failed to prune stale records: {e}"),
            }
        }
    });

    let bind_addr = config.bind_addr;
    let state = AppState::new(config, db);
    let app = build_router(state).into_make_service_with_connect_info::<SocketAddr>();

    let listener = match TcpListener::bind(bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Failed to bind {bind_addr}: {e}");
            std::process::exit(1);
        }
    };

    tracing::info!("kleenix-telemetry-server listening on {bind_addr}");
    if let Err(e) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        tracing::error!("server error: {e}");
        std::process::exit(1);
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

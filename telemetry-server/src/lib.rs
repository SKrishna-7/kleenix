pub mod config;
pub mod db;
pub mod github;
pub mod security;

use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use chrono::Utc;
use config::{ServerConfig, MAX_LOGIN_BODY_BYTES, MAX_PING_BODY_BYTES};
use db::{CountEntry, StatsReport, TelemetryDb};
use github::{ReleaseStatsCache, ReleasesSummary};
use security::{
    constant_time_eq_secret, effective_client_ip, escape_html, extract_cookie,
    validate_ping_payload, PingPayload, RateLimiter, SessionStore,
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::time::Duration;

const SESSION_COOKIE_NAME: &str = "kleenix_admin_session";
const SESSION_TTL: Duration = Duration::from_secs(8 * 60 * 60);
const PING_RATE_LIMIT: usize = 10;
const PING_RATE_WINDOW: Duration = Duration::from_secs(60);
const LOGIN_MAX_FAILURES: usize = 5;
const LOGIN_LOCK_WINDOW: Duration = Duration::from_secs(15 * 60);
const MAX_RATE_KEYS: usize = 100_000;

#[derive(Clone)]
pub struct AppState {
    pub config: ServerConfig,
    pub db: TelemetryDb,
    pub github: ReleaseStatsCache,
    pub ping_limiter: RateLimiter,
    pub login_limiter: RateLimiter,
    pub sessions: SessionStore,
}

impl AppState {
    pub fn new(config: ServerConfig, db: TelemetryDb) -> Self {
        let github =
            ReleaseStatsCache::new(config.github_api_base.clone(), config.github_repo.clone());
        Self {
            config,
            db,
            github,
            ping_limiter: RateLimiter::new(PING_RATE_LIMIT, PING_RATE_WINDOW, MAX_RATE_KEYS),
            login_limiter: RateLimiter::new(LOGIN_MAX_FAILURES, LOGIN_LOCK_WINDOW, MAX_RATE_KEYS),
            sessions: SessionStore::new(SESSION_TTL, 64),
        }
    }
}

#[derive(Deserialize)]
struct LoginForm {
    secret: String,
}

#[derive(Serialize)]
struct AdminStatsApiResponse {
    stats: StatsReport,
    releases: ReleasesSummary,
}

pub fn build_router(state: AppState) -> Router {
    let ping_route = Router::new()
        .route("/ping", post(handle_ping))
        .layer(DefaultBodyLimit::max(MAX_PING_BODY_BYTES));

    let login_post = Router::new()
        .route("/admin/login", post(handle_admin_login_post))
        .layer(DefaultBodyLimit::max(MAX_LOGIN_BODY_BYTES));

    Router::new()
        .route("/health", get(handle_health))
        .merge(ping_route)
        .route("/admin/login", get(handle_admin_login_page))
        .merge(login_post)
        .route("/admin/logout", post(handle_admin_logout))
        .route("/admin", get(handle_admin_dashboard))
        .route("/admin/api/stats", get(handle_admin_api_stats))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

async fn security_headers(req: Request<Body>, next: Next) -> Response {
    let is_admin = req.uri().path().starts_with("/admin");
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    if is_admin {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

async fn handle_health() -> &'static str {
    "ok"
}

async fn handle_ping(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<PingPayload>,
) -> Response {
    let client_ip = effective_client_ip(peer.ip(), &headers, &state.config.trusted_proxies);
    if !state.ping_limiter.check_and_record(client_ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": "rate_limited" })),
        )
            .into_response();
    }

    if let Err(msg) = validate_ping_payload(&payload) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response();
    }

    let now = Utc::now().timestamp();
    if let Err(e) = state.db.upsert_ping(
        &payload.install_id,
        &payload.app_version,
        &payload.distro,
        &payload.arch,
        now,
    ) {
        tracing::error!("failed to store ping: {e}");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "storage_error" })),
        )
            .into_response();
    }

    (StatusCode::NO_CONTENT, Body::empty()).into_response()
}

fn is_authenticated(state: &AppState, headers: &HeaderMap) -> bool {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(bearer) = auth.strip_prefix("Bearer ") {
            if constant_time_eq_secret(bearer, &state.config.admin_secret_hash) {
                return true;
            }
        }
    }
    if let Some(token) = extract_cookie(headers, SESSION_COOKIE_NAME) {
        if state.sessions.is_valid(&token) {
            return true;
        }
    }
    false
}

fn build_session_cookie(token: &str, max_age_secs: u64, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/admin; Max-Age={max_age_secs}{secure_attr}"
    )
}

async fn handle_admin_login_page() -> Html<String> {
    Html(render_login_page(None))
}

async fn handle_admin_login_post(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let client_ip = effective_client_ip(peer.ip(), &headers, &state.config.trusted_proxies);
    if state.login_limiter.is_limited(client_ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Html(render_login_page(Some(
                "Too many failed attempts. Please try again later.",
            ))),
        )
            .into_response();
    }

    if !constant_time_eq_secret(&form.secret, &state.config.admin_secret_hash) {
        state.login_limiter.record_event(client_ip);
        return (
            StatusCode::UNAUTHORIZED,
            Html(render_login_page(Some("Invalid admin secret."))),
        )
            .into_response();
    }

    let Ok(token) = state.sessions.create() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Html(render_login_page(Some("Could not create session."))),
        )
            .into_response();
    };
    state.login_limiter.clear(client_ip);

    let mut resp = Redirect::to("/admin").into_response();
    if let Ok(cookie) = HeaderValue::from_str(&build_session_cookie(
        &token,
        SESSION_TTL.as_secs(),
        state.config.cookie_secure,
    )) {
        resp.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    resp
}

async fn handle_admin_logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = extract_cookie(&headers, SESSION_COOKIE_NAME) {
        state.sessions.revoke(&token);
    }
    let mut resp = Redirect::to("/admin/login").into_response();
    if let Ok(cookie) =
        HeaderValue::from_str(&build_session_cookie("", 0, state.config.cookie_secure))
    {
        resp.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    resp
}

async fn handle_admin_api_stats(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authenticated(&state, &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "unauthorized" })),
        )
            .into_response();
    }

    let now = Utc::now().timestamp();
    let stats = match state.db.stats(now) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("failed to query stats: {e}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": "storage_error" })),
            )
                .into_response();
        }
    };
    let releases = state.github.get().await;
    Json(AdminStatsApiResponse { stats, releases }).into_response()
}

async fn handle_admin_dashboard(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authenticated(&state, &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Html(render_login_page(Some("Sign in required."))),
        )
            .into_response();
    }

    let now = Utc::now().timestamp();
    let stats = match state.db.stats(now) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("failed to query stats for dashboard: {e}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html("<h1>Database error</h1>".to_string()),
            )
                .into_response();
        }
    };
    let releases = state.github.get().await;
    Html(render_dashboard(
        &state.config.github_repo,
        &stats,
        &releases,
    ))
    .into_response()
}

fn render_login_page(error: Option<&str>) -> String {
    let err_html = error
        .map(|msg| format!("<p class=\"error\">{}</p>", escape_html(msg)))
        .unwrap_or_default();
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kleenix Telemetry Admin</title>
<style>
  body {{ font-family: system-ui, sans-serif; background: #0d1117; color: #e6edf3; display: grid; place-items: center; min-height: 100vh; margin: 0; }}
  .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 10px; padding: 2rem; width: 100%; max-width: 360px; box-sizing: border-box; }}
  h1 {{ font-size: 1.25rem; margin: 0 0 1rem; }}
  label {{ display: block; font-size: 0.85rem; color: #8b949e; margin-bottom: 0.4rem; }}
  input {{ width: 100%; padding: 0.6rem 0.75rem; border-radius: 6px; border: 1px solid #30363d; background: #0d1117; color: #e6edf3; box-sizing: border-box; }}
  button {{ width: 100%; margin-top: 1rem; padding: 0.65rem; border-radius: 6px; border: none; background: #238636; color: #fff; font-weight: 600; cursor: pointer; }}
  .error {{ color: #f85149; font-size: 0.85rem; margin: 0 0 0.75rem; }}
</style>
</head>
<body>
  <div class="card">
    <h1>Kleenix Telemetry Admin</h1>
    {err_html}
    <form method="post" action="/admin/login">
      <label for="secret">Admin secret</label>
      <input id="secret" name="secret" type="password" autocomplete="current-password" required>
      <button type="submit">Sign in</button>
    </form>
  </div>
</body>
</html>"#
    )
}

fn render_count_table(title: &str, entries: &[CountEntry]) -> String {
    let mut rows = String::new();
    if entries.is_empty() {
        rows.push_str("<tr><td colspan=\"2\" class=\"muted\">No data</td></tr>");
    } else {
        for entry in entries {
            rows.push_str(&format!(
                "<tr><td>{}</td><td class=\"num\">{}</td></tr>",
                escape_html(&entry.label),
                entry.count
            ));
        }
    }
    format!(
        "<section class=\"panel\"><h2>{}</h2><table><thead><tr><th>Value</th><th class=\"num\">Installs (30d)</th></tr></thead><tbody>{rows}</tbody></table></section>",
        escape_html(title)
    )
}

pub fn render_dashboard(repo: &str, stats: &StatsReport, releases: &ReleasesSummary) -> String {
    let versions_html = render_count_table("Versions", &stats.versions);
    let distros_html = render_count_table("Distros", &stats.distros);
    let arches_html = render_count_table("Architectures", &stats.arches);

    let mut rel_rows = String::new();
    if releases.releases.is_empty() {
        rel_rows.push_str("<tr><td colspan=\"3\" class=\"muted\">No release data cached</td></tr>");
    } else {
        for rel in &releases.releases {
            let tag_cell = if rel.html_url.starts_with("https://") {
                format!(
                    "<a href=\"{}\" rel=\"noopener noreferrer\">{}</a>",
                    escape_html(&rel.html_url),
                    escape_html(&rel.tag_name)
                )
            } else {
                escape_html(&rel.tag_name)
            };
            let asset_summary = rel
                .assets
                .iter()
                .map(|a| format!("{}: {}", escape_html(&a.name), a.download_count))
                .collect::<Vec<_>>()
                .join(", ");
            rel_rows.push_str(&format!(
                "<tr><td>{tag_cell} &mdash; {}</td><td class=\"num\">{}</td><td class=\"muted\">{asset_summary}</td></tr>",
                escape_html(&rel.name),
                rel.total_downloads
            ));
        }
    }

    let fetched_note = releases
        .fetched_at
        .as_deref()
        .map(|s| format!("Cached at {}", escape_html(s)))
        .unwrap_or_else(|| "GitHub release stats unavailable".to_string());

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kleenix Telemetry Dashboard</title>
<style>
  body {{ font-family: system-ui, sans-serif; background: #0d1117; color: #e6edf3; margin: 0; padding: 1.5rem; }}
  header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 1.5rem; }}
  h1 {{ font-size: 1.35rem; margin: 0; }}
  h2 {{ font-size: 1rem; margin: 0 0 0.75rem; }}
  .logout {{ background: #21262d; color: #e6edf3; border: 1px solid #30363d; padding: 0.4rem 0.8rem; border-radius: 6px; cursor: pointer; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1rem; margin-bottom: 1.5rem; }}
  .card, .panel {{ background: #161b22; border: 1px solid #30363d; border-radius: 10px; padding: 1rem 1.25rem; }}
  .metric {{ font-size: 1.8rem; font-weight: 700; margin-top: 0.25rem; }}
  .label {{ font-size: 0.8rem; color: #8b949e; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 1rem; margin-bottom: 1.5rem; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
  th, td {{ text-align: left; padding: 0.45rem 0.35rem; border-bottom: 1px solid #21262d; }}
  th {{ color: #8b949e; font-weight: 600; }}
  .num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  .muted {{ color: #8b949e; font-size: 0.82rem; }}
  a {{ color: #58a6ff; text-decoration: none; }}
</style>
</head>
<body>
  <header>
    <h1>Kleenix Telemetry &mdash; {repo_esc}</h1>
    <form method="post" action="/admin/logout"><button class="logout" type="submit">Sign out</button></form>
  </header>
  <p class="muted">Anonymous opt-in counts only. No IPs, User-Agents, emails, hostnames, or paths stored. Records inactive for 12 months are automatically deleted.</p>
  <div class="cards">
    <div class="card"><div class="label">Daily Active Installs (24h)</div><div class="metric">{dau}</div></div>
    <div class="card"><div class="label">Monthly Active Installs (30d)</div><div class="metric">{mau}</div></div>
    <div class="card"><div class="label">Retained Installs (12m)</div><div class="metric">{total}</div></div>
    <div class="card"><div class="label">GitHub Release Downloads</div><div class="metric">{gh_total}</div></div>
  </div>
  <div class="grid">
    {versions_html}
    {distros_html}
    {arches_html}
  </div>
  <section class="panel">
    <h2>GitHub Releases ({repo_esc})</h2>
    <p class="muted">{fetched_note}</p>
    <table>
      <thead><tr><th>Release</th><th class="num">Downloads</th><th>Assets</th></tr></thead>
      <tbody>{rel_rows}</tbody>
    </table>
  </section>
</body>
</html>"#,
        repo_esc = escape_html(repo),
        dau = stats.daily_active_installs,
        mau = stats.monthly_active_installs,
        total = stats.total_installs,
        gh_total = releases.total_downloads,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::ConnectInfo;
    use config::validate_admin_secret;
    use http_body_util::BodyExt;
    use rusqlite::Connection;
    use std::collections::HashSet;
    use std::net::IpAddr;
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tower::ServiceExt;

    const TEST_SECRET: &str = "super-strong-test-secret-with-entropy-987654";

    fn test_state(
        github_api_base: String,
        trusted_proxies: HashSet<IpAddr>,
    ) -> (AppState, tempfile::TempDir) {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("telemetry.db");
        let db = TelemetryDb::open(db_path.to_str().unwrap()).expect("open db");
        let config = ServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            db_path: db_path.to_string_lossy().to_string(),
            admin_secret_hash: validate_admin_secret(TEST_SECRET).expect("valid secret"),
            github_repo: "SKrishna-7/kleenix".to_string(),
            github_api_base,
            trusted_proxies,
            cookie_secure: true,
        };
        (AppState::new(config, db), dir)
    }

    fn req_with_peer(mut req: Request<Body>, peer: SocketAddr) -> Request<Body> {
        req.extensions_mut().insert(ConnectInfo(peer));
        req
    }

    async fn spawn_mock_github(status_line: &'static str, body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let _ = socket.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn rejects_missing_short_weak_and_low_variety_admin_secrets() {
        assert!(validate_admin_secret("").is_err());
        assert!(validate_admin_secret("   ").is_err());
        assert!(validate_admin_secret("short-secret").is_err());
        assert!(validate_admin_secret("aaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_err());
        assert!(validate_admin_secret("ababa-ababa-ababa-ababa-").is_err());
        assert!(validate_admin_secret("passwordpasswordpassword12").is_err());
        assert!(validate_admin_secret("abc123abc123abc123abc123").is_err());
        assert!(validate_admin_secret("kleenix-kleenix-kleenix-1").is_err());
        assert!(validate_admin_secret(TEST_SECRET).is_ok());
    }

    #[test]
    fn trusted_proxy_header_rules() {
        let proxy: IpAddr = "127.0.0.1".parse().unwrap();
        let untrusted: IpAddr = "203.0.113.5".parse().unwrap();
        let mut trusted = HashSet::new();
        trusted.insert(proxy);

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 198.51.100.42"),
        );

        // Untrusted peer cannot spoof X-Forwarded-For.
        assert_eq!(
            effective_client_ip(untrusted, &headers, &trusted),
            untrusted
        );

        // Trusted proxy uses rightmost non-trusted IP so spoofed leftmost is ignored.
        assert_eq!(
            effective_client_ip(proxy, &headers, &trusted),
            "198.51.100.42".parse::<IpAddr>().unwrap()
        );
    }

    #[tokio::test]
    async fn ping_validation_body_cap_and_no_ip_or_ua_stored() {
        let (state, dir) = test_state("http://127.0.0.1:1".to_string(), HashSet::new());
        let app = build_router(state);
        let peer: SocketAddr = "198.51.100.9:40000".parse().unwrap();

        // Unknown field rejected
        let bad_extra = Request::builder()
            .method("POST")
            .uri("/ping")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::USER_AGENT, "SecretBrowser/99.0")
            .body(Body::from(
                r#"{"install_id":"550e8400-e29b-41d4-a716-446655440000","app_version":"2.0.0","distro":"ubuntu 24.04","arch":"x86_64","extra":"nope"}"#,
            ))
            .unwrap();
        let r = app
            .clone()
            .oneshot(req_with_peer(bad_extra, peer))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // Non-v4 UUID rejected
        let bad_uuid = Request::builder()
            .method("POST")
            .uri("/ping")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"install_id":"6ba7b810-9dad-11d1-80b4-00c04fd430c8","app_version":"2.0.0","distro":"ubuntu 24.04","arch":"x86_64"}"#,
            ))
            .unwrap();
        let r = app
            .clone()
            .oneshot(req_with_peer(bad_uuid, peer))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);

        // Invalid arch / distro rejected
        let bad_arch = Request::builder()
            .method("POST")
            .uri("/ping")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"install_id":"550e8400-e29b-41d4-a716-446655440000","app_version":"2.0.0","distro":"ubuntu 24.04","arch":"mips64"}"#,
            ))
            .unwrap();
        let r = app
            .clone()
            .oneshot(req_with_peer(bad_arch, peer))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);

        let bad_distro = Request::builder()
            .method("POST")
            .uri("/ping")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"install_id":"550e8400-e29b-41d4-a716-446655440000","app_version":"2.0.0","distro":"<script>alert(1)</script>","arch":"x86_64"}"#,
            ))
            .unwrap();
        let r = app
            .clone()
            .oneshot(req_with_peer(bad_distro, peer))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);

        // Oversized body rejected (413)
        let big = format!(
            r#"{{"install_id":"550e8400-e29b-41d4-a716-446655440000","app_version":"2.0.0","distro":"{}","arch":"x86_64"}}"#,
            "a".repeat(1200)
        );
        let too_big = Request::builder()
            .method("POST")
            .uri("/ping")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(big))
            .unwrap();
        let r = app
            .clone()
            .oneshot(req_with_peer(too_big, peer))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // Valid payload accepted
        let ok = Request::builder()
            .method("POST")
            .uri("/ping")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::USER_AGENT, "SecretBrowser/99.0")
            .body(Body::from(
                r#"{"install_id":"550e8400-e29b-41d4-a716-446655440000","app_version":"2.0.0","distro":"ubuntu 24.04","arch":"x86_64"}"#,
            ))
            .unwrap();
        let r = app.clone().oneshot(req_with_peer(ok, peer)).await.unwrap();
        assert_eq!(r.status(), StatusCode::NO_CONTENT);

        // Verify schema and stored bytes contain no IP or User-Agent or raw UUID
        let conn = Connection::open(dir.path().join("telemetry.db")).unwrap();
        let mut stmt = conn.prepare("PRAGMA table_info(installs)").unwrap();
        let cols: Vec<String> = stmt
            .query_map([], |row| row.get(1))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            cols,
            vec![
                "install_hash",
                "app_version",
                "distro",
                "arch",
                "first_seen",
                "last_seen"
            ]
        );
        let raw_hash: String = conn
            .query_row("SELECT install_hash FROM installs LIMIT 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_ne!(raw_hash, "550e8400-e29b-41d4-a716-446655440000");
        assert_eq!(raw_hash.len(), 64);

        let raw_db_bytes = std::fs::read(dir.path().join("telemetry.db")).unwrap();
        let raw_text = String::from_utf8_lossy(&raw_db_bytes);
        assert!(!raw_text.contains("198.51.100.9"));
        assert!(!raw_text.contains("SecretBrowser"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("telemetry.db"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[tokio::test]
    async fn ping_rate_limiter_enforces_limit_in_memory() {
        let (state, _dir) = test_state("http://127.0.0.1:1".to_string(), HashSet::new());
        let app = build_router(state);
        let peer: SocketAddr = "198.51.100.77:12345".parse().unwrap();

        for i in 0..PING_RATE_LIMIT {
            let req = Request::builder()
                .method("POST")
                .uri("/ping")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"install_id":"550e8400-e29b-41d4-a716-446655440000","app_version":"2.0.0","distro":"debian 12","arch":"x86_64"}"#,
                ))
                .unwrap();
            let resp = app.clone().oneshot(req_with_peer(req, peer)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::NO_CONTENT, "attempt {i}");
        }

        let blocked = Request::builder()
            .method("POST")
            .uri("/ping")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"install_id":"550e8400-e29b-41d4-a716-446655440000","app_version":"2.0.0","distro":"debian 12","arch":"x86_64"}"#,
            ))
            .unwrap();
        let resp = app
            .clone()
            .oneshot(req_with_peer(blocked, peer))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn admin_auth_bruteforce_lockout_session_and_logout() {
        let mock_gh = spawn_mock_github(
            "200 OK",
            r#"[{"tag_name":"v2.0.0","name":"Kleenix 2.0.0","html_url":"https://github.com/SKrishna-7/kleenix/releases/tag/v2.0.0","draft":false,"prerelease":false,"assets":[{"name":"Kleenix_2.0.0_amd64.deb","download_count":42}]}]"#,
        )
        .await;
        let (state, _dir) = test_state(mock_gh, HashSet::new());
        let app = build_router(state);
        let peer: SocketAddr = "198.51.100.12:55555".parse().unwrap();

        // Unauthenticated dashboard/API rejected
        let r = app
            .clone()
            .oneshot(req_with_peer(
                Request::builder()
                    .uri("/admin")
                    .body(Body::empty())
                    .unwrap(),
                peer,
            ))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        let r = app
            .clone()
            .oneshot(req_with_peer(
                Request::builder()
                    .uri("/admin/api/stats")
                    .body(Body::empty())
                    .unwrap(),
                peer,
            ))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        // Brute-force lockout after LOGIN_MAX_FAILURES wrong passwords
        for _ in 0..LOGIN_MAX_FAILURES {
            let bad = Request::builder()
                .method("POST")
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("secret=wrong-secret-attempt"))
                .unwrap();
            let resp = app.clone().oneshot(req_with_peer(bad, peer)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        let locked = Request::builder()
            .method("POST")
            .uri("/admin/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("secret={TEST_SECRET}")))
            .unwrap();
        let resp = app
            .clone()
            .oneshot(req_with_peer(locked, peer))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

        // Valid login from a different IP sets HttpOnly + SameSite=Strict + Secure cookie
        let peer2: SocketAddr = "198.51.100.13:55555".parse().unwrap();
        let ok_login = Request::builder()
            .method("POST")
            .uri("/admin/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("secret={TEST_SECRET}")))
            .unwrap();
        let resp = app
            .clone()
            .oneshot(req_with_peer(ok_login, peer2))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let set_cookie = resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        assert!(set_cookie.contains("Secure"));
        let cookie_kv = set_cookie.split(';').next().unwrap().to_string();

        // Dashboard works and includes cached GitHub download count
        let dash = Request::builder()
            .uri("/admin")
            .header(header::COOKIE, &cookie_kv)
            .body(Body::empty())
            .unwrap();
        let resp = app
            .clone()
            .oneshot(req_with_peer(dash, peer2))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("42"));
        assert!(html.contains("Kleenix_2.0.0_amd64.deb"));

        // Logout revokes session
        let logout = Request::builder()
            .method("POST")
            .uri("/admin/logout")
            .header(header::COOKIE, &cookie_kv)
            .body(Body::empty())
            .unwrap();
        let resp = app
            .clone()
            .oneshot(req_with_peer(logout, peer2))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);

        let after_logout = Request::builder()
            .uri("/admin")
            .header(header::COOKIE, &cookie_kv)
            .body(Body::empty())
            .unwrap();
        let resp = app
            .clone()
            .oneshot(req_with_peer(after_logout, peer2))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn twelve_month_retention_prunes_stale_rows() {
        let dir = tempdir().unwrap();
        let db = TelemetryDb::open(dir.path().join("t.db").to_str().unwrap()).unwrap();
        let now = 1_800_000_000i64;
        let stale = now - (366 * 24 * 60 * 60);
        let recent = now - (10 * 24 * 60 * 60);

        db.upsert_ping(
            "550e8400-e29b-41d4-a716-446655440001",
            "2.0.0",
            "ubuntu 24.04",
            "x86_64",
            stale,
        )
        .unwrap();
        db.upsert_ping(
            "550e8400-e29b-41d4-a716-446655440002",
            "2.0.0",
            "ubuntu 24.04",
            "x86_64",
            recent,
        )
        .unwrap();

        let removed = db.prune_stale(now).unwrap();
        assert_eq!(removed, 1);
        let stats = db.stats(now).unwrap();
        assert_eq!(stats.total_installs, 1);
        assert_eq!(stats.monthly_active_installs, 1);
    }

    #[test]
    fn dashboard_escapes_all_dynamic_values() {
        let xss = "<script>alert('xss')</script>";
        let stats = StatsReport {
            daily_active_installs: 1,
            monthly_active_installs: 1,
            total_installs: 1,
            versions: vec![CountEntry {
                label: xss.to_string(),
                count: 1,
            }],
            distros: vec![CountEntry {
                label: xss.to_string(),
                count: 1,
            }],
            arches: vec![CountEntry {
                label: xss.to_string(),
                count: 1,
            }],
        };
        let releases = ReleasesSummary {
            total_downloads: 5,
            releases: vec![github::ReleaseStats {
                tag_name: xss.to_string(),
                name: xss.to_string(),
                html_url: "javascript:alert(1)".to_string(),
                total_downloads: 5,
                assets: vec![github::AssetStats {
                    name: xss.to_string(),
                    download_count: 5,
                }],
            }],
            fetched_at: Some(xss.to_string()),
        };

        let html = render_dashboard(xss, &stats, &releases);
        assert!(!html.contains("<script>"));
        assert!(!html.contains("javascript:alert(1)"));
        assert!(html.contains("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;"));
    }

    #[tokio::test]
    async fn github_cache_handles_failure_silently() {
        let mock_gh = spawn_mock_github("500 Internal Server Error", r#"{"message":"boom"}"#).await;
        let cache = ReleaseStatsCache::new(mock_gh, "SKrishna-7/kleenix".to_string());
        let summary = cache.get().await;
        assert_eq!(summary.total_downloads, 0);
        assert!(summary.releases.is_empty());
        assert!(summary.fetched_at.is_none());
    }

    #[tokio::test]
    async fn github_cache_sums_downloads_and_reuses_cached_entry() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = hits.clone();
        let body = r#"[
            {"tag_name":"v2.0.0","name":"v2.0.0","html_url":"https://github.com/SKrishna-7/kleenix/releases/tag/v2.0.0","draft":false,"prerelease":false,"assets":[{"name":"a.deb","download_count":10},{"name":"b.deb","download_count":5}]},
            {"tag_name":"v2.1.0-rc1","name":"rc","html_url":"https://github.com/SKrishna-7/kleenix/releases/tag/v2.1.0-rc1","draft":false,"prerelease":true,"assets":[{"name":"rc.deb","download_count":99}]},
            {"tag_name":"v2.1.0","name":"draft","html_url":"https://github.com/SKrishna-7/kleenix/releases/tag/v2.1.0","draft":true,"prerelease":false,"assets":[{"name":"d.deb","download_count":88}]}
        ]"#;

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                let _ = socket.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        let cache =
            ReleaseStatsCache::new(format!("http://{addr}"), "SKrishna-7/kleenix".to_string());
        let first = cache.get().await;
        let second = cache.get().await;
        server.abort();

        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(first.total_downloads, 15);
        assert_eq!(second.total_downloads, 15);
        assert_eq!(first.releases.len(), 1);
    }
}

use crate::config::{APP_VERSION, USAGE_PING_ENDPOINT};
use crate::db::Database;
use crate::error::AppResult;
use crate::updates::is_valid_https_url;
use chrono::Utc;
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_TYPE, USER_AGENT};
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::time::Duration;
use uuid::Uuid;

const KEY_ENABLED: &str = "usage_ping_enabled";
const KEY_INSTALL_ID: &str = "usage_ping_install_id";
const KEY_LAST_PING_AT: &str = "usage_ping_last_at";
const PING_INTERVAL_SECS: i64 = 24 * 60 * 60;
const PING_TIMEOUT: Duration = Duration::from_secs(5);

/// Strict minimal payload sent **only** when the user explicitly opts in.
/// Contains zero names, emails, hostnames, paths, or scan data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsagePingPayload {
    pub install_id: String,
    pub app_version: String,
    pub distro: String,
    pub arch: String,
}

/// Parses `ID` and `VERSION_ID` from `/etc/os-release` content into a bounded string.
pub fn parse_os_release(content: &str) -> String {
    let mut id: Option<String> = None;
    let mut version_id: Option<String> = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let val = v.trim().trim_matches('"').trim_matches('\'').trim();
        if val.is_empty() {
            continue;
        }
        match k.trim() {
            "ID" => id = Some(sanitize_token(val, 32)),
            "VERSION_ID" => version_id = Some(sanitize_token(val, 24)),
            _ => {}
        }
    }
    match (id, version_id) {
        (Some(i), Some(v)) if !i.is_empty() && !v.is_empty() => format!("{i} {v}"),
        (Some(i), _) if !i.is_empty() => i,
        _ => "linux".to_string(),
    }
}

fn sanitize_token(raw: &str, max_len: usize) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .take(max_len)
        .collect::<String>()
        .to_lowercase()
}

pub fn detect_distro() -> String {
    fs::read_to_string("/etc/os-release")
        .map(|s| parse_os_release(&s))
        .unwrap_or_else(|_| "linux".to_string())
}

/// Opt-in anonymous usage ping manager.
/// - **Off by default** (`usage_ping_enabled = false`).
/// - Generates a random UUID `install_id` **only after opt-in**.
/// - **Deletes** `install_id` and `last_ping_at` immediately on opt-out.
/// - Sends **at most once per 24 hours** to `USAGE_PING_ENDPOINT`.
/// - If endpoint is empty, sends nothing.
/// - Strictly HTTPS, no redirects, 5s timeout, silent on failure.
#[derive(Clone)]
pub struct UsagePingService {
    db: Database,
    http: Option<reqwest::Client>,
    endpoint: String,
}

impl UsagePingService {
    pub fn new(db: Database) -> Self {
        Self::with_endpoint(db, USAGE_PING_ENDPOINT.to_string())
    }

    fn with_endpoint(db: Database, endpoint: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(PING_TIMEOUT)
            .redirect(Policy::none())
            .build()
            .ok();
        Self { db, http, endpoint }
    }

    pub fn is_enabled(&self) -> bool {
        self.db
            .get_setting(KEY_ENABLED)
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    }

    pub fn install_id(&self) -> Option<String> {
        self.db
            .get_setting(KEY_INSTALL_ID)
            .and_then(|v| v.as_str().map(str::to_string))
            .filter(|s| !s.trim().is_empty())
    }

    pub fn last_ping_at(&self) -> Option<i64> {
        self.db
            .get_setting(KEY_LAST_PING_AT)
            .and_then(|v| v.as_i64())
    }

    /// Returns Settings UI status including an exact preview of the payload fields.
    pub fn status(&self) -> Value {
        let enabled = self.is_enabled();
        let install_id = if enabled { self.install_id() } else { None };
        let endpoint_configured = !self.endpoint.trim().is_empty();
        json!({
            "enabled": enabled,
            "endpointConfigured": endpoint_configured,
            "installId": install_id,
            "lastPingAt": self.last_ping_at(),
            "intervalHours": 24,
            "payloadPreview": {
                "install_id": install_id.unwrap_or_else(|| "<generated on opt-in>".to_string()),
                "app_version": APP_VERSION,
                "distro": detect_distro(),
                "arch": std::env::consts::ARCH,
            },
        })
    }

    /// Enables or disables anonymous usage pings.
    /// Enabling generates a random UUID `install_id` if missing.
    /// Disabling **deletes** `install_id` and `last_ping_at` immediately.
    pub fn set_enabled(&self, enabled: bool) -> AppResult<Value> {
        self.db.set_setting(KEY_ENABLED, &json!(enabled))?;
        if enabled {
            if self.install_id().is_none() {
                let id = Uuid::new_v4().to_string();
                self.db.set_setting(KEY_INSTALL_ID, &json!(id))?;
            }
        } else {
            self.db.delete_setting(KEY_INSTALL_ID)?;
            self.db.delete_setting(KEY_LAST_PING_AT)?;
        }
        Ok(self.status())
    }

    /// Sends one anonymous usage ping if opted in, endpoint is configured, and >=24h elapsed.
    /// Returns `true` if an HTTP request succeeded (2xx), `false` otherwise.
    /// **Never panics or returns an error to callers.**
    pub async fn maybe_send(&self) -> bool {
        self.maybe_send_at(Utc::now().timestamp()).await
    }

    async fn maybe_send_at(&self, now_secs: i64) -> bool {
        if !self.is_enabled() {
            return false;
        }
        let endpoint = self.endpoint.trim();
        if endpoint.is_empty() {
            return false;
        }
        #[cfg(not(test))]
        if !is_valid_https_url(endpoint) {
            tracing::debug!("usage ping refused: HTTPS required");
            return false;
        }
        if let Some(last) = self.last_ping_at() {
            if now_secs.saturating_sub(last) < PING_INTERVAL_SECS {
                return false;
            }
        }
        let Some(install_id) = self.install_id() else {
            return false;
        };
        let Some(ref http) = self.http else {
            return false;
        };

        // Record attempt timestamp first so a failing endpoint is hit at most once per 24h.
        if let Err(err) = self.db.set_setting(KEY_LAST_PING_AT, &json!(now_secs)) {
            tracing::debug!(error = %err, "usage ping skipped (failed to store timestamp)");
            return false;
        }

        let payload = UsagePingPayload {
            install_id,
            app_version: APP_VERSION.to_string(),
            distro: detect_distro(),
            arch: std::env::consts::ARCH.to_string(),
        };

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Ok(ua) = HeaderValue::from_str(&format!("kleenix/{APP_VERSION}")) {
            headers.insert(USER_AGENT, ua);
        }

        match http
            .post(endpoint)
            .headers(headers)
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                tracing::debug!("anonymous usage ping sent");
                true
            }
            Ok(resp) => {
                tracing::debug!(status = %resp.status(), "anonymous usage ping rejected (silent)");
                false
            }
            Err(err) => {
                tracing::debug!(error = %err, "anonymous usage ping failed (silent)");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;

    fn test_db() -> (TempDir, Database) {
        let dir = TempDir::new().unwrap();
        let db = Database::open(&dir.path().join("ping.db")).unwrap();
        (dir, db)
    }

    async fn mock_ping_server(
        status: &str,
        extra_headers: &str,
    ) -> (String, Arc<AtomicUsize>, Arc<Mutex<Option<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let last_body = Arc::new(Mutex::new(None));
        let hits_c = hits.clone();
        let body_c = last_body.clone();
        let status_s = status.to_string();
        let extra_s = extra_headers.to_string();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                hits_c.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                if let Some((_, b)) = req.split_once("\r\n\r\n") {
                    *body_c.lock().await = Some(b.to_string());
                }
                let resp = format!(
                    "HTTP/1.1 {status_s}\r\n{extra_s}Content-Length: 2\r\nConnection: close\r\n\r\nok"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        (format!("http://{addr}/ping"), hits, last_body)
    }

    #[test]
    fn parses_os_release_safely() {
        let ubuntu =
            "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n";
        assert_eq!(parse_os_release(ubuntu), "ubuntu 24.04");
        assert_eq!(parse_os_release("ID=arch\n"), "arch");
        assert_eq!(parse_os_release(""), "linux");
    }

    #[tokio::test]
    async fn off_by_default_and_opt_out_deletes_id() {
        let (_dir, db) = test_db();
        let (url, hits, _) = mock_ping_server("200 OK", "").await;
        let svc = UsagePingService::with_endpoint(db, url);

        // Off by default, no install_id created, sends nothing
        assert!(!svc.is_enabled());
        assert!(svc.install_id().is_none());
        assert!(!svc.maybe_send_at(1_700_000_000).await);
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        // Opt-in creates random UUID install_id
        svc.set_enabled(true).unwrap();
        let id = svc.install_id().expect("install_id created on opt-in");
        assert!(Uuid::parse_str(&id).is_ok());

        // Opt-out deletes install_id and last_ping_at completely
        svc.set_enabled(false).unwrap();
        assert!(!svc.is_enabled());
        assert!(svc.install_id().is_none());
        assert!(svc.last_ping_at().is_none());
        assert!(!svc.maybe_send_at(1_700_000_000).await);
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn sends_exact_four_field_payload_and_respects_daily_limit() {
        let (_dir, db) = test_db();
        let (url, hits, body) = mock_ping_server("200 OK", "").await;
        let svc = UsagePingService::with_endpoint(db, url);
        svc.set_enabled(true).unwrap();
        let expected_id = svc.install_id().unwrap();

        let t0 = 1_700_000_000;
        assert!(svc.maybe_send_at(t0).await);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        let raw = body.lock().await.clone().expect("request body captured");
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        let obj = parsed.as_object().unwrap();
        assert_eq!(obj.len(), 4, "payload must contain exactly 4 fields");
        assert_eq!(obj["install_id"], expected_id);
        assert_eq!(obj["app_version"], APP_VERSION);
        assert!(obj["distro"].is_string());
        assert_eq!(obj["arch"], std::env::consts::ARCH);

        // Second attempt within 24h must send nothing
        assert!(!svc.maybe_send_at(t0 + PING_INTERVAL_SECS - 1).await);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // After 24h elapsed, allowed to send again
        assert!(svc.maybe_send_at(t0 + PING_INTERVAL_SECS).await);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn empty_endpoint_sends_nothing_and_failures_are_silent() {
        let (_dir, db) = test_db();
        let empty_svc = UsagePingService::new(db);
        empty_svc.set_enabled(true).unwrap();
        assert!(!empty_svc.maybe_send_at(1_700_000_000).await);
        assert!(empty_svc.last_ping_at().is_none());

        // Redirect (302) must NOT be followed
        let (_dir2, db2) = test_db();
        let (target_url, target_hits, _) = mock_ping_server("200 OK", "").await;
        let (redir_url, redir_hits, _) =
            mock_ping_server("302 Found", &format!("Location: {target_url}\r\n")).await;
        let svc_redir = UsagePingService::with_endpoint(db2, redir_url);
        svc_redir.set_enabled(true).unwrap();
        assert!(!svc_redir.maybe_send_at(1_700_000_000).await);
        assert_eq!(redir_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            0,
            "redirects must never be followed"
        );

        // HTTP 500 is silent and still counts against the 24h limit
        let (_dir3, db3) = test_db();
        let (err_url, err_hits, _) = mock_ping_server("500 Internal Server Error", "").await;
        let svc_err = UsagePingService::with_endpoint(db3, err_url);
        svc_err.set_enabled(true).unwrap();
        assert!(!svc_err.maybe_send_at(1_700_000_000).await);
        assert!(!svc_err.maybe_send_at(1_700_000_010).await);
        assert_eq!(err_hits.load(Ordering::SeqCst), 1);

        // Offline / connection refused is silent
        let (_dir4, db4) = test_db();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = listener.local_addr().unwrap();
        drop(listener);
        let svc_off = UsagePingService::with_endpoint(db4, format!("http://{dead}/ping"));
        svc_off.set_enabled(true).unwrap();
        assert!(!svc_off.maybe_send_at(1_700_000_000).await);
    }

    #[test]
    fn https_validation_enforced_for_production_endpoint() {
        assert!(!is_valid_https_url("http://telemetry.example.com/ping"));
        assert!(is_valid_https_url("https://telemetry.example.com/ping"));
    }
}

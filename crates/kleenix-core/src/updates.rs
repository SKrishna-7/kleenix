use crate::config::APP_VERSION;
use chrono::Utc;
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, USER_AGENT};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const GITHUB_RELEASES_LATEST_URL: &str =
    "https://api.github.com/repos/SKrishna-7/kleenix/releases/latest";
const UPDATE_CACHE_TTL: Duration = Duration::from_secs(30 * 60);
const UPDATE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub download_url: Option<String>,
    pub notes: Option<String>,
    pub required: bool,
    pub updated_at: Option<String>,
    pub checked_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configured: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Validates that a URL is strictly HTTPS (no HTTP downgrade, credentials, or control chars).
pub fn is_valid_https_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return false;
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    !authority.is_empty() && !authority.contains('@')
}

/// Notify-only update checker backed by public GitHub Releases (`SKrishna-7/kleenix`).
/// - Strictly HTTPS with a short timeout (5s).
/// - Silent on network errors, timeouts, rate limits, or 404 (no releases published yet).
/// - Sends no user identifiers, hostnames, paths, or scan data.
#[derive(Clone)]
pub struct UpdateChecker {
    http: Option<reqwest::Client>,
    endpoint: String,
    cache: Arc<Mutex<Option<(Instant, UpdateInfo)>>>,
}

impl Default for UpdateChecker {
    fn default() -> Self {
        Self::new()
    }
}

fn is_allowed_github_https_url(url: &reqwest::Url) -> bool {
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let Some(host) = url.host_str().map(|h| h.to_ascii_lowercase()) else {
        return false;
    };
    host == "api.github.com"
        || host == "github.com"
        || host.ends_with(".github.com")
        || host.ends_with(".githubusercontent.com")
}

impl UpdateChecker {
    pub fn new() -> Self {
        Self::with_endpoint(GITHUB_RELEASES_LATEST_URL.to_string())
    }

    fn with_endpoint(endpoint: String) -> Self {
        let policy = reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("too many redirects");
            }
            if is_allowed_github_https_url(attempt.url()) {
                attempt.follow()
            } else {
                attempt.stop()
            }
        });
        let http = reqwest::Client::builder()
            .timeout(UPDATE_TIMEOUT)
            .redirect(policy)
            .build()
            .ok();
        Self {
            http,
            endpoint,
            cache: Arc::new(Mutex::new(None)),
        }
    }

    fn request_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/vnd.github+json"),
        );
        if let Ok(ua) = HeaderValue::from_str(&format!("kleenix/{APP_VERSION}")) {
            headers.insert(USER_AGENT, ua);
        }
        headers
    }

    fn empty_info(checked_at: String) -> UpdateInfo {
        UpdateInfo {
            current_version: APP_VERSION.to_string(),
            latest_version: APP_VERSION.to_string(),
            update_available: false,
            download_url: None,
            notes: None,
            required: false,
            updated_at: None,
            checked_at,
            configured: Some(true),
            error: None,
        }
    }

    pub async fn check_for_app_update(&self, force: bool) -> UpdateInfo {
        if !force {
            if let Ok(guard) = self.cache.lock() {
                if let Some((at, info)) = guard.as_ref() {
                    if at.elapsed() < UPDATE_CACHE_TTL {
                        return info.clone();
                    }
                }
            }
        }

        let result = self.fetch_latest_silent().await;
        if let Ok(mut g) = self.cache.lock() {
            *g = Some((Instant::now(), result.clone()));
        }
        result
    }

    async fn fetch_latest_silent(&self) -> UpdateInfo {
        let checked_at = Utc::now().to_rfc3339();
        let base = Self::empty_info(checked_at);

        #[cfg(not(test))]
        if !is_valid_https_url(&self.endpoint) {
            tracing::debug!("update endpoint refused: HTTPS required");
            return base;
        }

        let Some(ref http) = self.http else {
            tracing::debug!("HTTP client unavailable for update check");
            return base;
        };

        let resp = match http
            .get(&self.endpoint)
            .headers(Self::request_headers())
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!(error = %e, "GitHub release check skipped (network error)");
                return base;
            }
        };

        if resp.status().as_u16() == 404 {
            tracing::debug!("no published GitHub releases yet");
            return base;
        }
        if !resp.status().is_success() {
            tracing::debug!(status = %resp.status(), "GitHub release check skipped (non-2xx)");
            return base;
        }

        let Ok(body) = resp.json::<Value>().await else {
            tracing::debug!("GitHub release check skipped (invalid JSON)");
            return base;
        };

        let Some(tag_raw) = body.get("tag_name").and_then(Value::as_str) else {
            return base;
        };
        let latest_version = tag_raw.trim().trim_start_matches(['v', 'V']).to_string();
        if latest_version.is_empty() {
            return base;
        }

        let download_url = body
            .get("html_url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| is_valid_https_url(s))
            .map(str::to_string);

        let notes = body
            .get("body")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                let mut out: String = s.chars().take(240).collect();
                if s.chars().count() > 240 {
                    out.push('…');
                }
                out
            });

        let updated_at = body
            .get("published_at")
            .and_then(Value::as_str)
            .map(str::to_string);

        let update_available = compare_versions(&latest_version, APP_VERSION) > 0;

        UpdateInfo {
            current_version: APP_VERSION.to_string(),
            latest_version,
            update_available,
            download_url,
            notes,
            required: false,
            updated_at,
            checked_at: base.checked_at,
            configured: Some(true),
            error: None,
        }
    }
}

pub fn compare_versions(a: &str, b: &str) -> i8 {
    let parse = |v: &str| -> Vec<u64> {
        v.trim()
            .trim_start_matches(['v', 'V'])
            .split('-')
            .next()
            .unwrap_or("")
            .split('.')
            .map(|p| p.parse::<u64>().unwrap_or(0))
            .collect()
    };
    let pa = parse(a);
    let pb = parse(b);
    let len = pa.len().max(pb.len());
    for i in 0..len {
        let da = *pa.get(i).unwrap_or(&0);
        let db = *pb.get(i).unwrap_or(&0);
        if da > db {
            return 1;
        }
        if da < db {
            return -1;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn mock_server(status: &str, body: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let status_owned = status.to_string();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {status_owned}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        format!("http://{addr}/releases/latest")
    }

    #[test]
    fn semver_ordering_and_https_guard() {
        assert_eq!(compare_versions("2.0.1", "2.0.0"), 1);
        assert_eq!(compare_versions("2.1.0", "2.0.9"), 1);
        assert_eq!(compare_versions("v2.0.0", "2.0.0"), 0);
        assert_eq!(compare_versions("1.9.9", "2.0.0"), -1);
        assert_eq!(compare_versions("2.0", "1.9.9"), 1);

        assert!(is_valid_https_url(GITHUB_RELEASES_LATEST_URL));
        assert!(!is_valid_https_url(
            "http://api.github.com/repos/SKrishna-7/kleenix/releases/latest"
        ));
        assert!(!is_valid_https_url("https://user:pass@github.com/x"));
        assert!(!is_valid_https_url("javascript:alert(1)"));
    }

    #[tokio::test]
    async fn reports_newer_release_and_strips_non_https_download_url() {
        let url = mock_server(
            "200 OK",
            serde_json::json!({
                "tag_name": "v2.5.0",
                "html_url": "https://github.com/SKrishna-7/kleenix/releases/tag/v2.5.0",
                "body": "Bug fixes and improvements",
                "published_at": "2026-12-22T00:00:00Z"
            })
            .to_string(),
        )
        .await;
        let checker = UpdateChecker::with_endpoint(url);
        let info = checker.check_for_app_update(true).await;
        assert!(info.update_available);
        assert_eq!(info.latest_version, "2.5.0");
        assert_eq!(
            info.download_url.as_deref(),
            Some("https://github.com/SKrishna-7/kleenix/releases/tag/v2.5.0")
        );
        assert!(info.error.is_none());

        let url_http = mock_server(
            "200 OK",
            serde_json::json!({
                "tag_name": "v2.5.1",
                "html_url": "http://insecure.example.com/dl"
            })
            .to_string(),
        )
        .await;
        let info2 = UpdateChecker::with_endpoint(url_http)
            .check_for_app_update(true)
            .await;
        assert!(info2.update_available);
        assert!(
            info2.download_url.is_none(),
            "non-HTTPS html_url must be dropped"
        );
    }

    #[tokio::test]
    async fn silent_on_same_version_404_500_and_offline() {
        let same = mock_server(
            "200 OK",
            serde_json::json!({ "tag_name": format!("v{APP_VERSION}") }).to_string(),
        )
        .await;
        let r_same = UpdateChecker::with_endpoint(same)
            .check_for_app_update(true)
            .await;
        assert!(!r_same.update_available);
        assert!(r_same.error.is_none());

        let missing = mock_server("404 Not Found", r#"{"message":"Not Found"}"#.to_string()).await;
        let r_404 = UpdateChecker::with_endpoint(missing)
            .check_for_app_update(true)
            .await;
        assert!(!r_404.update_available);
        assert!(r_404.error.is_none());

        let err500 = mock_server("500 Internal Server Error", "oops".to_string()).await;
        let r_500 = UpdateChecker::with_endpoint(err500)
            .check_for_app_update(true)
            .await;
        assert!(!r_500.update_available);
        assert!(r_500.error.is_none());

        // Bind then drop to guarantee connection refused (offline simulation)
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = listener.local_addr().unwrap();
        drop(listener);
        let r_off = UpdateChecker::with_endpoint(format!("http://{closed_addr}/releases/latest"))
            .check_for_app_update(true)
            .await;
        assert!(!r_off.update_available);
        assert!(r_off.error.is_none());
    }

    #[tokio::test]
    async fn blocks_redirects_leaving_https_or_github() {
        assert!(is_allowed_github_https_url(
            &reqwest::Url::parse("https://api.github.com/repos/SKrishna-7/kleenix/releases/latest")
                .unwrap()
        ));
        assert!(is_allowed_github_https_url(
            &reqwest::Url::parse("https://github.com/SKrishna-7/kleenix/releases/tag/v2.0.0")
                .unwrap()
        ));
        assert!(is_allowed_github_https_url(
            &reqwest::Url::parse("https://objects.githubusercontent.com/foo").unwrap()
        ));
        assert!(!is_allowed_github_https_url(
            &reqwest::Url::parse("http://api.github.com/repos/SKrishna-7/kleenix/releases/latest")
                .unwrap()
        ));
        assert!(!is_allowed_github_https_url(
            &reqwest::Url::parse("https://evil.example.com/releases/latest").unwrap()
        ));
        assert!(!is_allowed_github_https_url(
            &reqwest::Url::parse("https://github.com.evil.example/foo").unwrap()
        ));
        assert!(!is_allowed_github_https_url(
            &reqwest::Url::parse("https://user:pass@api.github.com/foo").unwrap()
        ));

        // Ensure a 302 redirect to a non-GitHub HTTP target is NOT followed.
        use std::sync::atomic::{AtomicBool, Ordering};
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let hit_target = Arc::new(AtomicBool::new(false));
        let hit_bg = hit_target.clone();
        let t_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = target.accept().await {
                hit_bg.store(true, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"tag_name":"v9.9.9"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let redir = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redir_addr = redir.local_addr().unwrap();
        let r_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = redir.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/evil\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let info = UpdateChecker::with_endpoint(format!("http://{redir_addr}/start"))
            .check_for_app_update(true)
            .await;
        r_task.abort();
        t_task.abort();
        assert!(
            !hit_target.load(Ordering::SeqCst),
            "must not follow redirect outside HTTPS/GitHub"
        );
        assert!(!info.update_available);
    }
}

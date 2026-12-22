use crate::config::{AppConfig, APP_VERSION};
use chrono::Utc;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const UPDATE_CACHE_TTL: Duration = Duration::from_secs(30 * 60);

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

/// Optional read-only release checker. No user accounts, no emails, no telemetry.
#[derive(Clone)]
pub struct UpdateChecker {
    http: Option<reqwest::Client>,
    cfg: AppConfig,
    cache: Arc<Mutex<Option<(Instant, UpdateInfo)>>>,
}

impl UpdateChecker {
    pub fn new(cfg: AppConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .ok();
        Self {
            http,
            cfg,
            cache: Arc::new(Mutex::new(None)),
        }
    }

    fn anon_headers(anon_key: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Ok(v) = HeaderValue::from_str(anon_key) {
            headers.insert("apikey", v);
        }
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if anon_key.starts_with("eyJ") {
            if let Ok(v) = HeaderValue::from_str(&format!("Bearer {anon_key}")) {
                headers.insert(AUTHORIZATION, v);
            }
        }
        headers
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

        let checked_at = Utc::now().to_rfc3339();
        let base = UpdateInfo {
            current_version: APP_VERSION.to_string(),
            latest_version: APP_VERSION.to_string(),
            update_available: false,
            download_url: None,
            notes: None,
            required: false,
            updated_at: None,
            checked_at,
            configured: None,
            error: None,
        };

        let url = &self.cfg.env_supabase_url;
        let anon_key = &self.cfg.env_supabase_anon_key;
        if url.is_empty() || anon_key.is_empty() {
            return UpdateInfo {
                configured: Some(false),
                ..base
            };
        }
        let Some(ref http) = self.http else {
            return UpdateInfo {
                error: Some("HTTP client unavailable".to_string()),
                ..base
            };
        };

        let endpoint = format!(
            "{url}/rest/v1/app_updates?select=latest_version,download_url,notes,required,updated_at&id=eq.1&limit=1"
        );
        let resp = match http
            .get(&endpoint)
            .headers(Self::anon_headers(anon_key))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                return UpdateInfo {
                    error: Some(format!("Unable to reach update server: {e}")),
                    ..base
                }
            }
        };
        if !resp.status().is_success() {
            return UpdateInfo {
                error: Some(format!("Update check unavailable (HTTP {})", resp.status())),
                ..base
            };
        }
        let rows: Vec<Value> = resp.json().await.unwrap_or_default();
        let Some(row) = rows.into_iter().next() else {
            if let Ok(mut g) = self.cache.lock() {
                *g = Some((Instant::now(), base.clone()));
            }
            return base;
        };

        let latest_version = row
            .get("latest_version")
            .and_then(Value::as_str)
            .unwrap_or(APP_VERSION)
            .trim()
            .trim_start_matches(['v', 'V'])
            .to_string();
        let download_url = row
            .get("download_url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
            .map(str::to_string);
        let notes = row
            .get("notes")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let required = row
            .get("required")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let updated_at = row
            .get("updated_at")
            .and_then(Value::as_str)
            .map(str::to_string);
        let update_available = compare_versions(&latest_version, APP_VERSION) > 0;

        let result = UpdateInfo {
            current_version: APP_VERSION.to_string(),
            latest_version,
            update_available,
            download_url,
            notes,
            required,
            updated_at,
            checked_at: base.checked_at,
            configured: None,
            error: None,
        };
        if let Ok(mut g) = self.cache.lock() {
            *g = Some((Instant::now(), result.clone()));
        }
        result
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
    use super::compare_versions;

    #[test]
    fn semver_ordering() {
        assert_eq!(compare_versions("2.0.1", "2.0.0"), 1);
        assert_eq!(compare_versions("2.1.0", "2.0.9"), 1);
        assert_eq!(compare_versions("v2.0.0", "2.0.0"), 0);
        assert_eq!(compare_versions("1.9.9", "2.0.0"), -1);
        assert_eq!(compare_versions("2.0", "1.9.9"), 1);
    }
}

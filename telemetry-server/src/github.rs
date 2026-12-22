use chrono::Utc;
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, USER_AGENT};
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

const CACHE_TTL: Duration = Duration::from_secs(30 * 60);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, Serialize)]
pub struct AssetStats {
    pub name: String,
    pub download_count: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct ReleaseStats {
    pub tag_name: String,
    pub name: String,
    pub html_url: String,
    pub total_downloads: u64,
    pub assets: Vec<AssetStats>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ReleasesSummary {
    pub total_downloads: u64,
    pub releases: Vec<ReleaseStats>,
    pub fetched_at: Option<String>,
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
    download_count: u64,
}

#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
    name: Option<String>,
    html_url: Option<String>,
    draft: Option<bool>,
    prerelease: Option<bool>,
    assets: Option<Vec<GhAsset>>,
}

struct CachedReleases {
    expires_at: Instant,
    summary: ReleasesSummary,
}

#[derive(Clone)]
pub struct ReleaseStatsCache {
    api_base: String,
    repo: String,
    http: Option<reqwest::Client>,
    cache: Arc<Mutex<Option<CachedReleases>>>,
}

impl ReleaseStatsCache {
    pub fn new(api_base: String, repo: String) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert(
            USER_AGENT,
            HeaderValue::from_static("kleenix-telemetry-server/0.1"),
        );
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/vnd.github+json"),
        );
        let http = reqwest::Client::builder()
            .default_headers(headers)
            .timeout(REQUEST_TIMEOUT)
            .redirect(Policy::none())
            .build()
            .ok();
        Self {
            api_base: api_base.trim_end_matches('/').to_string(),
            repo,
            http,
            cache: Arc::new(Mutex::new(None)),
        }
    }

    /// Returns cached GitHub release download counts, refreshing every 30 minutes.
    /// Fails silently (returns stale cache or empty summary) if GitHub is unreachable.
    pub async fn get(&self) -> ReleasesSummary {
        let mut guard = self.cache.lock().await;
        if let Some(entry) = guard.as_ref() {
            if Instant::now() < entry.expires_at {
                return entry.summary.clone();
            }
        }

        let fetched = self.fetch().await;
        match fetched {
            Some(summary) => {
                *guard = Some(CachedReleases {
                    expires_at: Instant::now() + CACHE_TTL,
                    summary: summary.clone(),
                });
                summary
            }
            None => {
                let fallback = guard
                    .as_ref()
                    .map(|c| c.summary.clone())
                    .unwrap_or_default();
                // Back off briefly (5 min) on transient errors to avoid hammering GitHub.
                *guard = Some(CachedReleases {
                    expires_at: Instant::now() + Duration::from_secs(5 * 60),
                    summary: fallback.clone(),
                });
                fallback
            }
        }
    }

    async fn fetch(&self) -> Option<ReleasesSummary> {
        let client = self.http.as_ref()?;
        let url = format!("{}/repos/{}/releases?per_page=20", self.api_base, self.repo);
        let resp = client.get(&url).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let raw: Vec<GhRelease> = resp.json().await.ok()?;

        let mut total_downloads = 0u64;
        let mut releases = Vec::new();
        for rel in raw {
            if rel.draft.unwrap_or(false) || rel.prerelease.unwrap_or(false) {
                continue;
            }
            let assets: Vec<AssetStats> = rel
                .assets
                .unwrap_or_default()
                .into_iter()
                .map(|a| AssetStats {
                    name: a.name,
                    download_count: a.download_count,
                })
                .collect();
            let rel_total: u64 = assets.iter().map(|a| a.download_count).sum();
            total_downloads = total_downloads.saturating_add(rel_total);

            let safe_url = rel
                .html_url
                .filter(|u| u.starts_with("https://"))
                .unwrap_or_default();

            releases.push(ReleaseStats {
                name: rel
                    .name
                    .filter(|n| !n.trim().is_empty())
                    .unwrap_or_else(|| rel.tag_name.clone()),
                tag_name: rel.tag_name,
                html_url: safe_url,
                total_downloads: rel_total,
                assets,
            });
        }

        Some(ReleasesSummary {
            total_downloads,
            releases,
            fetched_at: Some(Utc::now().to_rfc3339()),
        })
    }
}

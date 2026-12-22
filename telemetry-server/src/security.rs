use axum::http::HeaderMap;
use regex_lite::Regex;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use uuid::Uuid;

pub const ALLOWED_ARCHES: &[&str] = &[
    "x86_64",
    "aarch64",
    "armv7l",
    "arm",
    "riscv64",
    "x86",
    "powerpc64le",
];

/// Exact 4 fields accepted by `POST /ping`. Unknown fields are rejected.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PingPayload {
    pub install_id: String,
    pub app_version: String,
    pub distro: String,
    pub arch: String,
}

pub fn validate_ping_payload(p: &PingPayload) -> Result<(), &'static str> {
    static VERSION_RE: OnceLock<Regex> = OnceLock::new();
    static DISTRO_RE: OnceLock<Regex> = OnceLock::new();

    let version_re = VERSION_RE.get_or_init(|| {
        Regex::new(r"^\d{1,4}\.\d{1,4}\.\d{1,4}(-[a-zA-Z0-9._-]{1,24})?$").expect("valid regex")
    });
    let distro_re = DISTRO_RE.get_or_init(|| {
        Regex::new(r"^[a-z0-9][a-z0-9._-]{0,31}( [a-z0-9][a-z0-9._-]{0,23})?$")
            .expect("valid regex")
    });

    let parsed = Uuid::parse_str(p.install_id.trim()).map_err(|_| "invalid install_id")?;
    if parsed.get_version_num() != 4 {
        return Err("install_id must be a UUID v4");
    }

    if !version_re.is_match(p.app_version.as_str()) {
        return Err("invalid app_version");
    }

    if !distro_re.is_match(p.distro.as_str()) {
        return Err("invalid distro");
    }

    if !ALLOWED_ARCHES.contains(&p.arch.as_str()) {
        return Err("invalid arch");
    }

    Ok(())
}

/// Resolves the client IP solely in memory for rate limiting.
/// Forwarded headers are trusted **only** when `peer_ip` is in `trusted_proxies`.
/// Never persist or log the returned value.
pub fn effective_client_ip(
    peer_ip: IpAddr,
    headers: &HeaderMap,
    trusted_proxies: &HashSet<IpAddr>,
) -> IpAddr {
    if !trusted_proxies.contains(&peer_ip) {
        return peer_ip;
    }

    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        // Walk right-to-left skipping trusted proxies to avoid client-spoofed leftmost values.
        for candidate in xff.rsplit(',') {
            let trimmed = candidate.trim();
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                if !trusted_proxies.contains(&ip) {
                    return ip;
                }
            }
        }
    }

    if let Some(real_ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        if let Ok(ip) = real_ip.trim().parse::<IpAddr>() {
            return ip;
        }
    }

    peer_ip
}

/// Bounded in-memory sliding-window rate limiter keyed by IP address.
/// Holds entries only in RAM and prunes expired timestamps automatically.
#[derive(Clone)]
pub struct RateLimiter {
    window: Duration,
    max_requests: usize,
    max_keys: usize,
    entries: Arc<Mutex<HashMap<IpAddr, VecDeque<Instant>>>>,
}

impl RateLimiter {
    pub fn new(max_requests: usize, window: Duration, max_keys: usize) -> Self {
        Self {
            window,
            max_requests,
            max_keys,
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Checks and records one event (e.g., a ping request). Returns `true` if allowed.
    pub fn check_and_record(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let Ok(mut map) = self.entries.lock() else {
            return false;
        };
        Self::prune_map(&mut map, now, self.window);

        if !map.contains_key(&ip) && map.len() >= self.max_keys {
            return false;
        }

        let bucket = map.entry(ip).or_default();
        while bucket
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= self.window)
        {
            bucket.pop_front();
        }
        if bucket.len() >= self.max_requests {
            return false;
        }
        bucket.push_back(now);
        true
    }

    /// Returns `true` if `ip` has already reached the limit within the current window.
    pub fn is_limited(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let Ok(mut map) = self.entries.lock() else {
            return true;
        };
        Self::prune_map(&mut map, now, self.window);
        map.get(&ip).is_some_and(|b| b.len() >= self.max_requests)
    }

    /// Records a single event (e.g., a failed login attempt).
    pub fn record_event(&self, ip: IpAddr) {
        let now = Instant::now();
        let Ok(mut map) = self.entries.lock() else {
            return;
        };
        Self::prune_map(&mut map, now, self.window);
        if !map.contains_key(&ip) && map.len() >= self.max_keys {
            return;
        }
        let bucket = map.entry(ip).or_default();
        if bucket.len() < self.max_requests {
            bucket.push_back(now);
        }
    }

    /// Clears recorded events for `ip` (e.g., after a valid admin login).
    pub fn clear(&self, ip: IpAddr) {
        if let Ok(mut map) = self.entries.lock() {
            map.remove(&ip);
        }
    }

    fn prune_map(map: &mut HashMap<IpAddr, VecDeque<Instant>>, now: Instant, window: Duration) {
        map.retain(|_, q| {
            while q
                .front()
                .is_some_and(|t| now.saturating_duration_since(*t) >= window)
            {
                q.pop_front();
            }
            !q.is_empty()
        });
    }
}

pub fn constant_time_eq_secret(candidate: &str, expected_sha256: &[u8; 32]) -> bool {
    let mut h = Sha256::new();
    h.update(candidate.trim().as_bytes());
    let digest: [u8; 32] = h.finalize().into();
    digest.ct_eq(expected_sha256).into()
}

/// In-memory session store keeping only SHA-256 hashes of random 256-bit tokens.
#[derive(Clone)]
pub struct SessionStore {
    ttl: Duration,
    max_sessions: usize,
    sessions: Arc<Mutex<HashMap<[u8; 32], Instant>>>,
}

impl SessionStore {
    pub fn new(ttl: Duration, max_sessions: usize) -> Self {
        Self {
            ttl,
            max_sessions,
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn create(&self) -> Result<String, &'static str> {
        let mut raw = [0u8; 32];
        getrandom::getrandom(&mut raw).map_err(|_| "entropy failure")?;
        let token = hex::encode(raw);
        let hash = sha256_bytes(token.as_bytes());

        let now = Instant::now();
        let mut map = self.sessions.lock().map_err(|_| "session lock poisoned")?;
        map.retain(|_, exp| *exp > now);
        if map.len() >= self.max_sessions {
            // Evict the soonest-to-expire entry so legitimate admins can still log in.
            if let Some(oldest_key) = map.iter().min_by_key(|(_, exp)| *exp).map(|(k, _)| *k) {
                map.remove(&oldest_key);
            }
        }
        map.insert(hash, now + self.ttl);
        Ok(token)
    }

    pub fn is_valid(&self, token: &str) -> bool {
        if token.len() != 64 {
            return false;
        }
        let hash = sha256_bytes(token.as_bytes());
        let now = Instant::now();
        let Ok(mut map) = self.sessions.lock() else {
            return false;
        };
        map.retain(|_, exp| *exp > now);
        map.get(&hash).is_some_and(|exp| *exp > now)
    }

    pub fn revoke(&self, token: &str) {
        let hash = sha256_bytes(token.as_bytes());
        if let Ok(mut map) = self.sessions.lock() {
            map.remove(&hash);
        }
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// Escapes all HTML special characters so untrusted values can never inject markup or scripts.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all("cookie").iter() {
        if let Ok(raw) = val.to_str() {
            for pair in raw.split(';') {
                let trimmed = pair.trim();
                if let Some((k, v)) = trimmed.split_once('=') {
                    if k.trim() == name && !v.trim().is_empty() {
                        return Some(v.trim().to_string());
                    }
                }
            }
        }
    }
    None
}

use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

pub const MIN_ADMIN_SECRET_LEN: usize = 24;
pub const RETENTION_SECS: i64 = 365 * 24 * 60 * 60;
pub const MAX_PING_BODY_BYTES: usize = 1024;
pub const MAX_LOGIN_BODY_BYTES: usize = 512;

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub bind_addr: SocketAddr,
    pub db_path: String,
    pub admin_secret_hash: [u8; 32],
    pub github_repo: String,
    pub github_api_base: String,
    pub trusted_proxies: HashSet<IpAddr>,
    pub cookie_secure: bool,
}

impl ServerConfig {
    pub fn from_env() -> Result<Self, String> {
        let secret = std::env::var("ADMIN_SECRET").unwrap_or_default();
        let admin_secret_hash = validate_admin_secret(&secret)?;

        let bind_raw = std::env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
        let bind_addr: SocketAddr = bind_raw
            .parse()
            .map_err(|e| format!("Invalid BIND_ADDR '{bind_raw}': {e}"))?;

        let db_path = std::env::var("DB_PATH").unwrap_or_else(|_| "./telemetry.db".to_string());
        let github_repo =
            std::env::var("GITHUB_REPO").unwrap_or_else(|_| "SKrishna-7/kleenix".to_string());
        let github_api_base = "https://api.github.com".to_string();

        let trusted_proxies =
            parse_trusted_proxies(&std::env::var("TRUSTED_PROXY_IPS").unwrap_or_default())?;

        let cookie_secure = !matches!(
            std::env::var("COOKIE_SECURE")
                .unwrap_or_else(|_| "true".to_string())
                .trim()
                .to_lowercase()
                .as_str(),
            "false" | "0" | "no"
        );

        Ok(Self {
            bind_addr,
            db_path,
            admin_secret_hash,
            github_repo,
            github_api_base,
            trusted_proxies,
            cookie_secure,
        })
    }
}

/// Validates `ADMIN_SECRET` and returns its SHA-256 digest.
/// Refuses missing, short (<24 chars), or obviously weak/low-entropy secrets.
pub fn validate_admin_secret(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            "ADMIN_SECRET environment variable is required and cannot be empty.".to_string(),
        );
    }
    if trimmed.len() < MIN_ADMIN_SECRET_LEN {
        return Err(format!(
            "ADMIN_SECRET is too short ({} chars); must be at least {MIN_ADMIN_SECRET_LEN} characters.",
            trimmed.len()
        ));
    }
    let lower = trimmed.to_lowercase();
    for weak in [
        "password", "changeme", "default", "secret", "admin", "kleenix", "123456", "qwerty",
    ] {
        if lower == weak {
            return Err("ADMIN_SECRET uses a weak/default value.".to_string());
        }
        let stripped = lower.replace(weak, "");
        let remaining_unique: HashSet<char> = stripped
            .chars()
            .filter(|c| !c.is_whitespace() && !matches!(c, '-' | '_' | '.'))
            .collect();
        if stripped.len() < lower.len() && remaining_unique.len() < 4 {
            return Err("ADMIN_SECRET relies too heavily on a common weak word.".to_string());
        }
    }
    for period in 1..=(trimmed.len() / 2) {
        if trimmed.len().is_multiple_of(period) {
            let chunk = &trimmed[..period];
            if chunk.repeat(trimmed.len() / period) == trimmed {
                return Err("ADMIN_SECRET is a simple repeated pattern.".to_string());
            }
        }
    }
    let unique_chars: HashSet<char> = trimmed.chars().collect();
    if unique_chars.len() < 8 {
        return Err(
            "ADMIN_SECRET has too little variety (at least 8 distinct characters required)."
                .to_string(),
        );
    }
    let mut h = Sha256::new();
    h.update(trimmed.as_bytes());
    Ok(h.finalize().into())
}

pub fn parse_trusted_proxies(raw: &str) -> Result<HashSet<IpAddr>, String> {
    let mut set = HashSet::new();
    for part in raw.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let ip: IpAddr = p
            .parse()
            .map_err(|e| format!("Invalid IP in TRUSTED_PROXY_IPS '{p}': {e}"))?;
        set.insert(ip);
    }
    Ok(set)
}

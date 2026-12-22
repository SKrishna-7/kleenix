# Privacy Policy

Kleenix is a local-first Linux desktop app. Your file scans, storage history, deletion logs, and settings stay on your machine inside `~/.local/share/kleenix/` (or `$KLEENIX_DATA_DIR`).

Kleenix has **no accounts, no login, no email gate, no file upload, no vault, no ads, and no tracking**.

There are only **two** outbound network features in the codebase:

## 1. Update Check (Notify-Only)

- **Source**: `crates/kleenix-core/src/updates.rs`
- **Endpoint**: `https://api.github.com/repos/SKrishna-7/kleenix/releases/latest`
- **What it sends**: A standard HTTPS `GET` request with headers `Accept: application/vnd.github+json` and `User-Agent: kleenix/2.0.0`. No install ID, email, hostname, username, file path, or scan data is sent.
- **Behavior**: HTTPS only, `5s` timeout, cached for 30 minutes, silent on network errors or when no releases exist. It only displays a notification and optional `https://` release link — it never downloads or installs binaries automatically.
- **Third-party note**: Because the request goes directly to GitHub's API, GitHub receives the request under GitHub's privacy policy (including your IP address at the network layer).

## 2. Opt-In Anonymous Usage Ping

- **Source**: `crates/kleenix-core/src/ping.rs`
- **Default**: **Off.** No ping ID exists until you explicitly turn the toggle on in **Settings**.
- **Current build status**: `USAGE_PING_ENDPOINT` in `crates/kleenix-core/src/config.rs` is currently **empty** (`""`). Even if you enable the toggle in this build, **nothing is sent over the network**.
- **Opt-out**: Turning the toggle off immediately deletes the local `install_id` and `last_ping_at` timestamp from your local database.
- **Frequency**: At most once every 24 hours when enabled and an HTTPS endpoint is configured.
- **Transport**: HTTPS only, redirects disabled (`Policy::none()`), `5s` timeout, runs in the background, silent on failure.
- **Exact JSON payload** (`#[serde(deny_unknown_fields)]`):
  ```json
  {
    "install_id": "<random UUID v4 generated locally on opt-in>",
    "app_version": "2.0.0",
    "distro": "<lowercase ID and VERSION_ID from /etc/os-release, e.g. ubuntu 24.04>",
    "arch": "<CPU architecture, e.g. x86_64>"
  }
  ```
- **Never sent**: names, emails, IP addresses (in payload), hostnames, file paths, file names, AI model names, or scan results.

## 3. What the Telemetry Server Stores (and For How Long)

When a self-hosted instance of `telemetry-server/` receives a `POST /ping`:

- **Validation**: Accepts only the exact 4 fields above, validates formats (UUID v4, semver, distro regex, arch allowlist), and rejects bodies over `1024` bytes.
- **Stored in SQLite (`installs` table)**:
  - `install_hash`: SHA-256 hash of `install_id` (raw UUID is never stored)
  - `app_version`
  - `distro`
  - `arch`
  - `first_seen` (Unix timestamp)
  - `last_seen` (Unix timestamp)
- **Never stored or logged**: IP addresses or `User-Agent` strings. The server uses client IPs **only in memory** for bounded sliding-window rate limiting and brute-force protection on `/admin/login`. Forwarded headers (`X-Forwarded-For` / `X-Real-IP`) are trusted only from configured `TRUSTED_PROXY_IPS`. See `telemetry-server/README.md` for required reverse-proxy log-discard settings (`access_log off` / `output discard`).
- **Retention**: Records not seen for **12 months (365 days)** are automatically deleted on server startup and by an hourly background sweep.
- **GitHub release counts**: The admin dashboard periodically fetches public release download counts from GitHub's API and caches them in memory for 30 minutes.

## Local Data

Kleenix writes locally to:
- `~/.local/share/kleenix/data/kleenix.db` — scan metadata, storage history, deletion audit log, settings (including opt-in toggle and, only if opted in, `install_id`).
- `~/.local/share/kleenix/logs/` — rotating daily logs (`tracing`) and crash log (`kleenix-panic.log`).

No file contents, secrets, or credentials are written to Kleenix's database or logs. To remove all local Kleenix data after uninstalling, delete `~/.local/share/kleenix/`.

# Kleenix Telemetry Server

Privacy-first Rust (`axum` + `rusqlite`) backend for Kleenix opt-in anonymous daily usage pings and release download counts.

## Privacy Guarantees

- `POST /ping` accepts **exactly four fields**: `install_id` (random UUID v4), `app_version`, `distro`, and `arch`. Unknown fields and bodies larger than `1024` bytes are rejected.
- `install_id` is stored only as a SHA-256 hash (`install_hash`).
- **Never stores or logs IP addresses or `User-Agent` strings.**
- Rate limiting uses client IPs **only in memory** (bounded sliding window).
- Records not seen for **12 months** (365 days) are automatically deleted on startup and hourly thereafter.
- Behind a reverse proxy, `X-Forwarded-For` / `X-Real-IP` are trusted **only** when the peer socket IP is listed in `TRUSTED_PROXY_IPS` (walked right-to-left to ignore client-spoofed headers).

## Endpoints

- `GET /health` — liveness check (`ok`).
- `POST /ping` — accepts the exact 4-field JSON payload; returns `204 No Content`.
- `GET /admin/login` / `POST /admin/login` — admin sign-in (brute-force rate limited: 5 failed attempts per 15 min per IP; `HttpOnly; SameSite=Strict; Secure` cookie).
- `POST /admin/logout` — revokes session cookie.
- `GET /admin` — HTML dashboard (DAU, MAU, retained 12-month installs, versions, distros, architectures, cached GitHub release download counts). Every dynamic value is HTML-escaped.
- `GET /admin/api/stats` — JSON stats (requires session cookie or `Authorization: Bearer $ADMIN_SECRET`).

## Configuration

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `ADMIN_SECRET` | **Yes** | *(none)* | Secret for admin login (≥24 chars, ≥6 distinct chars, no weak words). Server refuses to start if missing or weak. |
| `BIND_ADDR` | No | `127.0.0.1:8080` | Listen address. Keep on loopback behind a reverse proxy. |
| `DB_PATH` | No | `./telemetry.db` | SQLite database file path. |
| `GITHUB_REPO` | No | `SKrishna-7/kleenix` | GitHub repository for cached release download counts (30 min cache). |
| `TRUSTED_PROXY_IPS` | No | *(empty)* | Comma-separated reverse proxy IPs allowed to supply `X-Forwarded-For` / `X-Real-IP` (e.g. `127.0.0.1,::1`). |
| `COOKIE_SECURE` | No | `true` | Set `Secure` attribute on admin session cookie (keep `true` in production HTTPS). |

Generate a strong secret:

```bash
openssl rand -base64 32
```

## Build & Run (systemd)

```bash
cd telemetry-server
cargo build --release
```

Install as an unprivileged user (e.g. `kleenix`):

```ini
# /etc/systemd/system/kleenix-telemetry.service
[Unit]
Description=Kleenix Telemetry Server
After=network.target

[Service]
User=kleenix
Group=kleenix
WorkingDirectory=/var/lib/kleenix-telemetry
EnvironmentFile=/etc/kleenix-telemetry.env
ExecStart=/usr/local/bin/kleenix-telemetry-server
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/kleenix-telemetry

[Install]
WantedBy=multi-user.target
```

Keep `/etc/kleenix-telemetry.env` readable only by root/service user (`chmod 600`).

## HTTPS Reverse Proxy (No IP or User-Agent Logging)

**Important:** Configure the reverse proxy to discard access logs so client IPs and `User-Agent` headers are never written to disk.

### Caddy

```caddyfile
telemetry.example.com {
    log {
        output discard
    }
    reverse_proxy 127.0.0.1:8080
}
```

### Nginx

```nginx
server {
    listen 443 ssl http2;
    server_name telemetry.example.com;

    ssl_certificate     /etc/letsencrypt/live/telemetry.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/telemetry.example.com/privkey.pem;

    # Never log client IPs or User-Agent strings.
    access_log off;
    error_log /dev/null crit;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        client_max_body_size 4k;
    }
}
```

Set `TRUSTED_PROXY_IPS=127.0.0.1,::1` when running behind a local proxy.

## Backups

Use SQLite's online backup command so backups are consistent while running in WAL mode:

```bash
sqlite3 /var/lib/kleenix-telemetry/telemetry.db ".backup '/var/backups/kleenix-telemetry-$(date +%F).db'"
```

Example daily cron job (keeping 14 days of backups):

```cron
0 3 * * * sqlite3 /var/lib/kleenix-telemetry/telemetry.db ".backup '/var/backups/kleenix-telemetry-$(date +\%F).db'" && find /var/backups -name 'kleenix-telemetry-*.db' -mtime +14 -delete
```

## Tests

All tests run offline against local temp directories and loopback mock sockets:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

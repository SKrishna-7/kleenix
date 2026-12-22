# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability or potential data-loss bug in Kleenix, please **do not** open a public issue with exploit details.

Report it privately via GitHub Security Advisories on [`SKrishna-7/kleenix`](https://github.com/SKrishna-7/kleenix/security/advisories/new) with:
- Kleenix version (`2.0.0` or commit hash)
- Linux distribution and kernel version
- Minimal reproduction steps (preferably using a temporary directory or fake `HOME`)
- Expected vs. actual behavior

Please allow reasonable time for investigation and a fix before public disclosure.

## Supported Versions

| Version | Supported |
| --- | --- |
| `2.0.x` (Rust + Tauri v2) | Yes |
| `< 2.0` (legacy Node.js/Python) | No (removed) |

## Security Architecture

- **No local HTTP server**: The desktop UI communicates with Rust via Tauri in-process IPC.
- **Strict CSP**: Only bundled frontend assets are loaded (`default-src 'self'`, `connect-src ipc: http://ipc.localhost`). External links are restricted to `https://`.
- **No root execution**: Kleenix does not run as root and never invokes `sudo` or `sh -c`.
- **No file-content reading API**: IPC commands expose metadata and cleanup actions only, never arbitrary file contents.
- **Narrow roots + blocklist**: Every cleanup feature has its own allowlisted directories (no blanket `$HOME` root). A second blocklist guard blocks OS roots, Kleenix's own data directory, `.ssh`, `.gnupg`, `.pki`, `.aws`, `.kube`, keyrings, browser/editor profiles, `.cargo/credentials*`, `.npmrc`, `.pypirc`, `.env` / `.env.*` (except `.env.example`), and Hugging Face tokens (`token`, `stored_tokens`).
- **Preview-bound deletions**: Deletes require a `previewId` generated during the preview scan. Any item whose identity (`dev`, `ino`, `is_dir`, `size`, `mtime_ns`, `uid`) changed since preview is refused.
- **Process kill guards**: Refuses PID 0, PID 1, Kleenix's own PID, and protected system processes; verifies matching process `start_time` before signaling.
- **Subprocess safety**: External tools (`nvidia-smi`, `ollama`, `git`) are called with argument lists, timeouts, non-blocking pipe draining, and a `4 MiB` output cap.
- **Telemetry server hardening** (`telemetry-server/`): refuses to start with a missing or weak `ADMIN_SECRET`, compares secrets in constant time, enforces body size limits, rate-limits `/ping` and `/admin/login` in memory, trusts forwarded IP headers only from `TRUSTED_PROXY_IPS`, escapes all HTML output, sets strict security headers (`CSP`, `nosniff`, `DENY`, `no-referrer`, `no-store`), and never stores or logs IPs or `User-Agent`.

## Known Residual Risk

- **Trash TOCTOU window**: When moving files to Trash (`DeleteMode::Trash`), Kleenix validates the target with `statat(AT_SYMLINK_NOFOLLOW)` right before calling `trash::delete(path)`. Because the `trash` crate accepts a path rather than a directory file descriptor, a brief time-of-check-to-time-of-use window remains if a concurrent local process swaps the path. Permanent cleanup (`DeleteMode::Permanent`) does **not** have this window because it unlinks relative to open directory handles (`openat` / `unlinkat`).
- **Pre-1.0 independent review**: Treat `2.0.0` as beta until deletion code has been independently reviewed and tested across clean Ubuntu/Debian VMs (see the manual VM checklist in [README.md](README.md)).

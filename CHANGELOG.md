# Changelog

All notable changes to Kleenix are documented in this file.

## [2.0.0] - 2026-12-22

Complete rewrite from Node.js/Python into native Rust + Tauri v2 with production safety hardening.

### Added
- **Native Rust + Tauri v2 desktop app** (`crates/kleenix-core` + `src-tauri`) with in-process IPC and strict Content Security Policy (no local HTTP server).
- **Defense-in-depth deletion safety**:
  - Narrow per-feature allowlisted roots (no blanket `$HOME` deletion root) plus credential/token/profile blocklist as a second guard.
  - Handle-relative permanent deletion (`openat` / `statat` / `unlinkat`) that refuses symlinks, mount-point crossings (`st_dev`), UID mismatches (for `/tmp`), and metadata changes (`dev`, `ino`, `is_dir`, `size`, `mtime_ns`, `uid`).
  - `previewId`-bound confirmations for Junk Cleaner, System Explorer Trash, Project Graveyard, and AI Model Hub — refuses replay or items changed since preview.
  - Trash-only (`trash` crate) for user files, downloaded installers, Hugging Face/PyTorch caches, and Graveyard `dist`/`build`/`.venv`/`venv`.
- **Safe process signaling**: refuses PID 0, PID 1, own process, and protected system processes; requires matching process `start_time` before sending a signal.
- **Bounded subprocess execution**: argument arrays only (never `sh -c`), timeouts with non-blocking pipe reader join (prevents hangs from grandchildren holding pipes), and `4 MiB` output cap.
- **Project Graveyard hardening**: strict project-marker verification per folder (`.git` alone is insufficient), skips global tool installs and editor extensions, and fails closed if a folder contains git-tracked files.
- **AI Model Hub hardening**: Hugging Face cleanup scoped to whole `models--*` directories under `~/.cache/huggingface/hub` (tokens explicitly blocked); Ollama listed from manifests and removed via `ollama rm` with explicit permanent-deletion warning.
- **Reliability & progress**: chunked WAL SQLite writes, single-scan retention, surfaced DB errors, cleaner live progress and cancel (reports what was already removed), and `Partial scan` labels for truncated scans.
- **Notify-only GitHub Releases update check** for `SKrishna-7/kleenix` (HTTPS, 5s timeout, 30-min cache, silent on failure).
- **Opt-in anonymous daily usage ping** (off by default, random UUID v4 created only on opt-in and deleted on opt-out, exact 4-field payload, endpoint currently empty so nothing is sent in this build).
- **Separate `telemetry-server/` crate** (`axum` + `rusqlite`) for self-hosting opt-in pings and an admin dashboard with secret enforcement, brute-force protection, trusted-proxy handling, HTML escaping, cached GitHub download counts, and 12-month automatic record pruning.
- **CI workflow** running `fmt`, `clippy`, `test`, frontend build, and `cargo audit` across all three Rust crates.
- **Documentation**: `LICENSE` (MIT), `README.md`, `PRIVACY.md`, `SECURITY.md`, and `CHANGELOG.md`.

### Removed
- Legacy Node.js backend (`server/`), Python desktop wrapper (`desktop/`), license generator (`scripts/generate-license.js`), and `SUPABASE_SETUP.md`.
- Accounts, email verification gate, Supabase integration, vault storage, sharing, billing, licensing, and webhooks.
- `logs_old` category (`.bak` / `.old` files in user folders) and `node_modules` from Junk Cleaner (handled strictly in Project Graveyard).
- `~/.cache` from System Explorer Trash roots so feature-specific rules cannot be bypassed.
- Preselection of `Trash Bin` in Junk Cleaner.

### Known Limitations
- Residual TOCTOU window in `trash::delete(path)` because the `trash` crate accepts a path rather than a directory fd (documented in `SECURITY.md` and `crates/kleenix-core/src/safety.rs`).
- GPU telemetry is richest on NVIDIA (`nvidia-smi`); AMD reads `amdgpu` sysfs + `hwmon` (no `rocm-smi` / per-process VRAM); Intel reads `i915`/`xe` frequency + optional `hwmon` (no `intel_gpu_top`). Missing metrics show `Not available`, and runtime-suspended NVIDIA GPUs are not woken.
- Opt-in usage ping endpoint (`USAGE_PING_ENDPOINT`) is intentionally empty until the telemetry server is deployed.

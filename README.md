# Kleenix 2.0.0

Native Linux (Ubuntu/Debian) storage analyzer, safe junk cleaner, stale project finder, local AI model manager, and hardware monitor — built with **Rust** and **Tauri v2** (no Electron, no local HTTP server, no accounts).

> **Note:** Kleenix `2.0.0` is an active hardening release. All automated tests run offline against temporary folders and mocks. Please review the **Manual VM Test Checklist** below before relying on it on irreplaceable machines.

## Features

- **System Storage Scanner** — Parallel disk scan with allocated-block accounting, hard-link deduplication, non-UTF-8 filename support, chunked WAL SQLite persistence, and `Partial scan` badges when a scan is truncated or interrupted.
- **Safe Junk Cleaner** — Preview-first cleanup with live progress and cancellation (reports what was already removed), running-browser warnings, and `previewId`-bound confirmation.
- **System Explorer** — Browse scanned folders and largest files, with Trash-only deletion restricted to explicit media/download folders.
- **Project Graveyard** — Finds stale rebuildable build artifacts inside projects (with rebuild commands), verifies strict project marker files, and refuses folders containing git-tracked files.
- **AI Model Hub** — Inspects Hugging Face hub repositories (`models--*`), Ollama models (from manifests), and standalone model files (`.gguf`, `.safetensors`, `.onnx`, etc.) with VRAM fit estimates.
- **Storage History ("What grew?")** — Compares scans over time from local SQLite history.
- **RAM / CPU / Disk / Network / GPU Monitor** — Live telemetry and process list with safe End Task (refuses PID 0, PID 1, self, and system processes; verifies process `start_time` before signaling).
- **Notify-Only Update Check** — Checks public GitHub Releases (`SKrishna-7/kleenix`) over HTTPS (`5s` timeout, 30-min cache, silent on failure).
- **Opt-In Anonymous Usage Ping** — Off by default; endpoint is currently empty so nothing is sent in this build. See [PRIVACY.md](PRIVACY.md).

## What Each Feature Deletes

Kleenix has **no blanket `$HOME` deletion root**. Every feature is locked to its own narrow allowed roots, and a blocklist always runs as a second guard (OS roots, Kleenix's own data dir, `.ssh`, `.gnupg`, `.pki`, `.aws`, `.kube`, keyrings, browser/editor profiles, `.cargo/credentials*`, `.npmrc`, `.pypirc`, `.env` / `.env.*` except `.env.example`, and Hugging Face `token` / `stored_tokens`).

All deletions require a `previewId` from the preview step; items whose identity (`dev`, `ino`, `is_dir`, `size`, `mtime_ns`, `uid`) changed since preview are refused. Symlinks and mount-point crossings (`st_dev`) are never followed.

| Feature | Allowed Roots | Deletion Mode | Notes / Guards |
| --- | --- | --- | --- |
| **Junk Cleaner — Trash Bin** | `~/.local/share/Trash/files` | Permanent (handle-relative) | Keeps root directory. **Never preselected.** |
| **Junk Cleaner — Thumbnails & Browser Caches** | `~/.cache/thumbnails`, `~/.cache/google-chrome`, `~/.cache/chromium`, `~/.cache/BraveSoftware`, `~/.cache/mozilla` | Permanent (handle-relative) | Keeps root dirs. Browser profiles, cookies, bookmarks, and passwords are blocked. Warns if browser is running. |
| **Junk Cleaner — Package Manager Caches** | `~/.cache/pip`, `~/.npm/_cacache`, `~/.cache/yarn`, `~/.local/share/pnpm/store`, `~/.cache/go-build`, `~/.cargo/registry/cache`, `~/.cache/uv` | Permanent (handle-relative) | Keeps root dirs. |
| **Junk Cleaner — Temp & Shader Files** | `/tmp` (>24h old), `~/.cache/mesa_shader_cache`, `~/.nv/ComputeCache` | Permanent (handle-relative) | `/tmp` strictly enforces `st_uid == current_uid`. |
| **Junk Cleaner — Python & Test Caches** | `$HOME` (depth ≤ 4): `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache` | Permanent (handle-relative) | Skips hidden top-level dirs, `.git`, `.venv`, `venv`, `dist`, `build`, `target`, `node_modules`, and global/editor dirs (`.nvm`, `.rustup`, `.cargo`, `.npm`, `.bun`, `.deno`, `.asdf`, `.pyenv`, `.conda`, `.vscode*`, `.cursor`, `.vscodium`, `.config`, `.local`, `snap`). |
| **Junk Cleaner — Installers & Archives** | `~/Downloads` | **Trash** | Direct regular files ≥ 10 MiB matching `.deb`, `.appimage`, `.iso`, `.rpm`, `.tar.gz`, `.tar.xz`, or `.zip`. Not preselected. |
| **Junk Cleaner — AI / ML Caches** | `~/.cache/huggingface/hub`, `~/.cache/torch` | **Trash** | Excludes `~/.cache/huggingface/` root so `token` and `stored_tokens` are never touched. Not preselected. |
| **System Explorer** | `~/Downloads`, `~/Videos`, `~/Music`, `~/Pictures` | **Trash only** | Deliberately excludes `~/.cache`, `~/.ollama`, `~/.npm`, `~/.cargo`, and `~/.local` so feature-specific rules cannot be bypassed. |
| **Project Graveyard** | Marker-verified project dirs only | **Trash** for `dist`, `build`, `.venv`, `venv`; **Permanent** (handle-relative) for `node_modules`, `.next`, `.nuxt`, `.turbo`, `.parcel-cache`, `target`, `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache` | `.git` alone is **never** enough (`node_modules`/`.next`/`.nuxt`/`.turbo`/`.parcel-cache` need `package.json`; `target` needs `Cargo.toml`/`pom.xml`; `dist`/`build` need `package.json`/`Cargo.toml`/`pyproject.toml`/`go.mod`; Python dirs need `pyproject.toml`/`requirements.txt`/`setup.py`/`setup.cfg`). Fails closed if `git` reports tracked files. Skips global/editor dirs. |
| **AI Model Hub — Hugging Face** | `~/.cache/huggingface/hub/models--*` | **Trash** (whole repo folder) | Never deletes individual files inside Hugging Face storage; tokens are blocked. |
| **AI Model Hub — Standalone Models** | `~/.cache/torch`, `~/.insightface`, `~/models`, `~/Models`, `~/Downloads` | **Trash** | Single model files matching supported extensions. |
| **AI Model Hub — Ollama** | Managed via `ollama` CLI | **Permanent (`ollama rm`)** | **Exception to Trash-only:** warns explicitly that `ollama rm` skips Trash and cannot be undone. |

> **Known residual race:** Permanent deletions use open directory handles (`openat` / `statat` / `unlinkat`). Trash deletions validate via `statat(AT_SYMLINK_NOFOLLOW)` right before calling `trash::delete(path)`, which accepts a path rather than a dirfd, leaving a brief TOCTOU window. See [SECURITY.md](SECURITY.md).

## GPU Support Status

| Vendor | Source | What Works | Limitations |
| --- | --- | --- | --- |
| **NVIDIA** | `/sys/class/drm/card<N>` + `nvidia-smi` (matched by normalized PCI bus ID) | Full metrics: utilization, VRAM used/total/%, memory utilization, temperature, power draw/limit, graphics clock, fan speed, driver version, and per-process GPU memory (`--query-compute-apps`). | Requires `nvidia-smi` in `PATH`. If any NVIDIA card reports `power/runtime_status` as `suspended` / `suspending`, `nvidia-smi` is **not** called so the GPU is not woken. Missing metrics show `Not available`. |
| **AMD** | `/sys/class/drm/card<N>/device` + `hwmon` (`amdgpu` sysfs) | Utilization (`gpu_busy_percent`), VRAM used/total (`mem_info_vram_*`), memory busy %, temperature (`hwmon` preferring `edge`/`junction`/`tctl`), power draw/cap (`power1_average`/`power1_input`/`power1_cap`), clock (`freq1_input` or `pp_dpm_sclk`), fan (`pwm1` / `fan1_input`), driver name. | No `rocm-smi` integration; per-process GPU memory is unavailable (`Not available`). Missing or unreadable fields show `Not available` (never `0`). |
| **Intel** | `/sys/class/drm/card<N>` (`i915` / `xe` sysfs + optional `hwmon`) | Device detection, driver name (`i915`/`xe`), and current/max GPU frequency (`gt_cur_freq_mhz`/`gt_max_freq_mhz` or `xe` `tile0/gt0/freq0/*`), plus `hwmon` temp/power if exposed. | No `intel_gpu_top` integration: utilization, VRAM, and per-process GPU memory are typically `Not available`. VRAM fit reports `VRAM unknown` when VRAM cannot be read. |
| **VMs / Other** | `/sys/class/drm/card<N>` | Detects `VMware`, `VirtIO`, `QEMU`, `Bochs/QEMU`, `VirtualBox`, `Hyper-V`, and unknown DRM cards cleanly without crashing. | All unsupported metrics show `Not available`; VRAM fit reports `VRAM unknown`. |

## Installation

### From `.deb` (Ubuntu / Debian)

Download `Kleenix_2.0.0_amd64.deb` and `SHA256SUMS` from the [v2.0.0-beta.1 GitHub Release](https://github.com/SKrishna-7/kleenix/releases/tag/v2.0.0-beta.1) (or browse [all releases](https://github.com/SKrishna-7/kleenix/releases)).

Verify the checksum first, then install:

```bash
sha256sum -c SHA256SUMS
sudo apt install ./Kleenix_2.0.0_amd64.deb
```

Launch from your application menu (`Kleenix`) or run `kleenix`.

### Troubleshooting: Blank Window / High CPU on Launch

On some **Zorin OS 18.x / Ubuntu 24.04** systems running `libwebkit2gtk-4.1-0 2.52.x`, a stale or corrupted font cache can lock `WebKitWebProcess` at ~100% CPU with a blank window. Rebuild the user font cache (safe — does not delete your fonts):

```bash
pkill -f kleenix
pkill -f '[W]ebKitWebProcess'
rm -rf ~/.cache/fontconfig
fc-cache -fv | tail -n 10
kleenix
```

### Build from Source

Prerequisites (Ubuntu/Debian):
- Rust stable (`rustfmt`, `clippy`)
- Node.js `>= 22` and npm
- System libraries: `build-essential pkg-config libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev libssl-dev patchelf`

```bash
npm ci
npx tauri build --bundles deb
```

The `.deb` package is written under `src-tauri/target/release/bundle/deb/`.

## Repository Layout

- `crates/kleenix-core/` — Core Rust library (scanner, safety policy, cleaner, graveyard, AI models, telemetry, SQLite DB, update check, opt-in ping).
- `src-tauri/` — Tauri v2 desktop wrapper and IPC commands.
- `src/` — React + Tailwind CSS v4 frontend (bundled into the desktop app).
- `telemetry-server/` — Standalone privacy-first `axum` + `rusqlite` backend for opt-in pings and admin dashboard (see [telemetry-server/README.md](telemetry-server/README.md)).

## Development & Checks

```bash
# Core library
cargo fmt --manifest-path crates/kleenix-core/Cargo.toml --check
cargo clippy --manifest-path crates/kleenix-core/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path crates/kleenix-core/Cargo.toml

# Desktop crate
cargo fmt --manifest-path src-tauri/Cargo.toml --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml

# Telemetry server
cargo fmt --manifest-path telemetry-server/Cargo.toml --check
cargo clippy --manifest-path telemetry-server/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path telemetry-server/Cargo.toml

# Frontend
npm run build
```

## Privacy & Security

- [PRIVACY.md](PRIVACY.md) — Exact network behavior, update check, opt-in ping payload, and server retention.
- [SECURITY.md](SECURITY.md) — Vulnerability reporting, safety invariants, and known residual risks.
- [CHANGELOG.md](CHANGELOG.md) — Version history.
- [LICENSE](LICENSE) — MIT License.

## Manual VM Test Checklist (Before 1.0)

Automated tests cover safety rules and logic offline using temp directories and mocks. The following **manual tests on clean VMs** (e.g. Ubuntu 22.04, Ubuntu 24.04, Debian 12) are still required:

- [ ] **Clean install** of `Kleenix_2.0.0_amd64.deb` via `apt install ./Kleenix_2.0.0_amd64.deb` (desktop entry, icon, launch without terminal errors, no unsandboxed warnings).
- [ ] **Upgrade** from an earlier `2.0.0` `.deb` verifying existing `~/.local/share/kleenix/data/kleenix.db` migrates cleanly with history preserved.
- [ ] **Uninstall** (`apt remove` and `apt purge`) confirming binaries/menu entries are removed cleanly and user data behavior matches expectations.
- [ ] **Full system scan** on a realistic home directory: progress updates, UI responsiveness, partial/truncated scan labeling, hard-link sizes matching `du`, and cancellation mid-scan.
- [ ] **Junk Cleaner live test (disposable VM)**:
  - Verify `Trash Bin`, `Installers`, and `AI Caches` are **never** preselected.
  - Verify running-browser warning appears when Chrome/Firefox is open.
  - Cancel mid-cleanup and verify partial summary reports only removed items.
  - Verify modifying a file between preview and clean causes that item to be refused.
  - Verify `~/.cache/huggingface/token` and `stored_tokens` are untouched.
- [ ] **System Explorer Trash**: confirm Trash works on `~/Downloads`, `~/Videos`, `~/Music`, `~/Pictures` and is refused on `~/.cache`, `~/.ssh`, and Documents/Projects.
- [ ] **Project Graveyard**:
  - Test marker-matched folders (`node_modules` with/without `package.json`, `target` with/without `Cargo.toml`, `.git`-only folder refused).
  - Verify `dist`, `build`, `.venv`, `venv` move to Trash while `node_modules`/`target` are permanently removed.
  - Verify a folder with git-tracked files is refused (including a file added via `git add` after preview).
  - Verify global tool directories (`~/.nvm`, `~/.cargo`, `~/.vscode`) are never listed.
- [ ] **AI Model Hub**:
  - Verify Hugging Face `models--*` folder moves to Trash as a whole folder; tokens never appear.
  - Verify Ollama model listing from manifests and permanent deletion via `ollama rm` after warning confirmation.
  - Verify standalone `.gguf`/`.safetensors` deletion moves to Trash.
- [ ] **End Task (process manager)**: confirm ending a disposable user process succeeds, protected/system PIDs are refused, and PID reuse (`start_time` mismatch) is handled gracefully.
- [ ] **Edge cases on real filesystems**: symlinks pointing outside allowed roots, separate mount point inside a scanned tree, odd/non-UTF-8 filenames, permission-denied directories, and files owned by another user in `/tmp`.
- [ ] **GPU telemetry on real hardware**: NVIDIA (`nvidia-smi`), AMD (sysfs), Intel iGPU (sysfs fallback / graceful unavailable state), and VM with no GPU.
- [ ] **Network features**: verify update check handles offline / 404 silently; verify opt-in ping toggle defaults to off, displays exact 4-field payload, sends nothing with empty endpoint, and deletes `install_id` on opt-out.
- [ ] **Telemetry server deployment test** (when ready to deploy): systemd hardening, Caddy/Nginx HTTPS with access logs disabled, verify zero IPs/User-Agents in proxy logs and SQLite DB, brute-force lockout, and `sqlite3 .backup` restore.
- [ ] **Independent code review** of `crates/kleenix-core/src/safety.rs`, `cleaner.rs`, `scanner.rs`, and `innovations.rs` by someone other than the author.

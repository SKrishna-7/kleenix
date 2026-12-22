# Kleenix 2.0.0 Security, Privacy & Data-Loss Audit Report

- **Branch:** `prod/hardening`
- **Initially audited commit:** `7097e7a`
- **Remediation status:** All requested High, Medium (except documented **M6**), and targeted Low findings fixed and verified below.
- **Date:** 2026-12-22

---

## Verdict: **READY FOR ISOLATED BETA / VM TESTING (Not Yet Ready for Public 1.0)**

All automated code, safety, privacy, dependency-vulnerability (`cargo audit`), and `.deb` packaging blockers are now **resolved**:
- **0 vulnerabilities** across all three `Cargo.lock` files after upgrading `rusqlite 0.32` → `0.41.1` (`libsqlite3-sys 0.39.1`, fixing `RUSTSEC-2026-0459` / `CVE-2026-119375`).
- Fresh `Kleenix_2.0.0_amd64.deb` (`5,114,414` bytes / `4.88 MiB`) rebuilt from hardened code with updated `SHA256SUMS`.
- Public 1.0 release still requires completing the **Unverified Items** in Section 5 (clean VM tests, real-hardware GPU tests, live `telemetry-server` check, GitHub Actions CI run, and independent human review of deletion code).

---

## 0. Finding Remediation Status

| ID | Finding | Status | Notes |
| --- | --- | --- | --- |
| **H1** | Stale `.deb` package | **FIXED** | Rebuilt `Kleenix_2.0.0_amd64.deb` (`5,114,414` bytes), SHA-256 `3da2774b430cf403963019ee5e6eea6fad93a93768781ae60f474dd6ad0e285f` (`sha256sum -c` OK), clean contents verified. |
| **H2** | `cargo audit` not executed | **FIXED** | Installed `cargo-audit v0.23.0`; caught `RUSTSEC-2026-0459` (`libsqlite3-sys 0.30.1`); upgraded `rusqlite` `0.32` → `0.41.1` (`libsqlite3-sys 0.39.1`) in all 3 crates after approval. Re-audit: **0 vulnerabilities** (unmaintained warnings only, no fix available: `chrono 0.4.46` in all 3, `zbus_names`/`zvariant`/`zvariant_derive` in `src-tauri`). |
| **M1** | `remove_dir_contents_at` skipped blocklist/`require_uid` on nested entries | **FIXED** | `safety.rs` applies `check_not_blocked` and `require_uid` to every nested entry, skips and returns `skipped_paths`, keeps non-empty parent dirs; `cleaner.rs` & `innovations.rs` log and report `skippedPaths`. Test: `skips_and_reports_nested_blocked_and_foreign_uid_entries`. |
| **M2** | Stale `docs/index.html` (`v1.0.0`, Node.js, email login) | **FIXED** | Updated `docs/index.html` for `2.0.0` Rust + Tauri v2 (~5 MB `.deb`, MIT, no accounts/login, honest GPU & privacy copy, `PRIVACY.md`/`SECURITY.md` links). |
| **M3** | `updates.rs` allowed redirects off HTTPS/GitHub | **FIXED** | Added `is_allowed_github_https_url` + custom `reqwest::redirect::Policy` blocking any redirect leaving `https://` or GitHub hosts. Test: `blocks_redirects_leaving_https_or_github`. |
| **M4** | `clean_graveyard` missed delete-time marker/skip re-check & nested `.git` | **FIXED** | Re-checks `required_markers_for` and `validate_scoped_artifact` in the delete loop and adds bounded `has_nested_git` refusal inside `check_git_tracked_files`. Test: `graveyard_refuses_removed_marker_and_nested_git`. |
| **M5** | `safe_delete_under` did not verify `st_ino` on opened root | **FIXED** | Added `verify_opened_root` checking `st_dev`, `st_ino`, and `is_dir_mode` immediately after opening `allowed_root` in both branches. Test: `verify_opened_root_rejects_swapped_inode`. |
| **M6** | Residual TOCTOU race in `trash::delete(path)` | **OPEN (Documented Limitation)** | Kept as documented in `SECURITY.md` and `safety.rs` (no custom Trash implementation per project rules). |
| **L1** | GPU compute `End` button passed `startTime: null` | **FIXED** | Extracted `parse_nvidia_compute_apps` populating `startTime: read_process_start_time(pid)` and disabled `End` button when `startTime == null`. Test: `nvidia_compute_apps_populates_start_time`. |
| **L2** | Overly broad `"opener:default"` Tauri capability | **FIXED** | Removed `"opener:default"` from `src-tauri/capabilities/default.json` (Rust `open_external_url` command handles guarded HTTPS links). |
| **L3** | Orphaned `~/.local/share/Trash/info/*.trashinfo` files | **OPEN** | Low severity; leftover metadata only, no data loss. |
| **L4** | Local DB/log files created with default umask | **FIXED** | Set `0o700` on data/logs dirs and `0o600` on `kleenix.db`, `-wal`/`-shm`, `kleenix-panic.log`, and `telemetry.db`. Tests: `db_file_permissions_are_owner_only` + `telemetry.db` mode check in `ping_validation_body_cap_and_no_ip_or_ua_stored`. |
| **L5** | Weak padded/repeated `ADMIN_SECRET` accepted | **FIXED** | Hardened `validate_admin_secret` (expanded weak words, rejects padded weak words and simple repeated patterns, requires ≥8 distinct chars). Extended test: `rejects_missing_short_weak_and_low_variety_admin_secrets`. |
| **L6** | Unbounded GitHub API response in `telemetry-server` | **OPEN** | Low severity; fetches public `api.github.com` only with 5s timeout. |
| **L7** | No explicit `Origin` check on `telemetry-server` login/logout | **OPEN** | Low severity; `SameSite=Strict` cookie already mitigates CSRF on modern browsers. |
| **L8** | `cleaner.rs` `self.cancelled` left `true` after early `PreviewRequired` | **OPEN** | Low severity minor UX quirk. |
| **L9** | `alert_rule_create` lacks enum validation | **OPEN** | Low severity; local UI input only. |
| **L10** | Extra `BLOCKED_BASENAMES` (`id_dsa`, `credentials.json`) | **OPEN** | Low severity defense-in-depth suggestion. |
| **L11** | `nvidia-smi` may run when `runtime_status` is unreadable | **OPEN** | Low severity; verify on real hybrid laptop hardware. |
| **L12** | Doc drift in `CHANGELOG.md` and `README.md` | **FIXED** | Updated `CHANGELOG.md` GPU limitation line, `README.md` `dev_caches` root (`$HOME`, depth ≤ 4), and `README.md` `installers` extensions (`.deb`, `.appimage`, `.iso`, `.rpm`, `.tar.gz`, `.tar.xz`, `.zip` ≥ 10 MiB). |
| **L13** | Duplicate IDs in `cleaner.rs` `item_ids` | **OPEN** | Low severity; second attempt fails harmlessly with `ENOENT`. |
| **L14** | Unbounded in-memory preview maps | **OPEN** | Low severity; tiny local memory footprint. |

---

## 1. Automated Checks Executed (Post-Remediation)

| Check | Target | Result |
| --- | --- | --- |
| `cargo fmt --check` | `crates/kleenix-core` | PASS |
| `cargo clippy --all-targets -- -D warnings` | `crates/kleenix-core` | PASS |
| `cargo test` | `crates/kleenix-core` | PASS (**53/53**, 0 failed) |
| `cargo audit` | `crates/kleenix-core/Cargo.lock` | PASS (**0 vulnerabilities**, 1 unmaintained warning: `chrono 0.4.46`) |
| `cargo fmt --check` | `src-tauri` | PASS |
| `cargo clippy --all-targets -- -D warnings` | `src-tauri` | PASS |
| `cargo test` | `src-tauri` | PASS (**1/1**, 0 failed) |
| `cargo audit` | `src-tauri/Cargo.lock` | PASS (**0 vulnerabilities**, 4 unmaintained warnings: `chrono`, `zbus_names`, `zvariant`, `zvariant_derive`) |
| `cargo fmt --check` | `telemetry-server` | PASS |
| `cargo clippy --all-targets -- -D warnings` | `telemetry-server` | PASS |
| `cargo test` | `telemetry-server` | PASS (**9/9**, 0 failed) |
| `cargo audit` | `telemetry-server/Cargo.lock` | PASS (**0 vulnerabilities**, 1 unmaintained warning: `chrono 0.4.46`) |
| `npm run build` | Frontend (`vite build`) | PASS (`3.65s`) |
| Rebuilt `.deb` + `SHA256SUMS` | `Kleenix_2.0.0_amd64.deb` (`5,114,414` bytes) | PASS (`3da2774b...0e285f`, zero `.env`/keys/DBs/server files) |
| Non-test `unwrap()`/`expect()` scan | All 3 Rust crates | PASS (only 2 static `Regex::new(...).expect("valid regex")` in `telemetry-server/src/security.rs:37,41`) |
| Frontend XSS sink scan | `src/` | PASS (no `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `eval`, `new Function`) |
| Tracked secrets scan | `git ls-files` | PASS (no `.env`, keys, DBs, `data/`, `server/`, or legacy Supabase files tracked) |

---

## 2. Findings

### High

#### H1. Release `.deb` package is stale relative to `HEAD`
- **Location:** `src-tauri/target/release/bundle/deb/Kleenix_2.0.0_amd64.deb` (built `2026-12-22 16:08:21 +0530`, commit `59803f0`) vs `HEAD` `7097e7a` (`2026-12-22 19:31:38 +0530`).
- **Risk:** Shipping this `.deb` omits the entire multi-vendor GPU overhaul, `runtime_status` suspend guard (could wake suspended hybrid NVIDIA GPUs), `"Not available"` metric fixes, and `VRAM unknown` fit logic.
- **Fix:** Rebuild with `npx tauri build --bundles deb`, regenerate `SHA256SUMS`, and re-inspect package contents before publishing.

#### H2. Dependency advisory scan (`cargo audit`) not executed
- **Location:** `crates/kleenix-core/Cargo.lock`, `src-tauri/Cargo.lock`, `telemetry-server/Cargo.lock` (`.github/workflows/ci.yml` configures `cargo audit`, but it has not run yet).
- **Risk:** Transitive vulnerabilities (e.g. TLS, HTTP, SQLite, XML/media, or Tauri deps) are unverified.
- **Fix:** Push branch to run GitHub Actions CI or run `cargo audit -f <lockfile>` for all three lockfiles locally after installing `cargo-audit`, and resolve any advisories before release.

---

### Medium

#### M1. `remove_dir_contents_at` does not enforce blocklist or `require_uid` on nested entries
- **Location:** `crates/kleenix-core/src/safety.rs:524-532`, `721-771`
- **Risk:** For `DeleteMode::Permanent`, `safe_delete_under` checks `check_not_blocked` and `require_uid` on the top-level target (and `DeleteMode::Trash` checks direct children at `safety.rs:486-501`), but `remove_dir_contents_at` unlinks nested files/dirs checking only `st_dev == root_dev` and symlinks. A nested `.env`, credential file, or foreign-owned file inside a `/tmp` directory or permanently cleared artifact folder (`node_modules`, `target`, browser cache) would be deleted.
- **Fix:** Pass `self: &SafetyPolicy` and `require_uid: Option<u32>` into `remove_dir_contents_at`, calling `self.check_not_blocked(&child_path)` and checking `st.st_uid == uid` on every child before unlinking (skipping blocked/foreign entries and returning a partial error or refusal).

#### M2. `docs/index.html` advertises obsolete `v1.0.0`, Node.js bundle, and email login
- **Location:** `docs/index.html:723, 737, 739, 754, 996, 1019-1020, 1078, 1082, 1104, 1108, 1113, 1178`
- **Risk:** If GitHub Pages serves `docs/`, users see download links for `kleenix_1.0.0_amd64.deb` (46.8 MB Node.js build) and a statement claiming *"First launch uses a simple passwordless email verification code"*, directly contradicting `2.0.0` (`README.md`, `PRIVACY.md`).
- **Fix:** Update `docs/index.html` for Rust `2.0.0` (no accounts, no email login, native `.deb` ~4.8 MiB) or remove/archive it until ready to publish `2.0.0`.

#### M3. `updates.rs` does not disable HTTP redirects or prevent HTTPS downgrade
- **Location:** `crates/kleenix-core/src/updates.rs:70-73`
- **Risk:** `PRIVACY.md` and `updates.rs` describe the update check as HTTPS-only, yet `reqwest::Client::builder()` uses the default redirect policy (follows redirects up to 10 hops, including HTTPS→HTTP if a server/MITM ever redirected). Compare `ping.rs`, which explicitly sets `.redirect(Policy::none())`.
- **Fix:** Set `.redirect(reqwest::redirect::Policy::none())` (or a custom policy requiring `attempt.url().scheme() == "https"` on every hop) in `UpdateChecker::with_endpoint`.

#### M4. `clean_graveyard` does not re-check project markers or global/editor skip dirs at final delete time; nested `.git` repos inside artifacts are not detected
- **Location:** `crates/kleenix-core/src/innovations.rs:1225-1232` and `1710-1743`
- **Risk:**
  1. `clean_graveyard` validates `required_markers_for` and `validate_scoped_artifact` (which checks `GLOBAL_OR_EDITOR_SKIP_DIRS`) during `dry_run` (`innovations.rs:1130-1144`), but skips re-checking them at final delete time (it does re-check `git ls-files` and `FileIdentity`).
  2. `check_git_tracked_files` runs `git -C <project_dir> ls-files -- <artifact_name>`, which does not detect an **unregistered nested git repository** inside `build/`, `dist/`, or `target/` (i.e. `<artifact>/.git` exists).
- **Fix:** Re-check `required_markers_for` and `validate_scoped_artifact` inside the delete loop before calling `safe_delete_under`, and refuse deletion if `<artifact>/.git` exists (or contains nested `.git` entries).

#### M5. `safe_delete_under` does not verify `st_ino` on `allowed_root` after opening it
- **Location:** `crates/kleenix-core/src/safety.rs:449-466` and `551-553`
- **Risk:** `std::fs::symlink_metadata(allowed_root)` checks only the final segment of `allowed_root` (not intermediate symlinks like a symlinked `~/.cache`). In the `path == allowed_root` branch, `fstat` verifies `st_dev` but not `st_ino`. In the `path != allowed_root` branch, `open_dir_nofollow(None, allowed_root)` is not `fstat`-verified against `root_meta` (`st_dev`, `st_ino`).
- **Fix:** Verify both `st_dev == root_dev && st_ino == root_meta.ino()` immediately after opening `allowed_root` in both branches (or walk from `/` with `O_NOFOLLOW` if intermediate symlinks should be rejected; otherwise document that symlinked parent dirs like `~/.cache` are followed up to `allowed_root`).

#### M6. Known residual TOCTOU race in `trash::delete(path)`
- **Location:** `crates/kleenix-core/src/safety.rs:508, 600` (documented in `SECURITY.md`)
- **Risk:** The `trash` crate accepts a path rather than a dirfd, leaving a brief window between `statat(AT_SYMLINK_NOFOLLOW)` and `trash::delete(path)` where a concurrent local process could swap the target path.
- **Fix:** Accepted and documented per project instructions (do not replace with a custom Trash implementation without explicit approval). Re-evaluate if `trash` adds a dirfd API or with independent reviewer sign-off.

---

### Low

#### L1. Clicking "End" on GPU compute processes in `TelemetryPage` passes `startTime: null`
- **Location:** `src/pages/TelemetryPage.jsx:43, 238-245` and `src-tauri/src/lib.rs:84-91`
- **Risk:** Functional bug (fails closed, no unsafe kill). `kill_user_process` requires non-null `start_time: u64`, so ending a GPU compute process from the GPU card fails Tauri deserialization because GPU process entries from `nvidia-smi` do not include `startTime`.
- **Fix:** Populate `startTime: read_process_start_time(pid)` in `query_nvidia_smi` (`crates/kleenix-core/src/telemetry.rs`), or disable/hide the "End" button when `p.startTime == null`.

#### L2. Overly broad `"opener:default"` Tauri capability
- **Location:** `src-tauri/capabilities/default.json`
- **Risk:** The frontend never calls `@tauri-apps/plugin-opener` directly; it invokes the guarded Rust command `open_external_url` (`src-tauri/src/lib.rs:620-625`, `src/lib/api.js:166`). Granting `opener:default` expands the WebView attack surface unnecessarily if an XSS ever occurred.
- **Fix:** Restrict `src-tauri/capabilities/default.json` to `core:default` and `notification:default` (or scope opener strictly to `open_url` if required by `app.opener().open_url()`). Test in a running build after narrowing.

#### L3. `cleaner.rs` Trash emptying leaves orphaned `~/.local/share/Trash/info/*.trashinfo` files
- **Location:** `crates/kleenix-core/src/cleaner.rs:299-311`
- **Risk:** Emptying `Trash Bin` removes files inside `~/.local/share/Trash/files` without removing matching `.trashinfo` files (minor leftover metadata, no data loss).
- **Fix:** Optionally clean matching `.trashinfo` entries in `~/.local/share/Trash/info/` via a validated root after deleting each Trash file (or mention this in docs).

#### L4. Local data/log/DB files use process default umask (`0755`/`0644`)
- **Location:** `crates/kleenix-core/src/config.rs:31-32, 47-48`, `src-tauri/src/lib.rs:646-650`, `telemetry-server/src/db.rs:37-56`
- **Risk:** On multi-user Linux systems with umask `0022`, `~/.local/share/kleenix/logs/kleenix-panic.log`, `kleenix.log`, `kleenix.db`, and `telemetry.db` may be world-readable (exposing file path metadata from deletion logs or `install_hash` rows).
- **Fix:** Set directory permissions to `0o700` and DB/log file permissions to `0o600` (using `OpenOptionsExt::mode(0o600)` / `set_permissions`).

#### L5. `validate_admin_secret` rejects only exact matches of weak words
- **Location:** `telemetry-server/src/config.rs:62-87`
- **Risk:** A repeated/padded secret like `passwordpasswordpassword12` (26 chars, 9 distinct chars) passes validation.
- **Fix:** Check for low entropy / repeated substrings or enforce minimum character-class variety (e.g. reject secrets matching simple repeated patterns).

#### L6. `telemetry-server` GitHub API response has no explicit body-size cap
- **Location:** `telemetry-server/src/github.rs:129`
- **Risk:** `resp.json().await` buffers the entire response body in RAM (mitigated because it only fetches `api.github.com/repos/<repo>/releases?per_page=20` with a 5s timeout).
- **Fix:** Enforce a bounded byte read (e.g. 2 MiB) before JSON parsing.

#### L7. `telemetry-server` login/logout lack an explicit `Origin` check (defense-in-depth)
- **Location:** `telemetry-server/src/lib.rs:191-249`
- **Risk:** `SameSite=Strict` cookies protect modern browsers from CSRF, but adding an `Origin`/`Sec-Fetch-Site` check on `POST /admin/login` and `POST /admin/logout` adds defense-in-depth against older browsers and login-CSRF.
- **Fix:** Verify `Origin` matches `Host` (when present) and `Sec-Fetch-Site` is `same-origin` or `none`.

#### L8. `cleaner.rs` `self.cancelled` can remain `true` after early `Err(PreviewRequired)`
- **Location:** `crates/kleenix-core/src/cleaner.rs:787-796, 891`
- **Risk:** Minor UX bug: if a user clicks Cancel before an invalid `clean()` call that fails with `PreviewRequired`, `cancelled` is not reset to `false` until a subsequent clean loop completes.
- **Fix:** Expose an explicit reset when starting a new dry-run preview (not at the top of `clean()` so cancel-before-clean stays tested and working).

#### L9. `alert_rule_create` does not validate `metric` / `operator` / `severity`
- **Location:** `src-tauri/src/lib.rs:467-489`
- **Risk:** Unknown `operator` values silently fall back to `>` during evaluation (`telemetry.rs:479`). Low risk since only local UI calls this.
- **Fix:** Validate `metric`, `operator` (`>` or `<`), `severity`, and finite `threshold` against allowlists.

#### L10. `blocked_basenames` defense-in-depth additions
- **Location:** `crates/kleenix-core/src/safety.rs:50-69`
- **Risk:** Blocks `.ssh`, `.gnupg`, `.env`, `.env.*` (except `.env.example`), `id_rsa`, `id_ed25519`, `id_ecdsa`, `authorized_keys`, etc., but does not block `id_dsa`, `*.pem`, `*.key`, or `credentials.json` by basename if placed inside an allowed root like `~/Downloads`.
- **Fix:** Consider adding `id_dsa` and `credentials.json` to `BLOCKED_BASENAMES` (avoid blocking `.key`/`.pem` globally if unneeded, or warn on Downloads).

#### L11. `telemetry.rs`: polling `nvidia-smi` when `power/runtime_status` is unreadable
- **Location:** `crates/kleenix-core/src/telemetry.rs:1135-1143, 1415`
- **Risk:** If an NVIDIA card's `power/runtime_status` file exists but is unreadable, `suspended` defaults to `false` and `nvidia-smi` may be called every 3s, potentially keeping a hybrid GPU awake.
- **Fix:** Consider skipping `nvidia-smi` when `runtime_status` is `None` on a hybrid system unless explicitly refreshed, or verify on real hybrid hardware.

#### L12. Minor documentation drift (`CHANGELOG.md` and `README.md`)
- **Locations:**
  - `CHANGELOG.md:36` still states AMD and Intel lack temps/power/clocks/fan (outdated after `7097e7a`).
  - `README.md:32` says *"`.deb`, `.AppImage`, `.iso`, and large archives only"* — actual code (`cleaner.rs:513-520`) matches `.deb`, `.appimage`, `.iso`, `.rpm`, `.tar.gz`, `.tar.xz`, and `.zip` (`>= 10 MiB`).
  - `README.md:30` (`dev_caches`) omits the search root (`$HOME`, `max_depth(4)`).
- **Fix:** Update those three lines to match the code exactly.

#### L13. `cleaner.rs` allows duplicate IDs in `item_ids` during `clean()`
- **Location:** `crates/kleenix-core/src/cleaner.rs:811-824`
- **Risk:** `approved.get(id)` does not remove the item from `approved`, so passing `[id, id]` tries to delete the same item twice (second attempt fails harmlessly with ENOENT and logs an error).
- **Fix:** Use `approved.remove(id)` (or deduplicate `item_ids` preserving order).

#### L14. Unbounded preview maps in memory
- **Location:** `crates/kleenix-core/src/cleaner.rs:770-773`, `scanner.rs:768-770`, `innovations.rs:719-721, 1172-1174`
- **Risk:** Repeated dry runs without confirming grow in-memory preview maps until app exit (tiny local memory impact).
- **Fix:** Cap map size (e.g. keep latest 16 previews) or expire entries older than 30 minutes.

---

### Info

- `is_valid_ollama_ref` (`crates/kleenix-core/src/innovations.rs:1746-1754`) recompiles `Regex::new(...)` on every call; switch to `OnceLock<Regex>`.
- `boost_run` (`src-tauri/src/lib.rs:113-138`) accepts UI-supplied `{pid, startTime}` targets without a `previewId` (still protected by `signal_process_safe`: refuses PID `<= 1`, self, parent, protected names, other users, and mismatched `start_time`).
- `system_browse` (`crates/kleenix-core/src/scanner.rs:1184-1265`) lists filenames/sizes/perms anywhere outside `/proc`, `/sys`, `/dev` (including `~/.ssh` metadata — never file contents).
- `telemetry-server` `.deb` packaging: `Kleenix_2.0.0_amd64.deb` control file omits optional `Homepage` and `License` metadata fields.
- `desktop/__pycache__/` and `dist-linux/kleenix_1.0.0_amd64.deb` still exist locally as untracked/ignored leftovers (safe to ignore, do not commit/ship).

---

## 3. Documentation & Privacy Claim Verification

| Document / Claim | Matches Code? | Notes |
| --- | --- | --- |
| `PRIVACY.md` — Update check sends GET to `SKrishna-7/kleenix/releases/latest` with no user ID/paths, 5s timeout, 30-min cache | **Partial** | Matches `updates.rs`, except `updates.rs` does not disable redirects (see **M3**). |
| `PRIVACY.md` — Opt-in ping off by default, UUID v4 created on opt-in & deleted on opt-out, exact 4 fields, empty endpoint sends nothing, `Policy::none()`, 5s timeout | **YES** | Verified in `ping.rs:123-230` and `config.rs:8`. |
| `PRIVACY.md` — Server stores only `install_hash` (SHA-256), `app_version`, `distro`, `arch`, `first_seen`, `last_seen`; no IP/UA stored or logged; 12-month auto-delete | **YES** | Verified in `telemetry-server/src/db.rs`, `lib.rs`, `main.rs`, and offline tests. |
| `SECURITY.md` — No local HTTP server, strict CSP, no root, no `sh -c`, no file-content IPC, `previewId`-bound deletes, Trash TOCTOU documented | **Partial** | Core claims verified; `remove_dir_contents_at` skips blocklist/`require_uid` on nested entries (**M1**), and `opener:default` is broader than needed (**L2**). |
| `README.md` — Narrow deletion roots & rules | **Partial** | Accurate except `installers` omits `.rpm`/`.tar.gz`/`.tar.xz`/`.zip` and `dev_caches` omits `$HOME` depth ≤4 (**L12**). |
| `README.md` — GPU Support Status table | **YES** | Matches `telemetry.rs` and `innovations.rs` as of `7097e7a`. |
| `CHANGELOG.md` — `2.0.0` notes | **Partial** | Line 36 GPU limitation note is stale after `7097e7a` (**L12**). |
| `docs/index.html` — Landing page | **NO** | Still says `v1.0.0`, 46.8 MB Node.js build, and passwordless email login (**M2**). |
| `LICENSE` — MIT | **YES** | Present and matches approved license choice. |

---

## 4. `.deb` Package Contents Audit

- **Path:** `src-tauri/target/release/bundle/deb/Kleenix_2.0.0_amd64.deb` (`5,054,768` bytes — **stale, pre-`7097e7a`**)
- **Checksum:** `239c465287288386f236ec43d3af47eaa50f1c85b8e030008ae37e39ad58cdad` (`sha256sum -c SHA256SUMS` → `OK`)
- **Depends:** `libwebkit2gtk-4.1-0, libgtk-3-0`
- **Contents (`dpkg-deb -c`):**
  - `usr/bin/kleenix` (`10,672,472` bytes)
  - `usr/lib/Kleenix/gstreamer-1.0/libgsttauriasset.so` (`194,696` bytes)
  - `usr/share/applications/Kleenix.desktop` (`206` bytes)
  - `usr/share/icons/hicolor/{32x32,128x128,256x256@2,512x512}/apps/kleenix.png`
- **Secrets / server / DB check:** **PASS** — zero `.env`, keys, `.pem`, `.db`, `sqlite`, `telemetry-server/`, `server/`, or `data/` files inside the package.

---

## 5. Unverified Items

1. **`cargo audit`** on all three `Cargo.lock` files (`cargo-audit` not installed locally).
2. **GitHub Actions CI run** (branch `prod/hardening` has not been pushed).
3. **Fresh `.deb` build, install, upgrade, and uninstall** on clean Ubuntu 22.04, Ubuntu 24.04, and Debian 12 VMs.
4. **Live deletion & safety tests** on disposable VMs (Trash/Permanent modes, running-browser warning, cancel mid-clean, modified-file refusal, Hugging Face token exclusion, Ollama manifest + `ollama rm`, Project Graveyard markers & git guard, escaping symlinks, nested mount points, non-UTF-8/odd names, permission denied, foreign `/tmp` files).
5. **Real-hardware GPU testing:** hybrid laptop runtime-suspend (`power/runtime_status` staying `suspended`), PCI bus ID matching & `gpu_bus_id` in `--query-compute-apps`, multi-GPU NVIDIA, AMD `amdgpu` + `hwmon` + `pp_dpm_sclk`, Intel `i915` / `xe` freq paths, VMs (QEMU/VirtIO/VMware/VirtualBox/Hyper-V), and headless no-GPU systems.
6. **Live `telemetry-server` deployment:** `systemd` hardening, Caddy/Nginx HTTPS with discarded access logs (verifying zero IPs/`User-Agent` in proxy logs and DB), brute-force lockout behind real proxy, and `sqlite3 .backup` + restore.
7. **Live network behavior:** GitHub Releases update check (`404`, newer version, offline), opt-in ping end-to-end once `USAGE_PING_ENDPOINT` is configured.
8. **Independent human review** of deletion code (`safety.rs`, `cleaner.rs`, `scanner.rs`, `innovations.rs`) by someone other than the author.

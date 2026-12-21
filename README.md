# Kleenix — Native Linux Storage Analyzer, Cleaner & Hardware Monitor

**Kleenix** is a free, standalone **native Linux desktop application** (GTK3 + WebKit2GTK 4.1 wrapping a local Node.js 22 / Express 5 / SQLite WAL engine + React 19 UI) for scanning storage, safely cleaning junk files, monitoring live RAM/GPU/CPU telemetry, and managing AI models and developer project bloat.

---

## Features

- **Overview & PC Health Score (0–100):** Live RAM, GPU, Disk, CPU cards, NVMe temperature, streaming charts, mounted Linux drives, and top memory apps.
- **All System Files & Storage Time Machine:** Full-system Linux disk scanner, storage analyzer, live filesystem browser, global search, SHA-256 duplicate finder, and historical disk usage snapshots.
- **Safe Junk Cleaner:** 10-category cleanable junk finder with built-in OS/protected-path safeguards.
- **AI Model Hub + Live GPU VRAM Fit Checker:** Checks model VRAM requirements against your detected GPU in real time.
- **Project Graveyard Cleaner:** Finds rebuildable dev artifacts (`node_modules`, build caches, etc.) while keeping source code and `.git`.
- **RAM / GPU / CPU Monitor:** Live SSE telemetry (`nvidia-smi` + `/proc` + `df`/`lsblk`), **End Task** (`SIGTERM`/`SIGKILL` with OS & self-PID protection), and one-click **RAM/VRAM Boost Mode**.
- **Global Command Palette (`Ctrl+K`):** Fast keyboard navigation and quick search across the app.
- **Passwordless Email Verification:** Optional 6-digit email OTP gate powered by Supabase Auth (zero passwords).
- **Update Notifications:** Native desktop notifications (`libnotify`), dismissible in-app **Update Available** banner, and manual check in **Settings → Software Updates** backed by Supabase `public.app_updates`.

---

## Install (Ubuntu / Debian)

Download `kleenix_1.0.0_amd64.deb` from **Releases** and install:

```bash
sudo apt install ./kleenix_1.0.0_amd64.deb
kleenix
```

*(Node.js 22 is bundled inside the `.deb` — no extra Node install required.)*

---

## Development Setup

### Prerequisites
- Linux (Ubuntu/Debian)
- Node.js 22+
- Python 3 with `python3-gi`, `gir1.2-gtk-3.0`, `gir1.2-webkit2-4.1` (plus optional `gir1.2-notify-0.7` for desktop notifications)

### Run from source
```bash
cp .env.example .env
# Fill in SUPABASE_URL and SUPABASE_ANON_KEY (publishable key) in .env
npm install
npm run build
python3 desktop/vaultos_app.py
```

See [SUPABASE_SETUP.md](./SUPABASE_SETUP.md) for configuring passwordless email OTP, strict `kleenix_users` RLS, and `public.app_updates` notifications.

---

## Build the `.deb` Installer

```bash
npm run build
bash desktop/build-deb.sh
```

Output is written to `dist-linux/kleenix_1.0.0_amd64.deb` (pre-baking only `SUPABASE_URL` and `SUPABASE_ANON_KEY` from `.env`, never local `data/` or databases).

---

## Security Notes

- Never commit `.env`, `data/`, `.master.key`, or any Supabase `service_role` / `sb_secret_` key.
- Only publishable (`sb_publishable_*`) / anon keys belong in client builds, protected by strict Supabase Row Level Security (RLS).

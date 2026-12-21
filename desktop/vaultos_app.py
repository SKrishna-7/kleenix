#!/usr/bin/env python3
"""
Kleenix — Native Linux Desktop Application (GTK3 + WebKit2GTK 4.1)
Embeds the Kleenix Node.js storage & hardware telemetry engine inside a fast,
native Linux window with native file downloads, desktop notifications, and
zero Electron bloat.
"""
import glob
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("WebKit2", "4.1")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, GdkPixbuf, GLib, Gtk, WebKit2

try:
    gi.require_version("Notify", "0.7")
    from gi.repository import Notify
    HAS_NOTIFY = True
except Exception:
    HAS_NOTIFY = False

APP_NAME = "Kleenix"
DEFAULT_PORT = 4000
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
APP_ROOT = os.path.abspath(os.path.join(SCRIPT_DIR, ".."))
ICON_PATH = os.path.join(SCRIPT_DIR, "vaultos.svg")
DATA_DIR = os.environ.get(
    "VAULTOS_DATA_DIR",
    os.path.join(APP_ROOT, "data") if os.access(APP_ROOT, os.W_OK) else os.path.expanduser("~/.local/share/vaultos"),
)
LOG_DIR = os.path.expanduser("~/.local/share/vaultos")
os.makedirs(LOG_DIR, exist_ok=True)
os.makedirs(DATA_DIR, exist_ok=True)

SPLASH_HTML = """<!doctype html>
<html>
<head>
<meta charset="utf-8"/>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    height: 100vh; display: flex; align-items: center; justify-content: center;
    background: #0f172a; color: #f8fafc;
    font-family: Inter, system-ui, -apple-system, sans-serif;
  }
  .wrap { text-align: center; }
  .logo {
    width: 68px; height: 68px; border-radius: 18px; margin: 0 auto 20px;
    background: linear-gradient(135deg, #4f46e5, #0ea5e9);
    display: flex; align-items: center; justify-content: center;
    box-shadow: 0 18px 40px -10px rgba(79,70,229,0.55);
  }
  h1 { font-size: 24px; font-weight: 700; letter-spacing: -0.02em; }
  p { font-size: 13px; color: #94a3b8; margin-top: 8px; }
  .bar {
    width: 190px; height: 4px; background: #1e293b; border-radius: 99px;
    overflow: hidden; margin: 22px auto 0;
  }
  .bar > div {
    width: 45%; height: 100%; border-radius: 99px;
    background: linear-gradient(90deg, #4f46e5, #0ea5e9);
    animation: slide 1.1s ease-in-out infinite;
  }
  @keyframes slide {
    0% { transform: translateX(-100%); }
    100% { transform: translateX(320%); }
  }
</style>
</head>
<body>
  <div class="wrap">
    <div class="logo">
      <svg viewBox="0 0 24 24" width="34" height="34" fill="none" stroke="white" stroke-width="2">
        <path d="M4 7.5L12 3l8 4.5v9L12 21l-8-4.5v-9z"/>
        <path d="M4 7.5L12 12l8-4.5M12 12v9"/>
      </svg>
    </div>
    <h1>Kleenix</h1>
    <p>Starting encrypted Linux storage &amp; GPU telemetry engine...</p>
    <div class="bar"><div></div></div>
  </div>
</body>
</html>
"""


def find_node_binary():
    # 0. Bundled standalone runtime inside packaged app
    bundled = os.path.join(APP_ROOT, "runtime", "node")
    if os.path.isfile(bundled) and os.access(bundled, os.X_OK):
        return bundled
    # 1. PATH
    found = shutil.which("node")
    if found:
        return found
    # 2. Common system paths
    for candidate in ("/usr/bin/node", "/usr/local/bin/node"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    # 3. nvm installs (highest version first)
    nvm_candidates = sorted(
        glob.glob(os.path.expanduser("~/.nvm/versions/node/*/bin/node")),
        reverse=True,
    )
    for c in nvm_candidates:
        if os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


def is_server_healthy(url):
    try:
        with urllib.request.urlopen(f"{url}/api/health", timeout=1.0) as resp:
            return resp.status == 200
    except Exception:
        return False


def pick_free_port(preferred=DEFAULT_PORT):
    if preferred and preferred > 0:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", preferred)) != 0:
                return preferred
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def notify(title, body):
    if HAS_NOTIFY:
        try:
            n = Notify.Notification.new(title, body, ICON_PATH if os.path.exists(ICON_PATH) else "drive-harddisk")
            n.show()
        except Exception:
            pass


class KleenixWindow(Gtk.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="Kleenix — Linux Storage & Telemetry")
        self.set_default_size(1360, 860)
        self.set_position(Gtk.WindowPosition.CENTER)
        self.set_role("Kleenix")
        self.is_fullscreen = False
        self.backend_proc = None
        self.owned_backend = False
        self.app_url = f"http://127.0.0.1:{DEFAULT_PORT}"

        if os.path.exists(ICON_PATH):
            try:
                pix = GdkPixbuf.Pixbuf.new_from_file_at_scale(ICON_PATH, 128, 128, True)
                self.set_icon(pix)
                Gtk.Window.set_default_icon(pix)
            except Exception:
                pass

        # Persistent WebKit data store (cookies, theme, session!)
        wk_data_dir = os.path.join(LOG_DIR, "webkit-data")
        wk_cache_dir = os.path.join(LOG_DIR, "webkit-cache")
        os.makedirs(wk_data_dir, exist_ok=True)
        os.makedirs(wk_cache_dir, exist_ok=True)
        data_mgr = WebKit2.WebsiteDataManager(
            base_data_directory=wk_data_dir,
            base_cache_directory=wk_cache_dir,
        )
        ctx = WebKit2.WebContext.new_with_website_data_manager(data_mgr)
        ctx.connect("download-started", self.on_download_started)

        self.webview = WebKit2.WebView.new_with_context(ctx)
        settings = self.webview.get_settings()
        settings.set_enable_developer_extras(True)
        settings.set_enable_webgl(False)
        settings.set_hardware_acceleration_policy(WebKit2.HardwareAccelerationPolicy.ON_DEMAND)
        settings.set_enable_smooth_scrolling(True)
        settings.set_javascript_can_access_clipboard(True)

        self.webview.connect("decide-policy", self.on_decide_policy)
        self.webview.load_html(SPLASH_HTML, "about:blank")

        # Native Header Bar (sleek Linux GNOME/Ubuntu feel)
        hbar = Gtk.HeaderBar()
        hbar.set_show_close_button(True)
        hbar.props.title = "Kleenix"
        hbar.props.subtitle = "Linux File Storage & Hardware Telemetry"

        btn_reload = Gtk.Button.new_from_icon_name("view-refresh-symbolic", Gtk.IconSize.BUTTON)
        btn_reload.set_tooltip_text("Reload (F5)")
        btn_reload.connect("clicked", lambda *_: self.webview.reload())
        hbar.pack_start(btn_reload)

        btn_files = Gtk.Button.new_from_icon_name("folder-open-symbolic", Gtk.IconSize.BUTTON)
        btn_files.set_tooltip_text("Open Home Folder")
        btn_files.connect("clicked", lambda *_: subprocess.Popen(["xdg-open", os.path.expanduser("~")]))
        hbar.pack_end(btn_files)

        btn_full = Gtk.Button.new_from_icon_name("view-fullscreen-symbolic", Gtk.IconSize.BUTTON)
        btn_full.set_tooltip_text("Toggle Fullscreen (F11)")
        btn_full.connect("clicked", lambda *_: self.toggle_fullscreen())
        hbar.pack_end(btn_full)

        self.set_titlebar(hbar)
        self.add(self.webview)
        self.connect("key-press-event", self.on_key_press)
        self.connect("delete-event", self.on_close)

        # Start / attach backend in background thread
        threading.Thread(target=self.bootstrap_backend, daemon=True).start()

    def toggle_fullscreen(self):
        if self.is_fullscreen:
            self.unfullscreen()
            self.is_fullscreen = False
        else:
            self.fullscreen()
            self.is_fullscreen = True

    def on_key_press(self, _widget, event):
        ctrl = bool(event.state & Gdk.ModifierType.CONTROL_MASK)
        key = event.keyval
        if key == Gdk.KEY_F5 or (ctrl and key in (Gdk.KEY_r, Gdk.KEY_R)):
            self.webview.reload()
            return True
        if key == Gdk.KEY_F11:
            self.toggle_fullscreen()
            return True
        if ctrl and key in (Gdk.KEY_q, Gdk.KEY_Q):
            self.close()
            return True
        if ctrl and key in (Gdk.KEY_plus, Gdk.KEY_equal):
            self.webview.set_zoom_level(min(2.0, self.webview.get_zoom_level() + 0.1))
            return True
        if ctrl and key == Gdk.KEY_minus:
            self.webview.set_zoom_level(max(0.6, self.webview.get_zoom_level() - 0.1))
            return True
        if ctrl and key == Gdk.KEY_0:
            self.webview.set_zoom_level(1.0)
            return True
        if key == Gdk.KEY_F12:
            self.webview.get_inspector().show()
            return True
        return False

    def on_decide_policy(self, _webview, decision, decision_type):
        if decision_type == WebKit2.PolicyDecisionType.NEW_WINDOW_ACTION:
            uri = decision.get_navigation_action().get_request().get_uri()
            if uri and uri.startswith(("http://", "https://")) and not uri.startswith(self.app_url):
                subprocess.Popen(["xdg-open", uri])
                decision.ignore()
                return True
        return False

    def on_download_started(self, _ctx, download):
        download.connect("decide-destination", self.on_decide_download_dest)
        download.connect("finished", self.on_download_finished)

    def on_decide_download_dest(self, download, suggested_filename):
        downloads_dir = os.path.expanduser("~/Downloads")
        os.makedirs(downloads_dir, exist_ok=True)
        dialog = Gtk.FileChooserDialog(
            title="Save File — Kleenix",
            parent=self,
            action=Gtk.FileChooserAction.SAVE,
        )
        dialog.add_buttons(
            Gtk.STOCK_CANCEL, Gtk.ResponseType.CANCEL,
            Gtk.STOCK_SAVE, Gtk.ResponseType.OK,
        )
        dialog.set_do_overwrite_confirmation(True)
        dialog.set_current_folder(downloads_dir)
        dialog.set_current_name(suggested_filename or "download")
        resp = dialog.run()
        if resp == Gtk.ResponseType.OK:
            dest_path = dialog.get_filename()
            dialog.destroy()
            download.set_destination(f"file://{dest_path}")
            return True
        dialog.destroy()
        download.cancel()
        return True

    def on_download_finished(self, download):
        dest = download.get_destination() or ""
        name = os.path.basename(dest.replace("file://", ""))
        if name:
            notify("Kleenix Download Complete", f"Saved {name}")

    def bootstrap_backend(self):
        node_bin = find_node_binary()
        if not node_bin:
            GLib.idle_add(self.show_error, "Node.js 22+ was not found on this system. Install Node.js to run Kleenix.")
            return

        # Always run private internal engine on an ephemeral localhost port (stops on window close)
        port = pick_free_port(0)
        self.app_url = f"http://127.0.0.1:{port}"
        log_path = os.path.join(LOG_DIR, "desktop.log")
        env = os.environ.copy()
        env["PORT"] = str(port)
        env["HOST"] = "127.0.0.1"
        env["VAULTOS_DATA_DIR"] = DATA_DIR
        env["KLEENIX_EXIT_ON_STDIN_CLOSE"] = "1"

        try:
            log_file = open(log_path, "a", encoding="utf-8")
            self.backend_proc = subprocess.Popen(
                [node_bin, os.path.join(APP_ROOT, "server", "index.js")],
                cwd=APP_ROOT,
                env=env,
                stdin=subprocess.PIPE,
                stdout=log_file,
                stderr=log_file,
                preexec_fn=os.setsid,
            )
            self.owned_backend = True
            import atexit
            atexit.register(self.stop_backend)
        except Exception as exc:
            GLib.idle_add(self.show_error, f"Failed to start Kleenix engine: {exc}")
            return

        for _ in range(50):
            if is_server_healthy(self.app_url):
                GLib.idle_add(self.webview.load_uri, self.app_url)
                threading.Thread(target=self.check_update_async, daemon=True).start()
                return
            if self.backend_proc.poll() is not None:
                GLib.idle_add(self.show_error, f"Kleenix engine exited unexpectedly. Check {log_path}")
                return
            time.sleep(0.2)

        GLib.idle_add(self.show_error, f"Timed out waiting for Kleenix engine. Check {log_path}")

    def check_update_async(self):
        time.sleep(4)
        try:
            import json
            with urllib.request.urlopen(f"{self.app_url}/api/app/update", timeout=6) as resp:
                if resp.status != 200:
                    return
                data = json.loads(resp.read().decode("utf-8"))
            if data.get("updateAvailable") and data.get("latestVersion"):
                latest = str(data["latestVersion"])
                notes = str(data.get("notes") or "").strip()
                body = f"Version {latest} is ready to download."
                if notes:
                    body = f"{body} {notes[:120]}"
                GLib.idle_add(notify, f"Kleenix v{latest} Available", body)
        except Exception:
            pass

    def show_error(self, message):
        html = f"""<html><body style='font-family:system-ui;background:#0f172a;color:#f8fafc;display:flex;align-items:center;justify-content:center;height:100vh;padding:32px;text-align:center'>
        <div><h2 style='color:#f87171;margin-bottom:8px'>Kleenix Startup Error</h2><p style='color:#cbd5e1;font-size:14px'>{message}</p></div>
        </body></html>"""
        self.webview.load_html(html, "about:blank")

    def stop_backend(self):
        if self.owned_backend and self.backend_proc and self.backend_proc.poll() is None:
            try:
                if self.backend_proc.stdin:
                    self.backend_proc.stdin.close()
            except Exception:
                pass
            try:
                os.killpg(os.getpgid(self.backend_proc.pid), signal.SIGTERM)
                self.backend_proc.wait(timeout=2)
            except Exception:
                try:
                    os.killpg(os.getpgid(self.backend_proc.pid), signal.SIGKILL)
                except Exception:
                    pass

    def on_close(self, *_args):
        self.stop_backend()
        return False


class KleenixApp(Gtk.Application):
    def __init__(self):
        super().__init__(application_id="local.kleenix.desktop")
        self.win = None
        if HAS_NOTIFY:
            Notify.init(APP_NAME)

    def do_activate(self):
        if not self.win:
            self.win = KleenixWindow(self)
        self.win.show_all()
        self.win.present()


if __name__ == "__main__":
    app = KleenixApp()
    def _handle_sig(_sig, _frame):
        if app.win:
            app.win.stop_backend()
        app.quit()
    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)
    raise SystemExit(app.run(sys.argv))

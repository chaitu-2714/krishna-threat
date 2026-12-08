"""
=============================================================
AI-Based Insider Threat Detection System
Python Endpoint Agent - Windows  (v4)
=============================================================
Collects, continuously, in the background:

  1. Active foreground window title
  2. Active browser URL (Chrome, Edge, Firefox, Brave)
  3. Network I/O bytes for the foreground process
  4. Removable-media activity (USB / pendrive):
       - usb_insert  : a removable drive appeared
       - usb_remove  : a removable drive disappeared
       - usb_copy    : a file was created or modified on the drive
                       (this is what "what did he copy" is answered with:
                        file name, full path and size)

Sends newline-delimited JSON to the Java backend over TCP every
3 seconds. USB scanning runs on its own thread every 5 seconds so a
large pendrive never delays the activity heartbeat, and events are
queued and drained by the sender.

Dependencies: psutil, pywin32, uiautomation
Install:      pip install -r requirements.txt
=============================================================
"""

import base64
import getpass
import json
import logging
import os
import queue
import socket
import threading
import time

import psutil

try:
    from cryptography.fernet import Fernet
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False

# Optional imports — gracefully degrade if not installed
try:
    import win32gui
    import win32process
    WIN32_AVAILABLE = True
except ImportError:
    WIN32_AVAILABLE = False
    logging.warning("pywin32 not installed. Window detection limited.")

try:
    import uiautomation as auto
    UIAUTOMATION_AVAILABLE = True
except ImportError:
    UIAUTOMATION_AVAILABLE = False
    logging.warning("uiautomation not installed. URL extraction limited.")


# ─── Configuration ───────────────────────────────────────────
HOST = os.environ.get("ITDS_HOST", "127.0.0.1")
PORT = int(os.environ.get("ITDS_PORT", "18080"))
POLL_INTERVAL_SECONDS = 1.5        # continuous activity heartbeat
FAST_CHECK_INTERVAL_SECONDS = 0.5  # immediate emit on window/URL switch
RECONNECT_DELAY_SECONDS = 4
USB_SCAN_INTERVAL_SECONDS = 2      # fast removable-media scan
CLIPBOARD_SCAN_INTERVAL_SECONDS = 0.8
USB_MAX_FILES_PER_SCAN = 20000     # safety cap for huge drives

# Offline spool: frames that could not be delivered are written to an
# encrypted local file and replayed when the backend comes back.
SPOOL_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "spool.dat")
SPOOL_MAX_LINES = 5000

# Identity of this endpoint — sent with every frame so the backend can
# keep a per-user risk score (dashboard "User Risk" board).
try:
    USER_NAME = getpass.getuser()
except Exception:
    USER_NAME = "unknown"
try:
    HOST_NAME = socket.gethostname()
except Exception:
    HOST_NAME = ""

# Known browser executable names for URL extraction
BROWSER_EXECUTABLES = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe"}

# Removable filesystem types seen on Windows pendrives
REMOVABLE_FSTYPES = {"fat32", "exfat", "vfat", "ntfs", "fat", "msdos", "ufat"}

# ─── Logging Setup ───────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [AGENT] %(levelname)s - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
log = logging.getLogger("EndpointAgent")


# ─────────────────────────────────────────────────────────────
# Helper: Get Foreground Window Info
# ─────────────────────────────────────────────────────────────
def get_foreground_window_info() -> tuple:
    """
    Returns (window_title, pid, exe_name) of the active foreground window.
    Falls back to empty strings if win32gui is unavailable.
    """
    if not WIN32_AVAILABLE:
        return ("", 0, "")

    try:
        hwnd = win32gui.GetForegroundWindow()
        title = win32gui.GetWindowText(hwnd)
        _, pid = win32process.GetWindowThreadProcessId(hwnd)

        proc = psutil.Process(pid)
        exe_name = proc.name().lower()
        return (title, pid, exe_name)
    except (psutil.NoSuchProcess, psutil.AccessDenied, Exception):
        return ("", 0, "")


# ─────────────────────────────────────────────────────────────
# Helper: Get Active Browser URL via UI Automation
# ─────────────────────────────────────────────────────────────
def get_active_browser_url(exe_name: str) -> str:
    """
    Attempts to read the URL from the browser address bar.
    Supports: Chrome, Edge (Chromium), Firefox, Brave.
    """
    if exe_name not in BROWSER_EXECUTABLES:
        return ""
    if not UIAUTOMATION_AVAILABLE:
        return ""

    try:
        root = auto.GetForegroundControl()

        if exe_name in {"chrome.exe", "msedge.exe", "brave.exe"}:
            for name_try in ("Address and search bar", "Search or enter web address"):
                addr_bar = root.EditControl(Name=name_try)
                if addr_bar.Exists(0, 0):
                    val = addr_bar.GetValuePattern().Value
                    if val:
                        return val
            addr_bar = root.EditControl(searchDepth=10)
            if addr_bar.Exists(0, 0):
                val = addr_bar.GetValuePattern().Value
                if val and ("." in val or "://" in val or "localhost" in val):
                    return val
            return ""

        if exe_name == "firefox.exe":
            addr_bar = root.EditControl(ClassName="urlbar-input")
            if not addr_bar.Exists(0, 0):
                addr_bar = root.ComboBoxControl(AutomationId="urlbar")
                if addr_bar.Exists(0, 0):
                    addr_bar = addr_bar.EditControl()
            return addr_bar.GetValuePattern().Value if addr_bar.Exists(0, 0) else ""

    except Exception:
        pass

    return ""


# ─────────────────────────────────────────────────────────────
# Helper: Get Network I/O for a specific PID
# ─────────────────────────────────────────────────────────────
_prev_net_counters = {}


def get_network_io_for_pid(pid: int) -> tuple:
    """
    Returns (bytes_sent_delta, bytes_received_delta) for the given PID
    since the last poll. Returns (0, 0) if unavailable or first reading.
    """
    global _prev_net_counters

    if pid == 0:
        return (0, 0)

    try:
        proc = psutil.Process(pid)
        counters = proc.net_io_counters()
        if counters is None:
            return (0, 0)

        sent_now = counters.bytes_sent
        recv_now = counters.bytes_recv

        if pid in _prev_net_counters:
            prev_sent, prev_recv = _prev_net_counters[pid]
            delta_sent = max(0, sent_now - prev_sent)
            delta_recv = max(0, recv_now - prev_recv)
        else:
            delta_sent, delta_recv = 0, 0

        _prev_net_counters[pid] = (sent_now, recv_now)
        return (delta_sent, delta_recv)

    except (psutil.NoSuchProcess, psutil.AccessDenied, AttributeError):
        return _get_system_net_io_delta()


_prev_sys_net = None


def _get_system_net_io_delta() -> tuple:
    """Fallback: system-wide network I/O delta since last call."""
    global _prev_sys_net

    counters = psutil.net_io_counters()
    sent_now, recv_now = counters.bytes_sent, counters.bytes_recv

    if _prev_sys_net is not None:
        prev_sent, prev_recv = _prev_sys_net
        delta = (max(0, sent_now - prev_sent), max(0, recv_now - prev_recv))
    else:
        delta = (0, 0)

    _prev_sys_net = (sent_now, recv_now)
    return delta


# ─────────────────────────────────────────────────────────────
# Removable media (USB / pendrive) watcher
# ─────────────────────────────────────────────────────────────
usb_event_queue = queue.Queue(maxsize=2000)

_prev_drives = set()
_usb_snapshot = {}          # drive -> {path: (size, mtime)}


def get_removable_drives() -> list:
    """Returns the roots of actual removable drives (excluding fixed disks like C:)."""
    drives = []
    try:
        for part in psutil.disk_partitions(all=False):
            opts = (part.opts or "").lower()
            if "cdrom" in opts or "fixed" in opts:
                continue
            if "removable" in opts:
                root = part.device.rstrip("\\/")
                if root and root not in drives:
                    drives.append(root)
    except Exception as exc:
        log.debug("disk_partitions failed: %s", exc)
    return drives


def scan_drive(root: str) -> dict:
    """Snapshot of {file_path: (size, mtime)} for a drive root."""
    snap = {}
    count = 0
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            full = os.path.join(dirpath, name)
            try:
                st = os.stat(full)
            except OSError:
                continue
            snap[full] = (st.st_size, int(st.st_mtime))
            count += 1
            if count >= USB_MAX_FILES_PER_SCAN:
                return snap
    return snap


def _queue_event(event_type: str, drive: str = "", file_name: str = "",
                 file_path: str = "", file_size: int = 0, active_window: str = "") -> None:
    payload = {
        "event_type":    event_type,
        "drive":         drive,
        "file_name":     file_name,
        "file_path":     file_path,
        "file_size":     int(file_size),
        "active_window": active_window,
        "user":          USER_NAME,
        "host":          HOST_NAME,
        "timestamp":     time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    try:
        usb_event_queue.put_nowait(payload)
    except queue.Full:
        log.warning("Event queue full — dropping event %s", event_type)


def usb_watcher_loop(stop_event: threading.Event) -> None:
    """
    Background thread. Every USB_SCAN_INTERVAL_SECONDS:
      • detects drives appearing / disappearing
      • diffs the file tree of each removable drive and reports
        newly created or modified files (this is the "what was copied")
    """
    global _prev_drives

    while not stop_event.is_set():
        try:
            current = set(get_removable_drives())

            for drive in sorted(current - _prev_drives):
                log.info("USB inserted: %s", drive)
                _queue_event("usb_insert", drive=drive)
                _usb_snapshot[drive] = scan_drive(drive)   # baseline, no copies reported

            for drive in sorted(_prev_drives - current):
                log.info("USB removed: %s", drive)
                _queue_event("usb_remove", drive=drive)
                _usb_snapshot.pop(drive, None)

            for drive in sorted(current & _prev_drives):
                snap = scan_drive(drive)
                prev = _usb_snapshot.get(drive, {})
                for path, (size, _mtime) in snap.items():
                    if path not in prev:
                        log.info("USB copy (new): %s", path)
                        _queue_event("usb_copy", drive=drive,
                                     file_name=os.path.basename(path),
                                     file_path=path, file_size=size)
                    elif prev[path][0] != size:
                        log.info("USB copy (modified): %s", path)
                        _queue_event("usb_copy", drive=drive,
                                     file_name=os.path.basename(path),
                                     file_path=path, file_size=size)
                _usb_snapshot[drive] = snap

            _prev_drives = current

        except Exception as exc:
            log.error("USB watcher error: %s", exc)

        stop_event.wait(USB_SCAN_INTERVAL_SECONDS)


def start_usb_watcher() -> threading.Event:
    stop_event = threading.Event()
    thread = threading.Thread(target=usb_watcher_loop, args=(stop_event,),
                              name="UsbWatcher", daemon=True)
    thread.start()
    return stop_event


# ─────────────────────────────────────────────────────────────
# Clipboard copy watcher (files + text copied by the user)
# ─────────────────────────────────────────────────────────────
def clipboard_watcher_loop(stop_event: threading.Event) -> None:
    """
    Watches Windows clipboard sequence number and captures copied files
    (CF_HDROP) or copied text (CF_UNICODETEXT) so the admin dashboard
    shows what the user copied and why it may matter.
    """
    try:
        import ctypes
        import win32clipboard
        import win32con
    except ImportError:
        log.info("win32clipboard unavailable — clipboard watcher disabled.")
        return

    user32 = ctypes.windll.user32
    last_seq = user32.GetClipboardSequenceNumber()

    while not stop_event.is_set():
        stop_event.wait(CLIPBOARD_SCAN_INTERVAL_SECONDS)
        if stop_event.is_set():
            break
        try:
            seq = user32.GetClipboardSequenceNumber()
            if seq == last_seq:
                continue
            last_seq = seq

            title, _pid, _exe = get_foreground_window_info()
            win32clipboard.OpenClipboard()
            try:
                if win32clipboard.IsClipboardFormatAvailable(win32con.CF_HDROP):
                    files = win32clipboard.GetClipboardData(win32con.CF_HDROP)
                    if files:
                        total_sz = 0
                        names = []
                        for f in files:
                            names.append(os.path.basename(f) or f)
                            try:
                                total_sz += os.path.getsize(f)
                            except OSError:
                                pass
                        summary = ", ".join(names[:4]) + ("..." if len(names) > 4 else "")
                        full = "; ".join(files[:5])
                        log.info("Clipboard file copy: %s", summary)
                        _queue_event("clipboard_copy", drive="CLIPBOARD",
                                     file_name=summary[:240], file_path=full[:480],
                                     file_size=total_sz, active_window=title)
                elif win32clipboard.IsClipboardFormatAvailable(win32con.CF_UNICODETEXT):
                    txt = win32clipboard.GetClipboardData(win32con.CF_UNICODETEXT) or ""
                    clean = " ".join(txt.split())
                    if clean:
                        raw_bytes = len(txt.encode("utf-8", errors="ignore"))
                        preview = clean[:90] + ("..." if len(clean) > 90 else "")
                        log.info("Clipboard text copy (%d bytes)", raw_bytes)
                        _queue_event("clipboard_copy", drive="CLIPBOARD",
                                     file_name="Text (" + str(len(clean)) + " chars): " + preview[:120],
                                     file_path=clean[:350], file_size=raw_bytes,
                                     active_window=title)
            finally:
                win32clipboard.CloseClipboard()
        except Exception as exc:
            log.debug("Clipboard read skipped: %s", exc)


def start_clipboard_watcher() -> threading.Event:
    stop_event = threading.Event()
    thread = threading.Thread(target=clipboard_watcher_loop, args=(stop_event,),
                              name="ClipboardWatcher", daemon=True)
    thread.start()
    return stop_event


# ─────────────────────────────────────────────────────────────
# Offline spool (encrypted queue for a broken backend link)
# ─────────────────────────────────────────────────────────────
class Spool:
    """
    Append-only local queue. Each frame is encrypted with Fernet when
    the `cryptography` package is installed (key kept beside the file,
    created on first use); otherwise frames are stored base64-encoded
    and a warning is logged. Frames are replayed in order on reconnect.
    """

    def __init__(self, path: str):
        self.path = path
        self.key_path = path + ".key"
        self.fernet = None
        if CRYPTO_AVAILABLE:
            self.fernet = Fernet(self._load_or_create_key())
        else:
            log.warning("cryptography not installed — spool file is NOT encrypted. "
                        "Install it with: pip install cryptography")

    def _load_or_create_key(self) -> bytes:
        if os.path.exists(self.key_path):
            with open(self.key_path, "rb") as f:
                return f.read().strip()
        key = Fernet.generate_key()
        with open(self.key_path, "wb") as f:
            f.write(key)
        try:
            os.chmod(self.key_path, 0o600)
        except OSError:
            pass
        return key

    def size(self) -> int:
        try:
            with open(self.path, "rb") as f:
                return sum(1 for _ in f)
        except OSError:
            return 0

    def append(self, message: str) -> None:
        try:
            if self.size() >= SPOOL_MAX_LINES:
                log.warning("Spool full — dropping the oldest frames is not supported; "
                            "keeping the newest instead.")
            payload = (self.fernet.encrypt(message.encode("utf-8")) if self.fernet
                       else base64.b64encode(message.encode("utf-8")))
            with open(self.path, "ab") as f:
                f.write(payload + b"\n")
        except Exception as exc:
            log.error("Spool write failed: %s", exc)

    def drain(self) -> list:
        """Returns every stored frame and empties the spool."""
        messages = []
        if not os.path.exists(self.path):
            return messages
        try:
            with open(self.path, "rb") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        raw = (self.fernet.decrypt(line) if self.fernet
                               else base64.b64decode(line))
                        messages.append(raw.decode("utf-8"))
                    except Exception:
                        continue        # unreadable line: skip it
            os.remove(self.path)
            log.info("Replaying %d spooled frame(s)", len(messages))
        except Exception as exc:
            log.error("Spool read failed: %s", exc)
        return messages


# ─────────────────────────────────────────────────────────────
# Payload builders
# ─────────────────────────────────────────────────────────────
def build_payload(title: str, url: str, bytes_sent: int, bytes_received: int) -> str:
    """Serialises one activity frame into a newline-terminated JSON string."""
    payload = {
        "event_type":     "activity",
        "active_window":  title,
        "current_url":    url,
        "bytes_sent":     bytes_sent,
        "bytes_received": bytes_received,
        "timestamp":      time.strftime("%Y-%m-%d %H:%M:%S"),
        "user":           USER_NAME,
        "host":           HOST_NAME,
    }
    return json.dumps(payload) + "\n"


def drain_usb_events() -> list:
    """Pops every queued USB event as ready-to-send JSON strings."""
    messages = []
    while True:
        try:
            event = usb_event_queue.get_nowait()
        except queue.Empty:
            break
        messages.append(json.dumps(event) + "\n")
    return messages


# ─────────────────────────────────────────────────────────────
# Core Collection Loop
# ─────────────────────────────────────────────────────────────
def collect_and_send():
    """
    Main agent loop. Keeps a persistent TCP connection to the Java
    backend, sends an activity frame every 3 seconds plus any queued
    USB events, and reconnects automatically on failure.
    """
    log.info("Starting Endpoint Agent → %s:%s (user=%s host=%s)",
             HOST, PORT, USER_NAME, HOST_NAME)
    spool = Spool(SPOOL_FILE)
    stop_event = start_usb_watcher()
    clip_stop_event = start_clipboard_watcher()
    log.info("USB watcher running (scan every %ss) | Clipboard watcher active",
             USB_SCAN_INTERVAL_SECONDS)

    last_title = None
    last_url = None
    last_sent_at = 0.0

    try:
        while True:
            sock = None
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.connect((HOST, PORT))
                log.info("Connected to backend at %s:%s", HOST, PORT)

                # ── Replay anything captured while the link was down ──
                backlog = spool.drain()
                if backlog:
                    for message in backlog:
                        sock.sendall(message.encode("utf-8"))
                    log.info("Delivered %d spooled frame(s)", len(backlog))

                while True:
                    try:
                        # ── 1. Collect activity ─────────────────
                        title, pid, exe = get_foreground_window_info()
                        url = get_active_browser_url(exe)
                        now = time.monotonic()
                        changed = (title != last_title) or (url != last_url)
                        due = (now - last_sent_at) >= POLL_INTERVAL_SECONDS
                        has_queued = not usb_event_queue.empty()

                        if changed or due or has_queued:
                            bytes_sent, bytes_received = get_network_io_for_pid(pid)
                            messages = []
                            if changed or due:
                                messages.append(build_payload(title, url, bytes_sent, bytes_received))
                                last_title = title
                                last_url = url
                                last_sent_at = now
                            messages.extend(drain_usb_events())

                            # ── 3. Send, spooling on failure ────────
                            for index, message in enumerate(messages):
                                try:
                                    sock.sendall(message.encode("utf-8"))
                                except OSError:
                                    for pending in messages[index:]:
                                        spool.append(pending)
                                    raise

                            if changed or due:
                                log.info(
                                    "Sent → window='%s' | url='%s' | ↑%sB ↓%sB",
                                    title[:40], url[:60], bytes_sent, bytes_received
                                )

                        time.sleep(FAST_CHECK_INTERVAL_SECONDS)

                    except (BrokenPipeError, ConnectionResetError, OSError):
                        log.warning("Connection dropped. Reconnecting… "
                                    "(unsent frames are spooled)")
                        break

            except ConnectionRefusedError:
                log.warning("Backend not reachable at %s:%s. Retrying in %ss…",
                            HOST, PORT, RECONNECT_DELAY_SECONDS)
            except Exception as exc:
                log.error("Unexpected error: %s", exc)
            finally:
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass

            time.sleep(RECONNECT_DELAY_SECONDS)
    finally:
        stop_event.set()
        clip_stop_event.set()


# ─────────────────────────────────────────────────────────────
def _ensure_single_instance() -> bool:
    """Prevents duplicate endpoint agents on Windows."""
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        _mutex = kernel32.CreateMutexW(None, False, "Local\\ITDS_Endpoint_Agent_Mutex")
        if kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
            return False
        # Keep reference alive for process lifetime
        globals()["_ITDS_MUTEX"] = _mutex
    except Exception:
        pass
    return True


if __name__ == "__main__":
    if not _ensure_single_instance():
        log.info("Endpoint Agent is already running. Exiting duplicate instance.")
    else:
        collect_and_send()

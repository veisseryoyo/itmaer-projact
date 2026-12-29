import hashlib
import os
import queue
import shutil
import sqlite3
import threading
import time

import pygame
import requests
from dotenv import load_dotenv

load_dotenv()

# --------------------------------------------------------------------------- config
API = "https://www.virustotal.com/api/v3"
HEADERS = {"x-apikey": os.environ.get("VT_API_KEY", "")}
DELAY = 15          # seconds between VirusTotal calls (all threads share one slot)
WORKERS = 8         # parallel scan threads
MAX_UPLOAD = 32 * 1024 * 1024
WATCH_INTERVAL = 5  # seconds between auto-watch folder polls

SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__", "site-packages"}
RISKY = {".exe", ".dll", ".sys", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".jar", ".apk",
         ".so", ".dylib", ".bin", ".iso", ".zip", ".rar", ".7z", ".doc", ".docx", ".docm",
         ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".rtf", ".pdf"}

QUARANTINE_DIR = os.path.expanduser("~/.vt_quarantine")
QUARANTINE_ENABLED = os.environ.get("VT_QUARANTINE", "0") == "1"
WATCH_PATH = os.environ.get("VT_WATCH_PATH", "")

# --------------------------------------------------------------------------- shared state
rows, work, stop, lock = [], queue.Queue(maxsize=2000), threading.Event(), threading.Lock()
stats = {"found": 0, "done": 0, "bad": 0, "walked": False, "error": "", "watching": False}
next_call = 0.0
paused = threading.Event()  # cleared = running, set = paused

db = sqlite3.connect(os.path.expanduser("~/.vt_cache.sqlite3"), check_same_thread=False)
db.execute("CREATE TABLE IF NOT EXISTS results(sha TEXT PRIMARY KEY, state TEXT, text TEXT, ts REAL)")
db.execute("CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT)")
db.commit()


def get_meta(key, default=""):
    r = db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return r[0] if r else default


def set_meta(key, value):
    db.execute("INSERT OR REPLACE INTO meta VALUES(?, ?)", (key, value))
    db.commit()


LAST_FOLDER = get_meta("vt_last_folder", "")


# --------------------------------------------------------------------------- virus total
def vt(method, url, **kwargs):
    global next_call
    while not stop.is_set():
        if paused.is_set():
            time.sleep(0.2)
            continue
        with lock:  # one shared slot across all threads -> respects DELAY together
            slot = max(time.time(), next_call)
            next_call = slot + DELAY
        time.sleep(max(0, slot - time.time()))
        r = requests.request(method, url, headers=HEADERS, timeout=300, **kwargs)
        if r.status_code == 429 and "QuotaExceeded" not in r.text:
            time.sleep(60)
            continue
        if r.status_code in (401, 403, 429):
            raise RuntimeError(f"Stopped: {r.status_code} (wrong key or daily quota used up)")
        return r
    raise RuntimeError("stopped")


def scan(row, upload):
    path = row["path"]
    row.update(state="busy", text="hashing...")
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    sha = h.hexdigest()

    with lock:
        hit = db.execute("SELECT state,text FROM results WHERE sha=? AND ts>?",
                         (sha, time.time() - 7 * 86400)).fetchone()
    if hit:
        return row.update(state=hit[0], text=hit[1] + " (cached)")

    row.update(state="busy", text="checking...")
    r = vt("GET", f"{API}/files/{sha}")
    if r.status_code == 200:
        result = r.json()["data"]["attributes"]["last_analysis_stats"]
    elif not upload or os.path.getsize(path) > MAX_UPLOAD:
        return row.update(state="warn", text="unknown to VirusTotal")
    else:
        row.update(text="uploading...")
        with open(path, "rb") as f:
            analysis_id = vt("POST", f"{API}/files", files={"file": f}).json()["data"]["id"]
        row.update(text="analyzing...")
        while True:
            if stop.wait(40):
                return
            attrs = vt("GET", f"{API}/analyses/{analysis_id}").json()["data"]["attributes"]
            if attrs["status"] == "completed":
                result = attrs["stats"]
                break

    bad = result.get("malicious", 0) + result.get("suspicious", 0)
    state, text = ("bad", "DETECTED") if bad else ("ok", "clean")
    text += f" {bad}/{sum(result.values())} engines"
    row.update(state=state, text=text)

    if state == "bad" and QUARANTINE_ENABLED:
        try:
            os.makedirs(QUARANTINE_DIR, exist_ok=True)
            shutil.move(path, os.path.join(QUARANTINE_DIR, os.path.basename(path)))
            row["text"] = text + " [quarantined]"
        except OSError:
            pass

    with lock:
        db.execute("INSERT OR REPLACE INTO results VALUES(?,?,?,?)",
                   (sha, state, row["text"], time.time()))
        db.commit()


def worker(upload):
    while not stop.is_set():
        try:
            row = work.get(timeout=0.5)
        except queue.Empty:
            continue
        try:
            scan(row, upload)
        except RuntimeError as e:
            if not stop.is_set():
                stats["error"] = str(e)
                stop.set()
            continue
        except (OSError, KeyError, ValueError):
            row.update(state="warn", text="error")
        with lock:
            stats["done"] += 1
            stats["bad"] += row["state"] == "bad"
        row["done"] = True


# --------------------------------------------------------------------------- folder walking + auto watch
def walk(path):
    single = os.path.isfile(path)
    tree = [(os.path.dirname(path), [], [os.path.basename(path)])] if single else os.walk(path)
    for root, dirs, names in tree:
        dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS]
        for name in names:
            if stop.is_set():
                return
            if not single and os.path.splitext(name)[1].lower() not in RISKY:
                continue
            row = {"path": os.path.join(root, name), "state": "wait", "text": "waiting", "done": False}
            with lock:
                rows.append(row)
                stats["found"] += 1
            while not stop.is_set():
                try:
                    work.put(row, timeout=0.5)
                    break
                except queue.Full:
                    pass
    with lock:
        stats["walked"] = True


def watcher(path):
    """Auto-scan: poll a folder and add any new risky files that appear."""
    seen = set()
    while not stop.is_set():
        if paused.is_set() or not path or not os.path.isdir(path):
            time.sleep(WATCH_INTERVAL)
            continue
        try:
            with lock:
                stats["watching"] = True
            for root, dirs, names in os.walk(path):
                if stop.is_set():
                    return
                dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS]
                for name in names:
                    if os.path.splitext(name)[1].lower() not in RISKY:
                        continue
                    p = os.path.join(root, name)
                    if p in seen:
                        continue
                    seen.add(p)
                    row = {"path": p, "state": "wait", "text": "waiting", "done": False}
                    with lock:
                        rows.append(row)
                        stats["found"] += 1
                    while not stop.is_set():
                        try:
                            work.put(row, timeout=0.5)
                            break
                        except queue.Full:
                            pass
        except OSError:
            pass
        time.sleep(WATCH_INTERVAL)


def pick(screen, font, folder, title="enter path"):
    """Pygame-native path input (no tkinter needed)."""
    pygame.display.set_caption(title)
    clock = pygame.time.Clock()
    buf = ""
    done = False
    result = ""
    w, h = screen.get_size()
    while not done:
        for ev in pygame.event.get():
            if ev.type == pygame.QUIT:
                done = True
            elif ev.type == pygame.KEYDOWN:
                if ev.key == pygame.K_RETURN:
                    result = buf.strip()
                    done = True
                elif ev.key == pygame.K_ESCAPE:
                    result = ""
                    done = True
                elif ev.key == pygame.K_BACKSPACE:
                    buf = buf[:-1]
                else:
                    buf += ev.unicode
        screen.fill(BG)
        prompt = "folder path:" if folder else "file path:"
        screen.blit(font.render(prompt, True, TEXT), (w // 2 - 200, h // 2 - 40))
        box = pygame.Rect(w // 2 - 200, h // 2, 400, 34)
        pygame.draw.rect(screen, PANEL, box, border_radius=4)
        pygame.draw.rect(screen, ACCENT, box, 2, border_radius=4)
        screen.blit(font.render(buf, True, TEXT), (box.x + 10, box.y + 6))
        screen.blit(font.render("ENTER = ok   ESC = cancel", True, MUTED),
                    (w // 2 - 200, h // 2 + 50))
        pygame.display.flip()
        clock.tick(30)
    pygame.display.set_caption("VirusTotal Scanner")
    return result


def ext_tag(name):
    """Return (label, color) for a file row based on extension."""
    ext = os.path.splitext(name)[1].lower()
    if ext in {".exe", ".dll", ".sys", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs"}:
        return ("APP", (240, 90, 90))
    if ext in {".jar", ".apk"}:
        return ("APP", (170, 130, 255))
    if ext in {".zip", ".rar", ".7z", ".iso", ".bin"}:
        return ("ARCH", (120, 200, 255))
    if ext in {".pdf", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".rtf"}:
        return ("DOC", (120, 220, 140))
    if ext in {".js", ".py", ".sh", ".ts"}:
        return ("SCRIPT", (255, 200, 90))
    if ext in {".so", ".dylib"}:
        return ("LIB", (200, 160, 90))
    return ("FILE", (160, 160, 170))


# --------------------------------------------------------------------------- ui
STATE_COLORS = {
    "wait": (130, 130, 140),
    "busy": (240, 200, 60),
    "ok": (80, 220, 130),
    "bad": (240, 90, 90),
    "warn": (240, 150, 60),
}

BG = (22, 24, 30)
PANEL = (30, 33, 41)
HEADER = (26, 28, 36)
CARD = (36, 40, 50)
ACCENT = (76, 139, 255)
TEXT = (230, 230, 235)
MUTED = (150, 155, 165)
LINE = (45, 49, 60)


class UI:
    def __init__(self):
        pygame.init()
        pygame.display.set_caption("VirusTotal Scanner")
        self.screen = pygame.display.set_mode((1150, 720), pygame.RESIZABLE)
        self.font = pygame.font.SysFont("consolas,menlo,dejavusansmono,monospace", 15)
        self.font_bold = pygame.font.SysFont("consolas,menlo,dejavusansmono,monospace", 15, bold=True)
        self.font_big = pygame.font.SysFont("consolas,menlo,dejavusansmono,monospace", 20, bold=True)
        self.clock = pygame.time.Clock()
        self.scroll = 0
        self.filter_text = ""
        self.editing_filter = False
        self.started = False
        self.sensitive = True
        self.auto_watch = bool(WATCH_PATH)
        self.watch_path = WATCH_PATH
        self.quarantine = QUARANTINE_ENABLED
        self.watch_thread = None
        self.worker_threads = []
        self.walk_thread = None

    # ---- drawing helpers
    def text(self, s, pos, color=TEXT, font=None, center=None):
        f = font or self.font
        surf = f.render(s, True, color)
        if center:
            rect = surf.get_rect(center=center)
            self.screen.blit(surf, rect)
            return rect
        self.screen.blit(surf, pos)
        return surf.get_rect(topleft=pos)

    def card(self, rect, title, value, sub=None, color=ACCENT):
        pygame.draw.rect(self.screen, CARD, rect, border_radius=8)
        pygame.draw.rect(self.screen, (*color,), (rect.x, rect.y, 4, rect.height), border_radius=8)
        self.text(title.upper(), (rect.x + 14, rect.y + 10), MUTED, self.font)
        self.text(value, (rect.x + 14, rect.y + 34), color, self.font_big)
        if sub:
            self.text(sub, (rect.x + 14, rect.y + 60), MUTED, self.font)

    def button(self, rect, label, active=True, color=ACCENT):
        bg = color if active else (70, 74, 86)
        pygame.draw.rect(self.screen, bg, rect, border_radius=6)
        tcol = (10, 12, 18) if active else MUTED
        self.text(label, self.font.render(label, True, tcol).get_rect(center=rect.center).topleft, tcol)

    def progress_bar(self, rect, done, total):
        pygame.draw.rect(self.screen, (45, 49, 60), rect, border_radius=6)
        if total:
            w = max(0, min(rect.width, int(rect.width * done / total)))
            pygame.draw.rect(self.screen, ACCENT, (rect.x, rect.y, w, rect.height), border_radius=6)
        self.text(f"{done}/{total}", (rect.right - 70, rect.y - 20), MUTED)

    def _row_cache(self, r, w):
        """Cache rendered surfaces for a row so we don't re-render text every frame."""
        c = r.setdefault("_rc", {})
        path = r["path"]
        name = os.path.basename(path)

        if c.get("tag_key") != path:
            tag, tcol = ext_tag(path)
            c["tag_surf"] = self.font.render(tag, True, tcol)
            c["tag_col"] = tcol
            c["tag_key"] = path

        if c.get("name_key") != name:
            c["name_surf"] = self.font.render(name[:28], True, TEXT)
            c["name_key"] = name

        if c.get("path_key") != (path, w):
            max_pw = w - 420
            char_w = self.font.size("M")[0]
            disp = path
            if self.font.size(path)[0] > max_pw:
                disp = "…" + path[-(max_pw // char_w - 2):]
            c["path_surf"] = self.font.render(disp, True, (190, 195, 205))
            c["path_key"] = (path, w)

        st = (r["state"], r["text"])
        if c.get("state_key") != st:
            scol = STATE_COLORS.get(r["state"], TEXT)
            c["state_surf"] = self.font.render(r["text"], True, scol)
            c["state_col"] = scol
            c["state_key"] = st
        return c

    # ---- actions
    def start_scan(self, path, is_folder, sensitive):
        self.started = True
        self.sensitive = sensitive
        stats.update(found=0, done=0, bad=0, walked=False, error="", watching=False)
        rows.clear()
        self.scroll = 0
        set_meta("vt_last_folder", os.path.dirname(path) if not is_folder else path)
        global LAST_FOLDER
        LAST_FOLDER = os.path.dirname(path) if not is_folder else path
        self.walk_thread = threading.Thread(target=walk, args=(path,), daemon=True)
        self.walk_thread.start()
        for _ in range(WORKERS):
            t = threading.Thread(target=worker, args=(not sensitive,), daemon=True)
            t.start()
            self.worker_threads.append(t)
        if self.auto_watch and self.watch_path:
            self.watch_thread = threading.Thread(target=watcher, args=(self.watch_path,), daemon=True)
            self.watch_thread.start()

    def export_report(self):
        done = [r for r in rows if r["done"]]
        if not done:
            return
        path = pick(self.screen, self.font, False)
        if not path:
            return
        try:
            with open(path, "w") as f:
                f.write("path,state,detail\n")
                for r in done:
                    f.write(f"{r['path']},{r['state']},{r['text']}\n")
            stats["error"] = "report exported"
        except OSError as e:
            stats["error"] = f"export failed: {e}"

    # ---- main loop
    def run(self):
        while True:
            w, h = self.screen.get_size()
            for ev in pygame.event.get():
                if ev.type == pygame.QUIT:
                    stop.set()
                    return
                if ev.type == pygame.KEYDOWN:
                    if self.editing_filter:
                        if ev.key == pygame.K_RETURN:
                            self.editing_filter = False
                        elif ev.key == pygame.K_ESCAPE:
                            self.editing_filter = False
                        elif ev.key == pygame.K_BACKSPACE:
                            self.filter_text = self.filter_text[:-1]
                        else:
                            self.filter_text += ev.unicode
                        continue
                    if ev.key == pygame.K_p:
                        if paused.is_set():
                            paused.clear()
                        else:
                            paused.set()
                    if ev.key == pygame.K_s:
                        stats["error"] = "scan paused/resumed (press p)"
                    if ev.key == pygame.K_e:
                        self.export_report()
                    if ev.key == pygame.K_q:
                        self.quarantine = not self.quarantine
                    if ev.key == pygame.K_c:
                        self.filter_text = ""
                    if ev.key == pygame.K_ESCAPE:
                        stop.set()
                        return
                if ev.type == pygame.MOUSEBUTTONDOWN:
                    mx, my = ev.pos
                    if not self.started:
                        # start screen controls
                        if pygame.Rect(20, 100, 24, 24).collidepoint((mx, my)):
                            self.sensitive = not self.sensitive
                        if pygame.Rect(20, 160, 200, 40).collidepoint((mx, my)):
                            if HEADERS["x-apikey"]:
                                path = pick(self.screen, self.font, True)
                                if path:
                                    self.start_scan(path, True, self.sensitive)
                        if pygame.Rect(240, 160, 200, 40).collidepoint((mx, my)):
                            if HEADERS["x-apikey"]:
                                path = pick(self.screen, self.font, False)
                                if path:
                                    self.start_scan(path, False, self.sensitive)
                        if pygame.Rect(20, 260, 260, 32).collidepoint((mx, my)):
                            self.auto_watch = not self.auto_watch
                        if pygame.Rect(300, 260, 260, 32).collidepoint((mx, my)):
                            self.quarantine = not self.quarantine
                        if pygame.Rect(580, 260, 160, 32).collidepoint((mx, my)):
                            p = pick(self.screen, self.font, True)
                            if p:
                                self.watch_path = p
                    else:
                        # scan screen controls
                        if pygame.Rect(20, 20, 130, 34).collidepoint((mx, my)):
                            paused.clear() if paused.is_set() else paused.set()
                        if pygame.Rect(160, 20, 100, 34).collidepoint((mx, my)):
                            stop.set()
                            return
                        if pygame.Rect(275, 20, 100, 34).collidepoint((mx, my)):
                            self.export_report()
                        if pygame.Rect(390, 20, 110, 34).collidepoint((mx, my)):
                            self.quarantine = not self.quarantine
                        if pygame.Rect(510, 20, 110, 34).collidepoint((mx, my)):
                            self.editing_filter = not self.editing_filter
                        # mouse wheel scroll
                        if ev.button == 4:
                            self.scroll = max(0, self.scroll - 22)
                        elif ev.button == 5:
                            self.scroll += 22

            self.screen.fill(BG)

            if not self.started:
                self._draw_start(w, h)
            else:
                self._draw_scan(w, h)

            pygame.display.flip()
            self.clock.tick(60)

    # ---- start screen
    def _draw_start(self, w, h):
        pygame.draw.rect(self.screen, HEADER, (0, 0, w, 70))
        self.text("VirusTotal Scanner", (24, 16), ACCENT, self.font_big)
        self.text("scan files and folders against VirusTotal  ·  press P to pause · E to export · Q to quarantine",
                  (24, 44), MUTED)

        pygame.draw.rect(self.screen, PANEL, (20, 100, w - 40, 145), border_radius=8)
        box = pygame.Rect(40, 122, 24, 24)
        pygame.draw.rect(self.screen, (90, 100, 120), box, 2, border_radius=4)
        if self.sensitive:
            pygame.draw.rect(self.screen, (80, 200, 120), box.inflate(-10, -10), border_radius=2)
        self.text("Contains personal/sensitive files (don't upload anything)", (74, 126), TEXT)
        self.text("unchecked: unknown files are uploaded to VirusTotal and become public", (74, 146), MUTED)

        self.button(pygame.Rect(40, 185, 180, 40), "Choose folder", HEADERS["x-apikey"])
        self.button(pygame.Rect(240, 185, 180, 40), "Choose file", HEADERS["x-apikey"])
        self.text("Auto-watch folder:", (40, 245), MUTED)
        self.button(pygame.Rect(40, 260, 250, 30), f"ON: {self.watch_path or '(none)'}" if self.auto_watch else "OFF",
                    self.auto_watch, ACCENT if self.auto_watch else (80, 84, 98))
        self.text("Quarantine detected:", (310, 245), MUTED)
        self.button(pygame.Rect(310, 260, 250, 30), "ON" if self.quarantine else "OFF", self.quarantine,
                    ACCENT if self.quarantine else (80, 84, 98))
        self.text("Watch path:", (580, 245), MUTED)
        self.button(pygame.Rect(580, 260, 160, 30), "browse...", True, (90, 100, 120))

        if not HEADERS["x-apikey"]:
            self.text("VT_API_KEY is missing in your .env file", (40, 320), STATE_COLORS["bad"])
        else:
            self.text("API key loaded", (40, 320), STATE_COLORS["ok"])

        if LAST_FOLDER:
            self.text(f"Last folder: {LAST_FOLDER}", (40, 345), MUTED)

        self.text("controls:  P pause  ·  E export report  ·  Q toggle quarantine  ·  C clear filter  ·  ESC quit",
                  (40, h - 34), MUTED)

    # ---- scan screen
    def _draw_scan(self, w, h):
        # header
        pygame.draw.rect(self.screen, HEADER, (0, 0, w, 64))
        label = "RESUME" if paused.is_set() else "PAUSE"
        self.button(pygame.Rect(20, 20, 130, 34), label, True, ACCENT if not paused.is_set() else (160, 160, 170))
        self.button(pygame.Rect(160, 20, 100, 34), "STOP", True, STATE_COLORS["bad"])
        self.button(pygame.Rect(275, 20, 100, 34), "EXPORT", True, (160, 120, 255))
        self.button(pygame.Rect(390, 20, 110, 34), f"QUARANTINE {'ON' if self.quarantine else 'OFF'}",
                    True, ACCENT if self.quarantine else (80, 84, 98))
        self.button(pygame.Rect(510, 20, 110, 34), f"FILTER: {self.filter_text or '(none)'}",
                    True, (100, 160, 255) if self.editing_filter else (90, 100, 120))

        # stats cards
        cx = 20
        card_w = 250
        gap = 14
        cards = [
            ("Files found", str(stats["found"]), MUTED),
            ("Scanned", str(stats["done"]), ACCENT),
            ("Detected", str(stats["bad"]), STATE_COLORS["bad"] if stats["bad"] else STATE_COLORS["ok"]),
            ("Watch", "ON" if stats["watching"] else "OFF", ACCENT if stats["watching"] else MUTED),
        ]
        for i, (title, value, color) in enumerate(cards):
            self.card(pygame.Rect(cx, 80, card_w, 88), title, value, color=color)
            cx += card_w + gap

        # progress bar
        pb = pygame.Rect(20, 180, w - 40, 18)
        self.progress_bar(pb, stats["done"], stats["found"])
        finished = stats["walked"] and stats["done"] == stats["found"]
        status = "FINISHED" if finished else ("PAUSED" if paused.is_set() else "scanning...")
        self.text(f"{stats['done']}/{stats['found']} files   detected: {stats['bad']}   {status}",
                  (20, 202), STATE_COLORS["bad"] if stats["bad"] else TEXT)
        if stats["error"]:
            self.text(stats["error"], (20, 222), STATE_COLORS["bad"])

        # filter hint
        self.text("filter rows (type to search) · arrows/wheel scroll", (w - 330, 202), MUTED)

        # file list header
        ly = 250
        self.text("status   file                            path", (20, ly), MUTED)
        self.text("", (w - 300, ly), MUTED)

        # build visible rows
        flt = self.filter_text.lower()
        visible = []
        for r in rows:
            name = os.path.basename(r["path"])
            if flt and flt not in name.lower() and flt not in r["path"].lower():
                continue
            visible.append(r)

        row_h = 24
        start = self.scroll // row_h
        visible_rows = len(visible)
        max_scroll = max(0, (visible_rows - (h - ly - 40) // row_h) * row_h)
        self.scroll = min(self.scroll, max_scroll)

        for i in range(start, min(visible_rows, start + (h - ly - 40) // row_h + 2)):
            r = visible[i]
            y = ly + 26 + (i - start) * row_h - self.scroll
            if y < ly + 26 or y > h - 20:
                continue
            c = self._row_cache(r, w)
            pygame.draw.circle(self.screen, c["state_col"], (34, y + 9), 6)
            self.screen.blit(c["tag_surf"], (54, y - 2))
            self.screen.blit(c["name_surf"], (150, y - 2))
            self.screen.blit(c["path_surf"], (300, y - 2))

        # scrollbar
        if visible_rows > (h - ly - 40) // row_h:
            bx = w - 14
            bh = h - ly - 40
            show = bh * bh // (ly + 26 + visible_rows * row_h - ly - 26)
            by = ly + 26 + (self.scroll / max(max_scroll, 1)) * (bh - show)
            pygame.draw.rect(self.screen, (80, 84, 98), (bx, ly + 26, 8, bh), border_radius=4)
            pygame.draw.rect(self.screen, ACCENT, (bx, by, 8, show), border_radius=4)

        # bottom hint
        self.text("P pause  ·  E export  ·  Q quarantine  ·  C clear filter  ·  ESC quit", (20, h - 28), MUTED)


def main():
    ui = UI()
    try:
        ui.run()
    finally:
        stop.set()
        pygame.quit()


if __name__ == "__main__":
    main()

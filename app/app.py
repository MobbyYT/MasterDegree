#!/usr/bin/env python3
"""Sysmon — настільний застосунок моніторингу ресурсів (точка входу для Sysmon.exe).

Запускає: вбудований агент цього комп'ютера, цикл опитування вузлів, правила сповіщень, Telegram-сповіщувач,
HTTP-сервер вебінтерфейсу та відкриває вікно застосунку (Edge/Chrome у режимі --app або браузер за замовчуванням).
Налаштування зберігаються у <data>/settings.json.
"""
from __future__ import annotations

import argparse, copy, json, logging, logging.handlers, os, shutil, socket, subprocess, sys, tempfile, threading, time, urllib.parse, urllib.request, webbrowser

HERE = os.path.dirname(os.path.abspath(__file__))
for p in (HERE, os.path.join(HERE, "..", "agent"), os.path.join(HERE, "agent")):
    if os.path.isdir(p): sys.path.insert(0, p)

import sysmon_agent as sa
import sysmon_ui as ui
from simhost import SimServer, SimState

VERSION = "1.1"
LOG = logging.getLogger("sysmon")
LOCAL_NAME = "Цей комп'ютер"
PROFILE_PROD_FOR = {"HostDown": 60, "HighCpuUsage": 300, "HighMemoryUsage": 300, "MemoryCritical": 120,
                    "DiskAlmostFull": 600, "DiskSaturated": 600, "NetworkErrors": 600, "HighTemperature": 300, "CpuAnomaly": 300, "TempAnomaly": 300}

DEFAULT_SETTINGS = {
    "version": 1,
    "poll_interval": 2.0,
    "local_agent": {"enabled": True, "port": 9110},
    "demo_mode": False,
    "hosts": [],                                   # [{"name","url","auth"}]
    "rules": {},                                   # {id: {threshold, for_s, enabled}}
    "telegram": {"enabled": False, "token": "", "chat_id": "", "notify_resolved": True},
    "ui": {"port": 8080, "sound": True, "theme": "auto", "exit_on_close": True},
}


def default_data_dir() -> str:
    if os.environ.get("SYSMON_DATA"): return os.environ["SYSMON_DATA"]
    if sys.platform == "win32": return os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "Sysmon")
    return os.path.join(os.path.expanduser("~"), ".sysmon")


def free_port(preferred: int) -> int:
    for port in [preferred] + list(range(preferred + 1, preferred + 50)):
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
            try: s.bind(("127.0.0.1", port)); return port
            except OSError: continue
    raise OSError("немає вільного порту")


def deep_merge(base: dict, patch: dict) -> dict:
    for k, v in patch.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict) and k != "rules": deep_merge(base[k], v)
        else: base[k] = v
    return base


class TelegramNotifier:
    """Надсилає події firing/resolved у Telegram (Bot API). api_base можна підмінити для тестів."""
    def __init__(self, get_cfg, api_base="https://api.telegram.org"):
        self.get_cfg, self.api_base = get_cfg, api_base
        self.log = []                                  # останні результати: (час, ok, повідомлення)

    @staticmethod
    def format(ev: dict) -> str:
        tag = "✅ ВІДНОВЛЕНО" if ev["state"] == "resolved" else ("🔴 КРИТИЧНО" if ev["severity"] == "critical" else "🟠 УВАГА")
        return f"{tag}\n{ev['summary']}"

    def __call__(self, ev: dict):
        cfg = self.get_cfg()
        if not (cfg["enabled"] and cfg["token"] and cfg["chat_id"]): return
        if ev["state"] == "resolved" and not cfg.get("notify_resolved", True): return
        threading.Thread(target=self.send, args=(self.format(ev),), daemon=True).start()

    def send(self, text: str):
        cfg = self.get_cfg()
        try:
            data = urllib.parse.urlencode({"chat_id": cfg["chat_id"], "text": text}).encode()
            with urllib.request.urlopen(f"{self.api_base}/bot{cfg['token']}/sendMessage", data, timeout=10) as r:
                ok = bool(json.load(r).get("ok")); msg = "надіслано" if ok else "відхилено сервером"
        except Exception as exc:
            ok, msg = False, str(exc).replace(cfg["token"], "***")[:160]
        self.log.append((time.time(), ok, msg)); del self.log[:-20]
        return ok, msg


class AppController:
    def __init__(self, data_dir: str, api_base="https://api.telegram.org"):
        self.data_dir = data_dir; os.makedirs(data_dir, exist_ok=True)
        self.path = os.path.join(data_dir, "settings.json")
        self.settings = self._load()
        self.lock = threading.RLock()
        self.engine = ui.AlertEngine()
        self.notifier = TelegramNotifier(lambda: self.settings["telegram"], api_base)
        self.engine.listeners.append(self.notifier)
        self.mon = ui.Monitor([], interval=self.settings["poll_interval"], engine=self.engine)
        self.mon.app = self
        self.local_srv = None; self.sims = {}; self.http = None; self.port = None
        self.stop_event = threading.Event(); self.closing_at = None
        self._apply_rules()

    # ---------------- налаштування
    def _load(self) -> dict:
        st = copy.deepcopy(DEFAULT_SETTINGS)
        try:
            with open(self.path, encoding="utf-8") as fh: deep_merge(st, json.load(fh))
        except FileNotFoundError: pass
        except Exception: LOG.exception("settings.json пошкоджено — використано типові значення")
        return st

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh: json.dump(self.settings, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)

    def get_settings(self) -> dict:
        with self.lock:
            st = copy.deepcopy(self.settings)
            st["rules"] = {r["id"]: dict(threshold=r["threshold"], for_s=r["for_s"], enabled=r.get("enabled", True)) for r in self.engine.rules}
            tg = st["telegram"]; tg["token_set"] = bool(tg["token"]); tg["token"] = ""
            return st

    def info(self):
        return dict(app="sysmon", version=VERSION, data_dir=self.data_dir, port=self.port, platform=sys.platform,
                    python=sys.version.split()[0], uptime_s=round(time.time() - self.mon.started),
                    notifications=[dict(t=t, ok=ok, msg=m) for t, ok, m in self.notifier.log[-5:]])

    def _apply_rules(self):
        for rid, v in self.settings["rules"].items():
            self.engine.set_rule(rid, v.get("threshold"), v.get("for_s"), v.get("enabled"))

    def rules_changed(self):
        with self.lock:
            self.settings["rules"] = {r["id"]: dict(threshold=r["threshold"], for_s=r["for_s"], enabled=r.get("enabled", True)) for r in self.engine.rules}
            self._save()

    def update_settings(self, patch: dict) -> dict:
        with self.lock:
            new = copy.deepcopy(self.settings)
            patch = copy.deepcopy(patch)
            tg = patch.get("telegram")
            if tg is not None and not tg.get("token"): tg.pop("token", None)           # порожній токен = не змінювати
            if tg is not None and tg.pop("clear_token", False): tg["token"] = ""
            if "hosts" in patch: new["hosts"] = patch.pop("hosts")
            rules = patch.pop("rules", None)
            deep_merge(new, patch)
            self._validate(new)
            if rules:
                for rid, v in rules.items():
                    if not self.engine.set_rule(rid, v.get("threshold"), v.get("for_s"), v.get("enabled")): raise ValueError(f"невідоме правило {rid}")
                new["rules"] = {r["id"]: dict(threshold=r["threshold"], for_s=r["for_s"], enabled=r.get("enabled", True)) for r in self.engine.rules}
            self.settings = new; self._save()
            self.mon.interval = float(new["poll_interval"])
            self.reconcile()
        return self.get_settings()

    @staticmethod
    def _validate(st):
        if not 0.5 <= float(st["poll_interval"]) <= 60: raise ValueError("інтервал опитування: від 0,5 до 60 с")
        for key in ("local_agent", "ui"):
            if not 1024 <= int(st[key]["port"]) <= 65535: raise ValueError("порт має бути в межах 1024–65535")
        seen = set()
        for h in st["hosts"]:
            h["name"] = str(h.get("name", "")).strip(); h["url"] = str(h.get("url", "")).strip(); h["auth"] = str(h.get("auth", "") or "")
            if not h["name"]: raise ValueError("назва вузла не може бути порожньою")
            if h["name"] in seen or h["name"] == LOCAL_NAME: raise ValueError(f"назва «{h['name']}» вже використовується")
            if not h["url"].startswith(("http://", "https://")): raise ValueError("адреса вузла має починатися з http:// або https://")
            seen.add(h["name"])

    # ---------------- вузли
    def reconcile(self):
        """Приводить список вузлів моніторингу у відповідність до налаштувань."""
        st = self.settings; mon = self.mon
        # вбудований агент
        want_local = st["local_agent"]["enabled"]
        if want_local and (self.local_srv is None or self.local_srv[1] != st["local_agent"]["port"]):
            self._stop_local()
            cfg = sa.load_config(None); cfg.update(listen_address="127.0.0.1", listen_port=int(st["local_agent"]["port"]))
            try:
                srv, _ = sa.build_server(cfg); threading.Thread(target=srv.serve_forever, daemon=True).start()
                self.local_srv = (srv, int(st["local_agent"]["port"]))
            except OSError as exc:
                LOG.error("не вдалося запустити вбудований агент: %s", exc); self.local_srv = None
        if not want_local: self._stop_local()
        if self.local_srv and LOCAL_NAME not in mon.hosts:
            mon.add_host(ui.Host(LOCAL_NAME, f"http://127.0.0.1:{self.local_srv[1]}/metrics"))
            mon.controls[LOCAL_NAME] = {"stress": ("Навантажити CPU (30 с)", lambda: ui.local_stress(30))}
        if not self.local_srv and LOCAL_NAME in mon.hosts: mon.remove_host(LOCAL_NAME)
        # демо-вузли
        if st["demo_mode"] and not self.sims: self._start_demo()
        if not st["demo_mode"] and self.sims: self._stop_demo()
        # користувацькі вузли
        want = {h["name"]: h for h in st["hosts"]}
        for name in [n for n, h in mon.hosts.items() if getattr(h, "user", False) and (n not in want or want[n]["url"] != h.url or (want[n]["auth"] or None) != h.auth)]:
            mon.remove_host(name)
        for name, h in want.items():
            if name not in mon.hosts:
                nh = ui.Host(name, h["url"], h["auth"] or None); nh.user = True; mon.add_host(nh)

    def _stop_local(self):
        if self.local_srv:
            try: self.local_srv[0].shutdown(); self.local_srv[0].server_close()
            except Exception: pass
            self.local_srv = None

    def _start_demo(self):
        def mk(name, sim, fault_buttons):
            port = free_port(9200 + len(self.sims)); srv = SimServer(sim, port); srv.start(); self.sims[name] = srv
            ctl = {a: (lab, (lambda f=f: (srv.start(), sim.trigger(f)))) for a, (lab, f) in fault_buttons.items()}
            ctl["kill"] = ("Імітувати відмову вузла", srv.stop); ctl["start"] = ("Відновити вузол", srv.start)
            h = ui.Host(name, f"http://127.0.0.1:{port}/metrics"); h.demo = True
            self.mon.add_host(h); self.mon.controls[name] = ctl
        mk("web-01 (демо)", SimState("web-01", base_cpu=0.24, base_mem=0.52, net_mbit=18, seed=3),
           {"cpu_spike": ("Пік навантаження CPU", "cpu_spike"), "net_errors": ("Помилки мережі", "net_errors")})
        mk("db-01 (демо)", SimState("db-01", base_cpu=0.38, base_mem=0.63, data_used=0.66, net_mbit=7, seed=7),
           {"memory_leak": ("Витік пам'яті", "memory_leak"), "disk_fill": ("Заповнення диска", "disk_fill")})

    def _stop_demo(self):
        for name, srv in list(self.sims.items()):
            srv.stop(); self.mon.remove_host(name)
        self.sims.clear()

    def test_notification(self):
        tg = self.settings["telegram"]
        if not (tg["token"] and tg["chat_id"]): return {"ok": False, "message": "вкажіть токен бота та chat_id і збережіть налаштування"}
        ok, msg = self.notifier.send("Sysmon: тестове повідомлення. Сповіщення налаштовано правильно.")
        return {"ok": ok, "message": msg}

    # ---------------- життєвий цикл
    def start(self, port: int | None = None, serve_http=True):
        self.reconcile()
        threading.Thread(target=self.mon.run, daemon=True).start()
        self.port = port or free_port(int(self.settings["ui"]["port"]))
        if serve_http:
            self.http = ui.serve(self.mon, "127.0.0.1", self.port)
            threading.Thread(target=self.http.serve_forever, daemon=True).start()
        threading.Thread(target=self._watchdog, daemon=True).start()

    def note_closing(self): self.closing_at = time.time()

    def _watchdog(self):
        """Завершує застосунок, коли вікно закрито: або сигнал pagehide + 6 с без нових запитів, або 150 с тиші."""
        while not self.stop_event.wait(1.0):
            if not self.settings["ui"]["exit_on_close"]: continue
            last = self.mon.last_request
            if last is None: continue
            if self.closing_at and last < self.closing_at and time.time() - self.closing_at > 6: self.quit(); return
            if time.time() - last > 150: self.quit(); return

    def quit(self):
        LOG.info("завершення роботи"); self.stop_event.set(); self.mon.stop()
        self._stop_demo(); self._stop_local()
        if self.http:
            try: self.http.shutdown()
            except Exception: pass


def find_browser():
    cands = []
    if sys.platform == "win32":
        for env in ("ProgramFiles(x86)", "ProgramFiles", "LocalAppData"):
            base = os.environ.get(env)
            if base:
                cands += [os.path.join(base, r"Microsoft\Edge\Application\msedge.exe"), os.path.join(base, r"Google\Chrome\Application\chrome.exe")]
    else:
        cands = [shutil.which(n) for n in ("google-chrome", "chromium", "chromium-browser", "microsoft-edge")]
    return next((c for c in cands if c and os.path.exists(c)), None)


def open_window(url: str, data_dir: str):
    exe = find_browser()
    if exe:
        try:
            subprocess.Popen([exe, f"--app={url}", f"--user-data-dir={os.path.join(data_dir, 'window')}", "--window-size=1500,950",
                              "--no-first-run", "--no-default-browser-check"])
            return
        except OSError: LOG.exception("не вдалося відкрити вікно застосунку")
    webbrowser.open(url)


def existing_instance(port: int):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/info", timeout=1) as r: return json.load(r).get("app") == "sysmon"
    except Exception: return False


def setup_logging(data_dir):
    h = logging.handlers.RotatingFileHandler(os.path.join(data_dir, "sysmon.log"), maxBytes=500_000, backupCount=2, encoding="utf-8")
    logging.basicConfig(level=logging.INFO, handlers=[h], format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if sys.stdout is None: sys.stdout = open(os.devnull, "w")       # pythonw: немає консолі
    if sys.stderr is None: sys.stderr = open(os.devnull, "w")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Sysmon — моніторинг ресурсів")
    ap.add_argument("--data"); ap.add_argument("--port", type=int); ap.add_argument("--demo", action="store_true")
    ap.add_argument("--no-window", action="store_true"); ap.add_argument("--console", action="store_true", help="виводити журнал у консоль")
    a = ap.parse_args(argv)
    data = a.data or default_data_dir(); os.makedirs(data, exist_ok=True)
    setup_logging(data)
    if a.console: logging.getLogger().addHandler(logging.StreamHandler(sys.stderr))
    ctl = AppController(data)
    if a.demo: ctl.settings["demo_mode"] = True
    pref = a.port or int(ctl.settings["ui"]["port"])
    if existing_instance(pref):
        LOG.info("застосунок уже запущено — відкриваю вікно"); open_window(f"http://127.0.0.1:{pref}/", data); return 0
    ctl.start(port=free_port(pref))
    url = f"http://127.0.0.1:{ctl.port}/"
    LOG.info("Sysmon %s: %s (дані: %s)", VERSION, url, data)
    if a.console: print(f"Sysmon: {url}  (Ctrl+C — зупинити)")
    if not a.no_window: open_window(url, data)
    try: ctl.stop_event.wait()
    except KeyboardInterrupt: ctl.quit()
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Sysmon Dashboard — графічний інтерфейс системи моніторингу.

Опитує агентів sysmon-agent (/metrics), обчислює показники використання/насичення/помилок (USE),
зберігає коротку історію, виконує правила сповіщень (pending → firing → resolved) і віддає
вебінтерфейс та JSON API. Працює без Prometheus — як автономна «панель оператора».
"""
from __future__ import annotations

import argparse, collections, json, logging, os, subprocess, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import urllib.error, urllib.parse
from urllib.parse import urlparse, parse_qs

from prometheus_client.parser import text_string_to_metric_families

LOG = logging.getLogger("sysmon-ui")
STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
HISTORY_POINTS = 300          # 300 точок × 2 с = 10 хв

# Пороги — ті самі, що в server/prometheus/rules/sysmon.rules.yml; for_s зменшено для наочності демонстрації
DEFAULT_RULES = [
    dict(id="HostDown",      name="Вузол недоступний",        metric="down",      op=">=", threshold=1,  for_s=6,  severity="critical", unit=""),
    dict(id="HighCpuUsage",  name="Високе навантаження CPU",  metric="cpu",       op=">",  threshold=90, for_s=20, severity="warning",  unit="%"),
    dict(id="HighMemoryUsage",    name="Висока зайнятість пам'яті", metric="mem",      op=">",  threshold=90, for_s=20, severity="warning",  unit="%"),
    dict(id="MemoryCritical",name="Критичний дефіцит пам'яті", metric="mem",      op=">",  threshold=95, for_s=10, severity="critical", unit="%"),
    dict(id="DiskAlmostFull",name="Диск майже заповнений",    metric="fs_max",    op=">",  threshold=90, for_s=20, severity="warning",  unit="%"),
    dict(id="DiskSaturated", name="Диск насичений",           metric="disk_busy", op=">",  threshold=90, for_s=20, severity="warning",  unit="%"),
    dict(id="NetworkErrors", name="Помилки мережі",           metric="net_err",   op=">",  threshold=0,  for_s=20, severity="warning",  unit="пак/с"),
    dict(id="HighTemperature", name="Висока температура",     metric="temp_max",  op=">",  threshold=85, for_s=20, severity="warning",  unit="°C"),
    dict(id="CpuAnomaly",    name="Аномалія навантаження CPU", metric="cpu_z",     op=">",  threshold=3,  for_s=10, severity="info",    unit="σ"),
    dict(id="TempAnomaly",   name="Аномалія температури CPU", metric="temp_cpu_z", op=">",  threshold=3,  for_s=10, severity="info",    unit="σ"),
]
SUPPRESSED_BY_DOWN = True    # аналог inhibit-правила Alertmanager


# ----------------------------------------------------------------------------- розбір та обчислення
def parse_metrics(text: str) -> dict:
    out: dict = {}
    for fam in text_string_to_metric_families(text):
        for s in fam.samples:
            out.setdefault(s.name, []).append((s.labels, s.value))
    return out


def _sum(m, name, **flt):
    return sum(v for l, v in m.get(name, []) if all(l.get(k) == x for k, x in flt.items()))


def zscore(history, key, value, recent=15, min_points=30, floor=1.0):
    """|z| поточного значення відносно базової лінії: точок історії, старших за останні `recent` (щоб сплеск не завищував σ).
    Якщо даних замало або σ < floor (рівний ряд) — None."""
    base = [p[key] for p in list(history)[:-recent] if p.get(key) is not None]
    if value is None or len(base) < min_points: return None
    mean = sum(base) / len(base); sd = (sum((x - mean) ** 2 for x in base) / len(base)) ** 0.5
    return None if sd < floor else abs(value - mean) / sd


def _guess_kind(sensor: str) -> str:
    """Тип датчика за назвою — для старих агентів, які не віддають мітку kind."""
    n = sensor.lower()
    if any(k in n for k in ("gpu", "nvidia", "radeon")): return "gpu"
    if any(k in n for k in ("nvme", "ssd", "hdd", "disk", "drivetemp")): return "disk"
    if any(k in n for k in ("cpu", "core", "k10temp", "package")): return "cpu"
    return "other"


def derive(prev: dict | None, cur: dict) -> dict:
    """Обчислює відображувані показники. prev/cur: {'t':..., 'm':parsed}. Швидкості — за різницею лічильників."""
    m = cur["m"]
    total = _sum(m, "sysmon_memory_total_bytes")
    avail = _sum(m, "sysmon_memory_available_bytes")
    v: dict = {
        "mem": round(100 * (1 - avail / total), 2) if total else None,
        "mem_total": total, "mem_avail": avail,
        "swap_used": _sum(m, "sysmon_swap_used_bytes"),
        "load1": next((val for l, val in m.get("sysmon_load_average", []) if l.get("period") == "1m"), None),
        "load5": next((val for l, val in m.get("sysmon_load_average", []) if l.get("period") == "5m"), None),
        "procs": _sum(m, "sysmon_processes"),
        "ncpu": len({l["cpu"] for l, _ in m.get("sysmon_cpu_seconds_total", [])}),
        "scrape_ms": 1000 * _sum(m, "sysmon_scrape_duration_seconds"),
        "failed_collectors": [l["collector"] for l, val in m.get("sysmon_collector_success", []) if val == 0],
    }
    temps = [dict(sensor=l.get("sensor", "?"), kind=l.get("kind") or _guess_kind(l.get("sensor", "")), value=round(val, 1))
             for l, val in m.get("sysmon_temperature_celsius", [])]
    v["temps"] = sorted(temps, key=lambda t: -t["value"])
    v["temp_max"] = max((t["value"] for t in temps), default=None)
    for kind in ("cpu", "gpu", "disk"):
        v["temp_" + kind] = max((t["value"] for t in temps if t["kind"] == kind), default=None)
    # файлові системи
    fs = []
    sizes = {l["mountpoint"]: val for l, val in m.get("sysmon_filesystem_size_bytes", [])}
    for l, avail_b in m.get("sysmon_filesystem_avail_bytes", []):
        size = sizes.get(l["mountpoint"])
        if size:
            fs.append(dict(mount=l["mountpoint"], fstype=l.get("fstype", ""), size=size, used_pct=round(100 * (1 - avail_b / size), 1)))
    v["fs"] = fs
    if fs:
        worst = max(fs, key=lambda f: f["used_pct"]); v["fs_max"] = worst["used_pct"]; v["fs_max_mount"] = worst["mount"]
    else:
        v["fs_max"] = None
    v.update(cpu=None, disk_busy=None, disk_read=None, disk_write=None, net_rx=None, net_tx=None,
             net_err=None, swap_in=None, swap_out=None)
    if prev:
        dt = cur["t"] - prev["t"]
        pm = prev["m"]
        if dt > 0:
            d = lambda name, **f: (_sum(m, name, **f) - _sum(pm, name, **f))
            modes = {l["mode"] for l, _ in m.get("sysmon_cpu_seconds_total", [])}
            tot = sum(d("sysmon_cpu_seconds_total", mode=x) for x in modes)
            if tot > 0:
                v["cpu"] = round(max(0.0, 100 * (1 - d("sysmon_cpu_seconds_total", mode="idle") / tot)), 2)
            io_name = "sysmon_disk_io_time_seconds_total"
            if not m.get(io_name): io_name = "sysmon_disk_io_time_approx_seconds_total"     # Windows: наближення за read_time+write_time
            devs = {l["device"] for l, _ in m.get(io_name, [])}
            if devs:
                v["disk_busy"] = round(min(100.0, max(100 * d(io_name, device=x) / dt for x in devs)), 1)
            v["disk_read"] = max(0.0, d("sysmon_disk_read_bytes_total") / dt)
            v["disk_write"] = max(0.0, d("sysmon_disk_written_bytes_total") / dt)
            v["net_rx"] = max(0.0, 8 * d("sysmon_network_receive_bytes_total") / dt)   # біт/с
            v["net_tx"] = max(0.0, 8 * d("sysmon_network_transmit_bytes_total") / dt)
            v["net_err"] = max(0.0, (d("sysmon_network_receive_errors_total") + d("sysmon_network_receive_drops_total")) / dt)
            v["swap_in"] = max(0.0, d("sysmon_swap_in_bytes_total") / dt)
            v["swap_out"] = max(0.0, d("sysmon_swap_out_bytes_total") / dt)
    return v


# ----------------------------------------------------------------------------- правила сповіщень
class AlertEngine:
    def __init__(self, rules=None, clock=time.time):
        self.rules = [dict(enabled=True, **r) for r in (rules or DEFAULT_RULES)]
        self.listeners = []                        # функції f(event) — наприклад, Telegram-сповіщувач
        self.clock = clock
        self.state: dict = {}                       # (host, rule_id) -> dict(status, since, value)
        self.events: collections.deque = collections.deque(maxlen=300)
        self.lock = threading.Lock()

    @staticmethod
    def _cmp(op, val, thr):
        return val > thr if op == ">" else val >= thr if op == ">=" else val < thr

    def evaluate(self, host: str, values: dict) -> None:
        now = self.clock()
        with self.lock:
            down = values.get("down") == 1
            for r in self.rules:
                key = (host, r["id"])
                st = self.state.get(key) or dict(status="inactive", since=None, value=None)
                val = values.get(r["metric"])
                active = r.get("enabled", True) and val is not None and self._cmp(r["op"], val, r["threshold"])
                if SUPPRESSED_BY_DOWN and down and r["id"] != "HostDown":
                    active = False                  # похідні сповіщення приглушено
                if active:
                    st["value"] = val
                    if st["status"] == "inactive":
                        st.update(status="pending", since=now)
                    if st["status"] == "pending" and now - st["since"] >= r["for_s"]:
                        st.update(status="firing", fired_at=now)
                        self._emit(dict(t=now, host=host, rule=r["id"], name=r["name"], severity=r["severity"],
                                        state="firing", value=val, unit=r["unit"],
                                        summary=self._summary(r, host, values)))
                else:
                    if st["status"] == "firing":
                        self._emit(dict(t=now, host=host, rule=r["id"], name=r["name"], severity=r["severity"],
                                        state="resolved", value=st.get("value"), unit=r["unit"],
                                        summary=f"{r['name']}: {host} — відновлено"))
                    st.update(status="inactive", since=None)
                self.state[key] = st

    def _emit(self, ev):
        self.events.appendleft(ev)
        for fn in self.listeners:
            try: fn(ev)
            except Exception: LOG.exception("listener")

    def forget_host(self, host):
        with self.lock:
            for k in [k for k in self.state if k[0] == host]: del self.state[k]

    @staticmethod
    def _summary(r, host, values):
        v = values.get(r["metric"])
        if r["id"] == "HostDown":
            return f"{host}: агент не відповідає"
        extra = f" ({values.get('fs_max_mount')})" if r["metric"] == "fs_max" else ""
        return f"{r['name']}: {host}{extra} — {v:.1f}{r['unit']} (поріг {r['threshold']}{r['unit']})"

    def active(self):
        with self.lock:
            rules = {r["id"]: r for r in self.rules}
            out = []
            for (host, rid), st in self.state.items():
                if st["status"] in ("pending", "firing"):
                    r = rules[rid]
                    out.append(dict(host=host, rule=rid, name=r["name"], severity=r["severity"], status=st["status"],
                                    value=st["value"], unit=r["unit"], since=st["since"], for_s=r["for_s"]))
            return sorted(out, key=lambda a: (a["status"] != "firing", a["severity"] != "critical", a["host"]))

    def host_level(self, host):
        lvl = "ok"
        for a in self.active():
            if a["host"] == host and a["status"] == "firing":
                if a["severity"] == "critical": return "critical"
                lvl = "warning"
        return lvl

    def set_rule(self, rid, threshold=None, for_s=None, enabled=None):
        with self.lock:
            for r in self.rules:
                if r["id"] == rid:
                    if threshold is not None: r["threshold"] = float(threshold)
                    if for_s is not None: r["for_s"] = max(0.0, float(for_s))
                    if enabled is not None: r["enabled"] = bool(enabled)
                    return True
        return False


# ----------------------------------------------------------------------------- опитування вузлів
class Host:
    def __init__(self, name, url, auth=None):
        self.name, self.url, self.auth = name, url, auth
        self.prev = None
        self.last: dict = {}
        self.fail = 0
        self.up = False
        self.hist: collections.deque = collections.deque(maxlen=HISTORY_POINTS)
        self.last_error = ""
        self.proc_cache = None           # (час, відповідь /processes)


class Monitor:
    def __init__(self, hosts, interval=2.0, engine=None, controls=None, fetch=None):
        self.hosts = {h.name: h for h in hosts}
        self.interval = interval
        self.engine = engine or AlertEngine()
        self.controls = controls or {}      # host -> {action_id: (label, callable)}
        self.fetch = fetch or self._http_fetch
        self.fetch_json = self._http_fetch_json
        self._stop = threading.Event()
        self.started = time.time()
        self.last_request = None            # час останнього запиту від вебсторінки (heartbeat)
        self.app = None                     # контролер застосунку (налаштування, сповіщення) — див. app.py

    @staticmethod
    def _http_fetch(host: Host) -> str:
        req = urllib.request.Request(host.url)
        if host.auth:
            import base64
            req.add_header("Authorization", "Basic " + base64.b64encode(host.auth.encode()).decode())
        with urllib.request.urlopen(req, timeout=2) as r:
            return r.read().decode()

    @staticmethod
    def _http_fetch_json(url: str, auth: str | None):
        req = urllib.request.Request(url)
        if auth:
            import base64
            req.add_header("Authorization", "Basic " + base64.b64encode(auth.encode()).decode())
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read().decode("utf-8"))

    def processes(self, name):
        """Топ процесів за пристроями для вузла (запит до ендпоінта /processes агента, кеш 1,5 с). None — вузла немає."""
        h = self.hosts.get(name)
        if h is None: return None
        if not h.up: return dict(error="вузол недоступний")
        now = time.time()
        if h.proc_cache and now - h.proc_cache[0] < 1.5: return h.proc_cache[1]
        u = urlparse(h.url); path = u.path.rstrip("/")
        path = (path[:-len("/metrics")] if path.endswith("/metrics") else path) + "/processes"
        try:
            data = self.fetch_json(u._replace(path=path).geturl(), h.auth)
        except urllib.error.HTTPError as exc:
            data = dict(error="агент цього вузла не підтримує перегляд процесів — оновіть sysmon-agent" if exc.code == 404
                        else f"агент відповів: HTTP {exc.code}")
        except Exception as exc:
            data = dict(error=f"не вдалося отримати процеси: {str(exc)[:100]}")
        h.proc_cache = (now, data)
        return data

    def poll_once(self):
        for h in list(self.hosts.values()):
            now = time.time()
            try:
                cur = dict(t=now, m=parse_metrics(self.fetch(h)))
                vals = derive(h.prev, cur)
                h.prev, h.fail, h.up, h.last_error = cur, 0, True, ""
                vals["down"] = 0
                vals["cpu_z"] = zscore(h.hist, "cpu", vals.get("cpu"), floor=1.0)
                vals["temp_cpu_z"] = zscore(h.hist, "temp_cpu", vals.get("temp_cpu"), floor=0.5)
                h.last = vals
                h.hist.append(dict(t=now, **{k: vals.get(k) for k in
                    ("cpu", "mem", "load1", "disk_busy", "disk_read", "disk_write", "net_rx", "net_tx", "net_err", "fs_max", "swap_used", "procs", "temp_max", "temp_cpu", "temp_gpu", "temp_disk", "cpu_z")}))
            except Exception as exc:
                h.fail += 1; h.last_error = str(exc)[:120]
                h.prev = None                       # після розриву швидкості обчислюються наново
                if h.fail >= 2:
                    h.up = False
                vals = {"down": 1 if h.fail >= 2 else 0}
            self.engine.evaluate(h.name, vals if not h.up else h.last)

    def run(self):
        while not self._stop.is_set():
            t0 = time.time()
            try: self.poll_once()
            except Exception: LOG.exception("помилка циклу опитування")
            self._stop.wait(max(0.0, self.interval - (time.time() - t0)))

    def stop(self): self._stop.set()

    def add_host(self, host: Host):
        if host.name in self.hosts: raise ValueError("вузол з такою назвою вже існує")
        if not host.url.startswith(("http://", "https://")): raise ValueError("адреса має починатися з http:// або https://")
        self.hosts[host.name] = host

    def remove_host(self, name):
        self.hosts.pop(name, None); self.controls.pop(name, None); self.engine.forget_host(name)

    # --- відповіді API
    def state(self):
        hosts = []
        for h in list(self.hosts.values()):
            level = "down" if not h.up else self.engine.host_level(h.name)
            if not h.up and h.fail < 2 and not h.last: level = "unknown"
            hosts.append(dict(name=h.name, url=h.url, up=h.up, level=level, error=h.last_error, last=h.last,
                              actions=[dict(id=a, label=lab) for a, (lab, _) in self.controls.get(h.name, {}).items()]))
        return dict(now=time.time(), interval=self.interval, hosts=hosts, alerts=self.engine.active(), rules=self.engine.rules)

    def history(self, name):
        h = self.hosts.get(name)
        return list(h.hist) if h else None

    def control(self, host, action):
        ctl = self.controls.get(host, {}).get(action)
        if not ctl: return False
        ctl[1](); return True


# ----------------------------------------------------------------------------- HTTP
HISTORY_COLUMNS = ("cpu", "mem", "load1", "disk_busy", "disk_read", "disk_write", "net_rx", "net_tx", "net_err", "fs_max", "swap_used", "procs", "temp_max", "temp_cpu", "temp_gpu", "temp_disk", "cpu_z")


def history_csv(hist) -> str:
    """CSV (роздільник «;», кома як десятковий знак — зручно для українського Excel) з історією вузла."""
    lines = ["час;" + ";".join(HISTORY_COLUMNS)]
    for p in hist:
        row = [time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(p["t"]))]
        row += ["" if p.get(c) is None else f"{p[c]:.2f}".replace(".", ",") for c in HISTORY_COLUMNS]
        lines.append(";".join(row))
    return "\r\n".join(lines) + "\r\n"


def make_handler(mon: Monitor):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def _send(self, body: bytes, ctype="application/json; charset=utf-8", code=200, extra=None):
            self.send_response(code); self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body))); self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items(): self.send_header(k, v)
            self.end_headers(); self.wfile.write(body)

        def _json(self, obj, code=200):
            self._send(json.dumps(obj, ensure_ascii=False).encode(), code=code)

        def do_GET(self):
            u = urlparse(self.path); q = parse_qs(u.query)
            if u.path.startswith("/api/") and u.path != "/api/info": mon.last_request = time.time()   # heartbeat вкладки
            if u.path == "/api/state": return self._json(mon.state())
            if u.path == "/api/ping": return self._json({"ok": True})
            if u.path == "/api/history":
                data = mon.history((q.get("host") or [""])[0])
                return self._json(data if data is not None else {"error": "unknown host"}, 200 if data is not None else 404)
            if u.path == "/api/events": return self._json(list(mon.engine.events)[:100])
            if u.path == "/api/processes":
                data = mon.processes((q.get("host") or [""])[0])
                return self._json(data if data is not None else {"error": "unknown host"}, 200 if data is not None else 404)
            if u.path == "/api/export":
                name = (q.get("host") or [""])[0]; data = mon.history(name)
                if data is None: return self._json({"error": "unknown host"}, 404)
                ascii_name = "".join(c if c.isascii() and (c.isalnum() or c in "-_") else "_" for c in name).strip("_") or "host"
                utf_name = urllib.parse.quote(f"sysmon_{name}.csv")
                return self._send(b"\xef\xbb\xbf" + history_csv(data).encode(), "text/csv; charset=utf-8",
                                  extra={"Content-Disposition": f"attachment; filename=\"sysmon_{ascii_name}.csv\"; filename*=UTF-8''{utf_name}"})
            if mon.app and u.path == "/api/settings": return self._json(mon.app.get_settings())
            if mon.app and u.path == "/api/info": return self._json(mon.app.info())
            if u.path in ("/", "/index.html"):
                with open(os.path.join(STATIC, "index.html"), "rb") as fh: body = fh.read()
                return self._send(body, "text/html; charset=utf-8")
            self._json({"error": "not found"}, 404)

        def do_POST(self):
            u = urlparse(self.path)
            n = int(self.headers.get("Content-Length") or 0)
            try: data = json.loads(self.rfile.read(n) or b"{}")
            except ValueError: return self._json({"error": "bad json"}, 400)
            if u.path == "/api/rules":
                ok = mon.engine.set_rule(data.get("id"), data.get("threshold"), data.get("for_s"), data.get("enabled"))
                if ok and mon.app: mon.app.rules_changed()
                return self._json({"ok": ok}, 200 if ok else 404)
            if u.path == "/api/control":
                ok = mon.control(data.get("host"), data.get("action"))
                return self._json({"ok": ok}, 200 if ok else 404)
            if mon.app:
                try:
                    if u.path == "/api/settings": return self._json(mon.app.update_settings(data))
                    if u.path == "/api/notify/test": return self._json(mon.app.test_notification())
                    if u.path == "/api/closing": mon.app.note_closing(); return self._json({"ok": True})
                    if u.path == "/api/quit":
                        self._json({"ok": True}); threading.Thread(target=mon.app.quit, daemon=True).start(); return
                except ValueError as exc:
                    return self._json({"ok": False, "error": str(exc)}, 400)
            self._json({"error": "not found"}, 404)
    return H


def serve(mon: Monitor, host="127.0.0.1", port=8080):
    srv = ThreadingHTTPServer((host, port), make_handler(mon)); srv.daemon_threads = True
    return srv


def local_stress(seconds=30):
    code = f"import time\ne=time.time()+{seconds}\nwhile time.time()<e: pass"
    flags = 0x08000000 if sys.platform == "win32" else 0          # CREATE_NO_WINDOW
    for _ in range(os.cpu_count() or 1):
        subprocess.Popen([sys.executable, "-c", code], creationflags=flags)


def main(argv=None):
    import yaml
    ap = argparse.ArgumentParser(description="Sysmon Dashboard")
    ap.add_argument("-c", "--config", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui_config.yml"))
    ap.add_argument("--port", type=int); ap.add_argument("--bind")
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    cfg = yaml.safe_load(open(a.config, encoding="utf-8")) or {}
    hosts = [Host(h["name"], h["url"], h.get("auth")) for h in cfg.get("hosts", [])]
    mon = Monitor(hosts, interval=float(cfg.get("poll_interval_seconds", 2)))
    threading.Thread(target=mon.run, daemon=True).start()
    port = a.port or int(cfg.get("listen_port", 8080)); bind = a.bind or cfg.get("listen_address", "127.0.0.1")
    LOG.info("Sysmon Dashboard: http://%s:%s", bind, port)
    try: serve(mon, bind, port).serve_forever()
    except KeyboardInterrupt: pass


if __name__ == "__main__":
    main()

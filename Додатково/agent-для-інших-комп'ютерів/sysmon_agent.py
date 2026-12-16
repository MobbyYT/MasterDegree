#!/usr/bin/env python3
"""sysmon-agent: легкий кросплатформний агент моніторингу ресурсів (Linux / Windows).

Модель роботи: «збір на запит» (pull). Дані зчитуються з ОС через psutil лише тоді,
коли Prometheus звертається до /metrics; результат кешується на TTL секунд.
Кожен колектор ізольований: збій одного не зупиняє агента, а стан фіксується
службовою метрикою sysmon_collector_success{collector=...}.
"""
from __future__ import annotations

import argparse
import base64
import hmac
import ipaddress
import json
import logging
import os
import platform
import re
import shutil
import ssl
import subprocess
import sys
import threading
import time
from typing import Callable, Iterable
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server
from socketserver import ThreadingMixIn

import psutil
import yaml
from prometheus_client import CollectorRegistry, make_wsgi_app
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily

LOG = logging.getLogger("sysmon-agent")
IS_WINDOWS = platform.system() == "Windows"

DEFAULT_CONFIG = {
    "listen_address": "0.0.0.0",
    "listen_port": 9110,
    "cache_ttl_seconds": 1.0,
    "allowed_networks": [],          # порожньо = без обмеження за адресою
    "basic_auth": {"username": "", "password_file": ""},
    "tls": {"cert_file": "", "key_file": ""},
    "collectors": {
        "cpu": True, "load": True, "memory": True, "swap": True,
        "filesystem": True, "disk": True, "network": True,
        "temperature": True, "processes": True,
        "process_details": True,     # /processes: хто саме навантажує CPU, пам'ять, диск, мережу
    },
    "process_top_n": 5,
    "temperature_refresh_seconds": 15.0,   # Windows: як часто опитувати датчики (PowerShell повільний)
    "filesystem_exclude_types": [
        "tmpfs", "devtmpfs", "squashfs", "overlay", "proc", "sysfs", "cgroup", "cgroup2",
        "devpts", "securityfs", "pstore", "bpf", "tracefs", "autofs", "mqueue", "hugetlbfs",
    ],
    "network_exclude_interfaces": ["lo"],
    "disk_exclude_regex": r"^(loop|ram|zram|dm-)\d*",   # віртуальні пристрої не моніторимо
}


def load_config(path: str | None) -> dict:
    cfg = {k: (v.copy() if isinstance(v, (dict, list)) else v) for k, v in DEFAULT_CONFIG.items()}
    if path:
        with open(path, "r", encoding="utf-8") as fh:
            user = yaml.safe_load(fh) or {}
        for key, val in user.items():
            if isinstance(val, dict) and isinstance(cfg.get(key), dict):
                cfg[key].update(val)
            else:
                cfg[key] = val
    return cfg


# --------------------------------------------------------------------------- колектори
# Кожен колектор повертає список MetricFamily. Помилка/відсутність даних кидає виняток.

def collect_cpu(cfg) -> list:
    fam = CounterMetricFamily("sysmon_cpu_seconds", "Час процесора за режимами, с", labels=["cpu", "mode"])
    for idx, t in enumerate(psutil.cpu_times(percpu=True)):
        for mode, value in t._asdict().items():
            fam.add_metric([str(idx), mode], float(value))
    return [fam]


def collect_load(cfg) -> list:
    la = psutil.getloadavg()  # на Windows psutil емулює значення
    fam = GaugeMetricFamily("sysmon_load_average", "Середнє навантаження системи", labels=["period"])
    for period, v in zip(("1m", "5m", "15m"), la):
        fam.add_metric([period], float(v))
    return [fam]


def collect_memory(cfg) -> list:
    vm = psutil.virtual_memory()
    total = GaugeMetricFamily("sysmon_memory_total_bytes", "Загальний обсяг фізичної пам'яті, байт")
    total.add_metric([], float(vm.total))
    avail = GaugeMetricFamily("sysmon_memory_available_bytes", "Пам'ять, доступна без підкачування, байт")
    avail.add_metric([], float(vm.available))
    return [total, avail]


def collect_swap(cfg) -> list:
    sm = psutil.swap_memory()
    used = GaugeMetricFamily("sysmon_swap_used_bytes", "Використано підкачування, байт")
    used.add_metric([], float(sm.used))
    sin = CounterMetricFamily("sysmon_swap_in_bytes", "Прочитано з підкачування, байт")
    sin.add_metric([], float(sm.sin))
    sout = CounterMetricFamily("sysmon_swap_out_bytes", "Записано в підкачування, байт")
    sout.add_metric([], float(sm.sout))
    return [used, sin, sout]


def collect_filesystem(cfg) -> list:
    size = GaugeMetricFamily("sysmon_filesystem_size_bytes", "Розмір файлової системи, байт",
                             labels=["mountpoint", "fstype"])
    avail = GaugeMetricFamily("sysmon_filesystem_avail_bytes", "Вільно для звичайного користувача, байт",
                              labels=["mountpoint", "fstype"])
    excluded = set(cfg["filesystem_exclude_types"])
    seen = set()
    for part in psutil.disk_partitions(all=False):
        if part.fstype in excluded or part.mountpoint in seen:
            continue
        seen.add(part.mountpoint)
        try:
            du = psutil.disk_usage(part.mountpoint)
        except (PermissionError, OSError):
            continue  # знімний носій без диска, недоступна точка монтування
        size.add_metric([part.mountpoint, part.fstype], float(du.total))
        avail.add_metric([part.mountpoint, part.fstype], float(du.free))
    return [size, avail]


def collect_disk(cfg) -> list:
    io = psutil.disk_io_counters(perdisk=True)
    if not io:
        raise RuntimeError("дискова статистика недоступна")
    rd = CounterMetricFamily("sysmon_disk_read_bytes", "Прочитано з диска, байт", labels=["device"])
    wr = CounterMetricFamily("sysmon_disk_written_bytes", "Записано на диск, байт", labels=["device"])
    busy = CounterMetricFamily("sysmon_disk_io_time_seconds", "Час зайнятості диска операціями, с", labels=["device"])
    approx = CounterMetricFamily("sysmon_disk_io_time_approx_seconds",
                                 "Наближений час зайнятості (read_time+write_time), с", labels=["device"])
    skip = re.compile(cfg["disk_exclude_regex"]) if cfg.get("disk_exclude_regex") else None
    for dev, c in io.items():
        if skip and skip.match(dev):
            continue
        rd.add_metric([dev], float(c.read_bytes))
        wr.add_metric([dev], float(c.write_bytes))
        if hasattr(c, "busy_time"):                      # Linux: io_ticks із /proc/diskstats
            busy.add_metric([dev], c.busy_time / 1000.0)
        else:                                            # Windows: busy_time відсутнє
            approx.add_metric([dev], (c.read_time + c.write_time) / 1000.0)
    return [rd, wr, busy, approx]


def collect_network(cfg) -> list:
    excl = set(cfg["network_exclude_interfaces"])
    rx = CounterMetricFamily("sysmon_network_receive_bytes", "Отримано байтів", labels=["interface"])
    tx = CounterMetricFamily("sysmon_network_transmit_bytes", "Передано байтів", labels=["interface"])
    rerr = CounterMetricFamily("sysmon_network_receive_errors", "Помилки приймання", labels=["interface"])
    rdrop = CounterMetricFamily("sysmon_network_receive_drops", "Відкинуті при прийманні пакети", labels=["interface"])
    for nic, c in psutil.net_io_counters(pernic=True).items():
        if nic in excl:
            continue
        rx.add_metric([nic], float(c.bytes_recv))
        tx.add_metric([nic], float(c.bytes_sent))
        rerr.add_metric([nic], float(c.errin))
        rdrop.add_metric([nic], float(c.dropin))
    return [rx, tx, rerr, rdrop]


# ----- температури
# Linux: psutil.sensors_temperatures(). Windows: у psutil цієї функції немає, тому датчики читаються через
# PowerShell у фоновому потоці (він повільний — ~1 с, тож scrape ніколи не чекає на нього):
#   1) LibreHardwareMonitor / OpenHardwareMonitor (WMI), якщо ця програма запущена — найповніші дані (CPU, GPU, плата);
#   2) Get-StorageReliabilityCounter — температура фізичних дисків (SSD/NVMe/HDD);
#   3) nvidia-smi — відеокарта NVIDIA;
#   4) ACPI-зони (MSAcpi_ThermalZoneTemperature) — потребує прав адміністратора, на частині ПК значення неточні.
_PS_TEMPS = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$r = @()
foreach ($ns in 'root/LibreHardwareMonitor', 'root/OpenHardwareMonitor') {
  Get-CimInstance -Namespace $ns -ClassName Sensor -Filter "SensorType='Temperature'" | ForEach-Object {
    $r += [pscustomobject]@{ src = 'hwmon'; name = [string]$_.Name; parent = [string]$_.Parent; value = [double]$_.Value } }
}
Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature | ForEach-Object {
  $r += [pscustomobject]@{ src = 'acpi'; name = [string]$_.InstanceName; parent = ''; value = [math]::Round($_.CurrentTemperature / 10 - 273.15, 1) } }
Get-PhysicalDisk | ForEach-Object {
  $d = $_; $c = $d | Get-StorageReliabilityCounter
  if ($c -and $c.Temperature -gt 0) { $r += [pscustomobject]@{ src = 'disk'; name = [string]$d.FriendlyName; parent = ''; value = [double]$c.Temperature } } }
$g = & nvidia-smi --query-gpu=name,temperature.gpu --format=csv,noheader,nounits 2>$null
foreach ($line in $g) { $p = ([string]$line) -split ','
  if ($p.Count -ge 2) { $r += [pscustomobject]@{ src = 'gpu'; name = $p[0].Trim(); parent = ''; value = [double]$p[1].Trim() } } }
ConvertTo-Json -InputObject @($r) -Compress
"""


def sensor_kind(chip: str) -> str:
    """cpu / gpu / disk / other — за назвою мікросхеми (Linux) або батьківського пристрою (LibreHardwareMonitor)."""
    c = chip.lower()
    if any(k in c for k in ("gpu", "nvidia", "amdgpu", "radeon", "nouveau")):
        return "gpu"
    if any(k in c for k in ("nvme", "hdd", "ssd", "drivetemp", "disk")):
        return "disk"
    if any(k in c for k in ("cpu", "core", "k10temp", "zenpower", "package")):
        return "cpu"
    return "other"


def parse_win_sensors(text: str) -> list[tuple[str, str, float]]:
    """JSON від PowerShell → [(мітка, тип, °C)]. Некоректні значення (нуль, >130 °C) відкидаються."""
    text = (text or "").strip().lstrip("\ufeff")
    if not text:
        return []
    items = json.loads(text)
    if isinstance(items, dict):
        items = [items]
    rows, used = [], set()
    for it in items:
        try:
            val = float(it["value"])
        except (KeyError, TypeError, ValueError):
            continue
        if not 0 < val < 130:
            continue
        src, name, parent = it.get("src", ""), str(it.get("name", "")).strip(), str(it.get("parent", ""))
        if src == "hwmon":
            kind = sensor_kind(parent)
            label = f"{kind if kind != 'other' else 'board'}/{name}"
        elif src == "acpi":
            kind, label = "other", "acpi/" + (name.replace("\\", "/").split("/")[-1] or "zone")
        elif src == "disk":
            kind, label = "disk", f"disk/{name}"
        elif src == "gpu":
            kind, label = "gpu", f"gpu/{name}"
        else:
            continue
        base, n = label, 2
        while label in used:                    # мітки в межах метрики мають бути унікальними
            label, n = f"{base} #{n}", n + 1
        used.add(label)
        rows.append((label, kind, val))
    return rows


class WinSensors:
    """Фоновий опитувач датчиків для Windows. get() не блокується: повертає останній результат."""

    def __init__(self, refresh: float = 15.0):
        self.refresh = max(5.0, float(refresh))
        self.rows: list = []
        self.error = "датчики ще опитуються"
        self._thread = None
        self._lock = threading.Lock()
        self._stop = False

    def ensure_started(self):
        with self._lock:
            if self._thread is None:
                self._thread = threading.Thread(target=self._loop, name="win-sensors", daemon=True)
                self._thread.start()

    def _loop(self):
        while not self._stop:
            self.refresh_once()
            time.sleep(self.refresh)

    @staticmethod
    def _powershell() -> str | None:
        exe = shutil.which("powershell")
        if exe:
            return exe
        root = os.environ.get("SystemRoot", r"C:\Windows")
        cand = os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        return cand if os.path.exists(cand) else None

    def refresh_once(self):
        exe = self._powershell()
        if not exe:
            self.rows, self.error, self._stop = [], "PowerShell не знайдено", True
            return
        try:
            enc = base64.b64encode(_PS_TEMPS.encode("utf-16-le")).decode()
            res = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc],
                                 capture_output=True, timeout=30, creationflags=0x08000000)   # CREATE_NO_WINDOW
            self.rows = parse_win_sensors(res.stdout.decode("utf-8-sig", "replace"))
            self.error = "" if self.rows else ("датчики температури не знайдено: запустіть Sysmon від імені адміністратора "
                                               "або встановіть/запустіть LibreHardwareMonitor")
        except Exception as exc:
            self.rows, self.error = [], f"помилка опитування датчиків: {exc}"[:200]


_WIN_SENSORS: WinSensors | None = None


def collect_temperature(cfg) -> list:
    rows: list[tuple[str, str, float]] = []
    if hasattr(psutil, "sensors_temperatures"):                       # Linux / FreeBSD
        for chip, entries in (psutil.sensors_temperatures() or {}).items():
            for i, e in enumerate(entries):
                rows.append((f"{chip}/{e.label or i}", sensor_kind(chip), float(e.current)))
        if not rows:
            raise RuntimeError("датчики температури відсутні")
    elif IS_WINDOWS:
        global _WIN_SENSORS
        if _WIN_SENSORS is None:
            _WIN_SENSORS = WinSensors(cfg.get("temperature_refresh_seconds", 15.0))
        _WIN_SENSORS.ensure_started()
        rows = list(_WIN_SENSORS.rows)
        if not rows:
            raise RuntimeError(_WIN_SENSORS.error)
    else:
        raise RuntimeError("температурні датчики не підтримуються на цій платформі")
    fam = GaugeMetricFamily("sysmon_temperature_celsius", "Температура, °C", labels=["sensor", "kind"])
    for label, kind, val in rows:
        fam.add_metric([label, kind], val)
    return [fam]


def collect_processes(cfg) -> list:
    fam = GaugeMetricFamily("sysmon_processes", "Кількість процесів")
    fam.add_metric([], float(len(psutil.pids())))
    return [fam]


COLLECTORS: dict[str, Callable[[dict], list]] = {
    "cpu": collect_cpu, "load": collect_load, "memory": collect_memory, "swap": collect_swap,
    "filesystem": collect_filesystem, "disk": collect_disk, "network": collect_network,
    "temperature": collect_temperature, "processes": collect_processes,
}


# --------------------------------------------------------------------------- процеси за пристроями
class ProcessSampler:
    """Хто навантажує пристрої: топ процесів за CPU, пам'яттю, диском і мережею (групування за назвою процесу).

    Віддається окремим ендпоінтом /processes (JSON), а не метриками Prometheus: ідентифікатори процесів змінюються
    постійно, і мітки pid/name роздули б кількість часових рядів. Збір — на запит із TTL-кешем.
    Обмеження ОС: per-process трафік мережі та розподіл дискового вводу-виводу за томами без ETW/драйвера недоступні,
    тому для мережі показується кількість зовнішніх з'єднань, а для диска — сумарна швидкість читання/запису процесу.
    """

    def __init__(self, top_n: int = 5, ttl: float = 2.0):
        self.top_n, self.ttl = max(1, int(top_n)), float(ttl)
        self.ncpu = psutil.cpu_count() or 1
        self._lock = threading.Lock()
        self._io: dict[int, tuple[float, int, int]] = {}
        self._cache = self._sample()          # перший вимір лише «розігріває» cpu_percent і лічильники вводу-виводу
        self._ts = time.monotonic()

    def snapshot(self) -> dict:
        with self._lock:
            if time.monotonic() - self._ts >= self.ttl:
                self._cache = self._sample()
                self._ts = time.monotonic()
            return self._cache

    @staticmethod
    def _try(fn, default):
        try:
            return fn()
        except (psutil.Error, OSError, ValueError):
            return default

    def _sample(self) -> dict:
        now = time.monotonic()
        total_mem = psutil.virtual_memory().total
        groups: dict[str, dict] = {}
        io_new: dict[int, tuple[float, int, int]] = {}
        name_of: dict[int, str] = {}
        for p in psutil.process_iter():
            pid = p.pid
            if pid == 0:                                              # «System Idle Process» — не навантаження
                continue
            name = self._try(p.name, "") or f"pid {pid}"
            name_of[pid] = name
            g = groups.setdefault(name, dict(name=name, n=0, cpu=0.0, rss=0, read=0.0, write=0.0,
                                             best_cpu=-1.0, pid_cpu=pid, best_rss=-1, pid_mem=pid, best_io=-1.0, pid_io=pid))
            g["n"] += 1
            cpu = self._try(lambda: p.cpu_percent(None), 0.0) / self.ncpu      # частка від усього процесора, як у KPI
            g["cpu"] += cpu
            if cpu > g["best_cpu"]:
                g["best_cpu"], g["pid_cpu"] = cpu, pid
            mem = self._try(lambda: p.memory_info().rss, 0)
            g["rss"] += mem
            if mem > g["best_rss"]:
                g["best_rss"], g["pid_mem"] = mem, pid
            ioc = self._try(p.io_counters, None)
            if ioc is not None:
                io_new[pid] = (now, ioc.read_bytes, ioc.write_bytes)
                prev = self._io.get(pid)
                if prev and now > prev[0]:
                    dt = now - prev[0]
                    rd, wr = max(0.0, (ioc.read_bytes - prev[1]) / dt), max(0.0, (ioc.write_bytes - prev[2]) / dt)
                    g["read"] += rd
                    g["write"] += wr
                    if rd + wr > g["best_io"]:
                        g["best_io"], g["pid_io"] = rd + wr, pid
        self._io = io_new

        net: dict[str, dict] = {}
        net_note = ""
        try:
            for c in psutil.net_connections(kind="inet"):
                if not c.pid or c.pid not in name_of or c.status != psutil.CONN_ESTABLISHED or not c.raddr:
                    continue
                if c.raddr.ip in ("127.0.0.1", "::1"):               # локальний обмін між програмами — не мережа
                    continue
                e = net.setdefault(name_of[c.pid], dict(name=name_of[c.pid], pid=c.pid, established=0, remotes=[]))
                e["established"] += 1
                r = f"{c.raddr.ip}:{c.raddr.port}"
                if r not in e["remotes"] and len(e["remotes"]) < 3:
                    e["remotes"].append(r)
        except (psutil.Error, OSError):
            net_note = "немає доступу до списку з'єднань (потрібні права адміністратора)"

        gs = list(groups.values())
        top = self.top_n
        return dict(
            t=time.time(), ncpu=self.ncpu, processes=len(name_of),
            cpu=[dict(name=g["name"], pid=g["pid_cpu"], n=g["n"], value=round(g["cpu"], 1))
                 for g in sorted(gs, key=lambda g: -g["cpu"])[:top] if g["cpu"] >= 0.1],
            memory=[dict(name=g["name"], pid=g["pid_mem"], n=g["n"], rss=g["rss"],
                         pct=round(100 * g["rss"] / total_mem, 1) if total_mem else 0.0)
                    for g in sorted(gs, key=lambda g: -g["rss"])[:top] if g["rss"] > 0],
            disk=[dict(name=g["name"], pid=g["pid_io"], n=g["n"], read=round(g["read"]), write=round(g["write"]))
                  for g in sorted(gs, key=lambda g: -(g["read"] + g["write"]))[:top] if g["read"] + g["write"] >= 1024],
            network=sorted(net.values(), key=lambda e: -e["established"])[:top],
            network_note=net_note,
        )


def processes_wsgi(sampler):
    """WSGI-ендпоінт /processes."""
    def app(environ, start_response):
        try:
            body, code = json.dumps(sampler.snapshot(), ensure_ascii=False).encode("utf-8"), "200 OK"
        except Exception as exc:
            LOG.warning("збір процесів: %s", exc)
            body, code = json.dumps({"error": str(exc)}).encode("utf-8"), "500 Internal Server Error"
        start_response(code, [("Content-Type", "application/json; charset=utf-8"),
                              ("Content-Length", str(len(body))), ("Cache-Control", "no-store")])
        return [body]
    return app


# --------------------------------------------------------------------------- реєстр
class SysmonCollector:
    """Користувацький колектор prometheus_client із TTL-кешем та ізоляцією збоїв."""

    def __init__(self, cfg: dict, collectors: dict[str, Callable] | None = None):
        self.cfg = cfg
        self.collectors = collectors if collectors is not None else COLLECTORS
        self.ttl = float(cfg["cache_ttl_seconds"])
        self._lock = threading.Lock()
        self._cache: list = []
        self._cache_ts = 0.0
        self.builds = 0            # скільки разів реально виконано збір (для тестів і експериментів)
        self._last_err: dict[str, str] = {}

    def _build(self) -> list:
        started = time.perf_counter()
        families: list = []
        status = GaugeMetricFamily("sysmon_collector_success",
                                   "1 — колектор відпрацював, 0 — збій або дані недоступні", labels=["collector"])
        for name, func in self.collectors.items():
            if not self.cfg["collectors"].get(name, True):
                continue
            try:
                families.extend(func(self.cfg))
                status.add_metric([name], 1.0)
                self._last_err.pop(name, None)
            except Exception as exc:  # ізоляція: збій одного колектора не зупиняє агента
                if self._last_err.get(name) != str(exc):      # не засмічуємо журнал однаковим повідомленням щосекунди
                    LOG.warning("колектор %s: %s", name, exc)
                    self._last_err[name] = str(exc)
                status.add_metric([name], 0.0)
        families.append(status)
        dur = GaugeMetricFamily("sysmon_scrape_duration_seconds", "Тривалість останнього збору, с")
        dur.add_metric([], time.perf_counter() - started)
        families.append(dur)
        self.builds += 1
        return families

    def collect(self) -> Iterable:
        with self._lock:
            now = time.monotonic()
            if not self._cache or now - self._cache_ts >= self.ttl:
                self._cache = self._build()
                self._cache_ts = now
            return list(self._cache)


# --------------------------------------------------------------------------- HTTP
def read_secret(path: str) -> str:
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read().strip()


def guarded_app(inner, cfg: dict, routes: dict | None = None):
    """WSGI-обгортка: обмеження за IP-мережами та базова автентифікація. routes — додаткові ендпоінти {шлях: wsgi-app}."""
    nets = [ipaddress.ip_network(n, strict=False) for n in cfg["allowed_networks"]]
    ba = cfg["basic_auth"]
    user = ba.get("username") or ""
    password = read_secret(ba["password_file"]) if user and ba.get("password_file") else ""

    def app(environ, start_response):
        if nets:
            try:
                ip = ipaddress.ip_address(environ.get("REMOTE_ADDR", ""))
            except ValueError:
                ip = None
            if ip is None or not any(ip in n for n in nets):
                start_response("403 Forbidden", [("Content-Type", "text/plain")])
                return [b"forbidden\n"]
        if user:
            header = environ.get("HTTP_AUTHORIZATION", "")
            ok = False
            if header.startswith("Basic "):
                try:
                    u, _, p = base64.b64decode(header[6:]).decode("utf-8").partition(":")
                    ok = hmac.compare_digest(u, user) and hmac.compare_digest(p, password)
                except Exception:
                    ok = False
            if not ok:
                start_response("401 Unauthorized", [("WWW-Authenticate", 'Basic realm="sysmon"'),
                                                    ("Content-Type", "text/plain")])
                return [b"unauthorized\n"]
        path = environ.get("PATH_INFO", "/")
        if routes and path in routes:
            return routes[path](environ, start_response)
        if path not in ("/metrics", "/"):
            start_response("404 Not Found", [("Content-Type", "text/plain")])
            return [b"not found\n"]
        return inner(environ, start_response)

    return app


class _Quiet(WSGIRequestHandler):
    def log_message(self, *a, **k):  # тихий режим: не засмічуємо журнал кожним запитом
        pass


class _Threaded(ThreadingMixIn, WSGIServer):
    daemon_threads = True


def build_server(cfg: dict, collector: SysmonCollector | None = None, procs=None):
    """procs — постачальник /processes (об'єкт із методом snapshot()); за замовчуванням ProcessSampler."""
    registry = CollectorRegistry(auto_describe=False)
    coll = collector or SysmonCollector(cfg)
    registry.register(coll)
    if procs is None and cfg["collectors"].get("process_details", True):
        procs = ProcessSampler(cfg.get("process_top_n", 5))
    app = guarded_app(make_wsgi_app(registry), cfg, {"/processes": processes_wsgi(procs)} if procs else None)
    srv = make_server(cfg["listen_address"], int(cfg["listen_port"]), app,
                      server_class=_Threaded, handler_class=_Quiet)
    tls = cfg["tls"]
    if tls.get("cert_file") and tls.get("key_file"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tls["cert_file"], tls["key_file"])
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv, coll


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="sysmon-agent")
    ap.add_argument("-c", "--config", default=os.environ.get("SYSMON_CONFIG"))
    ap.add_argument("--port", type=int)
    ap.add_argument("--address")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    cfg = load_config(args.config)
    if args.port:
        cfg["listen_port"] = args.port
    if args.address:
        cfg["listen_address"] = args.address
    srv, _ = build_server(cfg)
    LOG.info("sysmon-agent слухає %s:%s (ОС: %s)", cfg["listen_address"], cfg["listen_port"], platform.system())
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        LOG.info("зупинено")
    return 0


if __name__ == "__main__":
    sys.exit(main())

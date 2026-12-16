"""Імітований вузол для демонстрації: той самий агент (HTTP, TTL-кеш, формат метрик), але колектори
повертають дані з керованого сценарію. Дає змогу показати відмови (піки CPU, витік пам'яті, заповнення диска, помилки мережі)
без пошкодження реальної системи. У інтерфейсі такі вузли позначаються як «демо»."""
from __future__ import annotations
import math, os, random, sys, threading, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agent"))
import sysmon_agent as sa
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily

GIB = 1024 ** 3


class SimState:
    def __init__(self, name, ncpu=4, mem_gib=16, base_cpu=0.25, base_mem=0.55, data_used=0.62, net_mbit=12.0, seed=1):
        self.name, self.ncpu, self.mem_total = name, ncpu, mem_gib * GIB
        self.base_cpu, self.base_mem, self.data_used0, self.net_mbit = base_cpu, base_mem, data_used, net_mbit
        self.rnd = random.Random(seed)
        self.t = time.time(); self.t0 = self.t
        self.faults: dict[str, float] = {}            # назва -> момент початку
        self.cpu = [dict(user=0.0, system=0.0, idle=0.0, iowait=0.0) for _ in range(ncpu)]
        self.read_b = self.write_b = 1e9; self.io_time = 100.0
        self.rx = self.tx = 1e10; self.err = 0.0; self.drop = 0.0
        self.swap_in = self.swap_out = 0.0
        self.u = base_cpu; self.m = base_mem; self.data = data_used; self.busy = 0.2; self.temp = 52.0

    def trigger(self, fault): self.faults[fault] = time.time()
    def clear(self): self.faults.clear()

    def _ramp(self, fault, up, hold, down):
        s = self.faults.get(fault)
        if s is None: return 0.0
        e = time.time() - s
        if e < up: return e / up
        if e < up + hold: return 1.0
        if e < up + hold + down: return 1 - (e - up - hold) / down
        self.faults.pop(fault, None); return 0.0

    def step(self):
        now = time.time(); dt = max(0.01, now - self.t); self.t = now
        el = now - self.t0
        cpu_f = self._ramp("cpu_spike", 4, 40, 6)
        mem_f = self._ramp("memory_leak", 30, 25, 5)
        disk_f = self._ramp("disk_fill", 30, 35, 5)
        net_f = self._ramp("net_errors", 1, 40, 1)
        self.u = min(0.99, self.base_cpu + 0.06 * math.sin(el / 6) + self.rnd.uniform(-0.03, 0.03) + cpu_f * (0.97 - self.base_cpu))
        self.m = min(0.985, self.base_mem + 0.01 * math.sin(el / 20) + mem_f * (0.975 - self.base_mem))
        self.data = self.data_used0 + disk_f * (0.935 - self.data_used0)
        self.busy = min(0.99, 0.18 + 0.08 * math.sin(el / 5) + disk_f * 0.85 + cpu_f * 0.1)
        self.temp = 44 + 46 * self.u + self.rnd.uniform(-0.5, 0.5)        # під піком CPU перевищує 85 °C
        for c in self.cpu:
            u = min(0.99, max(0.0, self.u + self.rnd.uniform(-0.05, 0.05)))
            c["user"] += dt * u * 0.72; c["system"] += dt * u * 0.28 * (1 - self.busy * 0.3)
            c["iowait"] += dt * u * 0.02 + dt * self.busy * 0.03; c["idle"] += dt * max(0.0, 1 - u - 0.02)
        self.read_b += dt * (3e6 + 1.5e7 * self.busy); self.write_b += dt * (6e6 + 8e7 * self.busy * (1 + disk_f))
        self.io_time += dt * self.busy
        rate = self.net_mbit * 1e6 / 8 * (1 + 0.4 * math.sin(el / 9) + cpu_f)
        self.rx += dt * rate; self.tx += dt * rate * 0.6
        if net_f > 0: self.err += dt * 12 * net_f; self.drop += dt * 4 * net_f
        if self.m > 0.9:
            self.swap_in += dt * 2e6 * (self.m - 0.9) * 10; self.swap_out += dt * 3e6 * (self.m - 0.9) * 10


class SimProcs:
    """Імітований /processes: склад «топу» змінюється під час відмов (пік CPU, витік пам'яті, заповнення диска, помилки мережі)."""
    LAYOUT = {   # частки базового навантаження: (процес, cpu, пам'ять, диск, з'єднання)
        "web": [("nginx", .38, .20, .10, 40), ("php-fpm", .32, .30, .05, 14), ("node", .18, .22, .05, 9), ("redis-server", .06, .12, .02, 4), ("sshd", .01, .01, .0, 1)],
        "db":  [("postgres", .55, .52, .30, 22), ("pg_walwriter", .10, .05, .30, 0), ("python3", .12, .12, .05, 6), ("prometheus-node", .04, .02, .01, 3), ("sshd", .01, .01, .0, 1)],
    }

    def __init__(self, sim: SimState):
        self.sim = sim
        self.kind = "db" if sim.name.startswith("db") else "web"

    def snapshot(self) -> dict:
        s = self.sim; f = s.faults; jit = lambda: 1 + s.rnd.uniform(-0.06, 0.06)
        lay = self.LAYOUT[self.kind]; total_cpu = s.u * 100
        cpu_hog = "cpu_spike" in f; leak = "memory_leak" in f; fill = "disk_fill" in f; neterr = "net_errors" in f
        cpu = [dict(name=n, pid=1000 + 37 * i, n=2 + i % 3, value=round(total_cpu * (0.18 if cpu_hog else 0.9) * c * jit(), 1))
               for i, (n, c, m, d, k) in enumerate(lay)]
        if cpu_hog: cpu.append(dict(name="stress-ng", pid=4821, n=s.ncpu, value=round(total_cpu * 0.78, 1)))
        used = s.m * s.mem_total
        mem = [dict(name=n, pid=1000 + 37 * i, n=2 + i % 3, rss=int(used * (0.55 if leak else 0.9) * m * jit()))
               for i, (n, c, m, d, k) in enumerate(lay)]
        if leak: mem.append(dict(name="leaky-app", pid=3302, n=1, rss=int(max(0.0, (s.m - s.base_mem)) * s.mem_total * 0.95 + 0.4 * GIB)))
        for e in mem: e["pct"] = round(100 * e["rss"] / s.mem_total, 1)
        io = 5e6 + 8e7 * s.busy
        disk = [dict(name=n, pid=1000 + 37 * i, n=2 + i % 3, read=int(io * 0.25 * d * jit()), write=int(io * (0.3 if fill else 1.0) * d * jit()))
                for i, (n, c, m, dd, k) in enumerate(lay) for d in [dd]]
        if fill: disk.append(dict(name="backup.sh", pid=5120, n=1, read=int(io * 0.1), write=int(io * 0.75)))
        net = [dict(name=n, pid=1000 + 37 * i, established=int(k * (6 if (neterr and n in ("nginx", "postgres")) else 1) * jit()),
                    remotes=["10.0.0.%d:443" % (10 + i), "203.0.113.%d:8080" % (5 + i)][: 1 + i % 2])
               for i, (n, c, m, d, k) in enumerate(lay)]
        top = 5
        key = lambda a, b: sorted(a, key=b, reverse=True)[:top]
        return dict(t=time.time(), ncpu=s.ncpu, processes=int(180 + 40 * s.u),
                    cpu=key([e for e in cpu if e["value"] >= 0.1], lambda e: e["value"]),
                    memory=key(mem, lambda e: e["rss"]),
                    disk=key([e for e in disk if e["read"] + e["write"] > 0], lambda e: e["read"] + e["write"]),
                    network=key([e for e in net if e["established"] > 0], lambda e: e["established"]), network_note="")


def sim_collectors(sim: SimState):
    def cpu(cfg):
        f = CounterMetricFamily("sysmon_cpu_seconds", "CPU", labels=["cpu", "mode"])
        for i, c in enumerate(sim.cpu):
            for mode in ("user", "system", "idle", "iowait"): f.add_metric([str(i), mode], c[mode])
        return [f]
    def load(cfg):
        f = GaugeMetricFamily("sysmon_load_average", "load", labels=["period"])
        for p, k in (("1m", 1.0), ("5m", 0.8), ("15m", 0.6)): f.add_metric([p], sim.u * sim.ncpu * k + 0.1)
        return [f]
    def memory(cfg):
        t = GaugeMetricFamily("sysmon_memory_total_bytes", "t"); t.add_metric([], sim.mem_total)
        a = GaugeMetricFamily("sysmon_memory_available_bytes", "a"); a.add_metric([], sim.mem_total * (1 - sim.m))
        return [t, a]
    def swap(cfg):
        u = GaugeMetricFamily("sysmon_swap_used_bytes", "u"); u.add_metric([], max(0.0, sim.m - 0.88) * 8 * GIB)
        i = CounterMetricFamily("sysmon_swap_in_bytes", "i"); i.add_metric([], sim.swap_in)
        o = CounterMetricFamily("sysmon_swap_out_bytes", "o"); o.add_metric([], sim.swap_out)
        return [u, i, o]
    def filesystem(cfg):
        s = GaugeMetricFamily("sysmon_filesystem_size_bytes", "s", labels=["mountpoint", "fstype"])
        a = GaugeMetricFamily("sysmon_filesystem_avail_bytes", "a", labels=["mountpoint", "fstype"])
        for mp, size, used in (("/", 100 * GIB, 0.46), ("/data", 500 * GIB, sim.data)):
            s.add_metric([mp, "ext4"], size); a.add_metric([mp, "ext4"], size * (1 - used))
        return [s, a]
    def disk(cfg):
        r = CounterMetricFamily("sysmon_disk_read_bytes", "r", labels=["device"]); r.add_metric(["sda"], sim.read_b)
        w = CounterMetricFamily("sysmon_disk_written_bytes", "w", labels=["device"]); w.add_metric(["sda"], sim.write_b)
        b = CounterMetricFamily("sysmon_disk_io_time_seconds", "b", labels=["device"]); b.add_metric(["sda"], sim.io_time)
        return [r, w, b]
    def network(cfg):
        rx = CounterMetricFamily("sysmon_network_receive_bytes", "rx", labels=["interface"]); rx.add_metric(["eth0"], sim.rx)
        tx = CounterMetricFamily("sysmon_network_transmit_bytes", "tx", labels=["interface"]); tx.add_metric(["eth0"], sim.tx)
        er = CounterMetricFamily("sysmon_network_receive_errors", "e", labels=["interface"]); er.add_metric(["eth0"], sim.err)
        dr = CounterMetricFamily("sysmon_network_receive_drops", "d", labels=["interface"]); dr.add_metric(["eth0"], sim.drop)
        return [rx, tx, er, dr]
    def temperature(cfg):
        f = GaugeMetricFamily("sysmon_temperature_celsius", "t", labels=["sensor", "kind"])
        f.add_metric(["cpu/Package id 0", "cpu"], sim.temp)
        for i in range(min(sim.ncpu, 4)): f.add_metric([f"cpu/Core {i}", "cpu"], sim.temp - 2 + i * 0.7 + sim.rnd.uniform(-0.4, 0.4))
        f.add_metric(["gpu/Virtual GPU", "gpu"], 38 + 12 * sim.u + sim.rnd.uniform(-0.3, 0.3))
        f.add_metric(["disk/NVMe SSD", "disk"], 34 + 22 * sim.busy + sim.rnd.uniform(-0.3, 0.3))
        return [f]
    def processes(cfg):
        f = GaugeMetricFamily("sysmon_processes", "p"); f.add_metric([], 180 + 40 * sim.u); return [f]
    return dict(cpu=cpu, load=load, memory=memory, swap=swap, filesystem=filesystem, disk=disk, network=network,
                temperature=temperature, processes=processes)


class SimCollector(sa.SysmonCollector):
    def __init__(self, cfg, sim):
        super().__init__(cfg, sim_collectors(sim)); self.sim = sim
    def _build(self):
        self.sim.step(); return super()._build()


class SimServer:
    """Керований HTTP-сервер імітованого агента (можна «вимкнути» й увімкнути з інтерфейсу)."""
    def __init__(self, sim: SimState, port: int):
        self.sim, self.port, self.srv, self.thread = sim, port, None, None
    def start(self):
        if self.srv: return
        cfg = sa.load_config(None); cfg.update(listen_address="127.0.0.1", listen_port=self.port, cache_ttl_seconds=1.0)
        self.srv, _ = sa.build_server(cfg, SimCollector(cfg, self.sim), SimProcs(self.sim))
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True); self.thread.start()
    def stop(self):
        if not self.srv: return
        self.srv.shutdown(); self.srv.server_close(); self.srv = None

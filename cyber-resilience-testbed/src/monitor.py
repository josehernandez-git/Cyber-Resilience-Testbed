"""Operations server: polls PLCs, applies health rules, keeps the asset inventory,
stores history (SQLite) and publishes a read-only copy of status to the DMZ."""
import http.server
import json
import os
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from common import crc, http as call, key_ok, load
from modbus import Client, ModbusError
from rules import Health

POLL, SWEEP = 1.0, 5.0
DB = "/data/historian.db"
COLS = "ts,plc,level,flow,temp,vib,heartbeat,pump,running,crc,low_sp,high_sp"
CFG = load("assets.json")
PROGRAMS = load("programs.json")
VIBRATION = load("vibration_baseline.json")
KNOWN = {a["ip"]: a for a in CFG["assets"]}
PLCS = {a["id"]: a for a in CFG["assets"] if a["type"] == "PLC"}
LAB = {f"{p}{n}" for p in CFG["zones"].values() for n in (1, 254)}   # Docker bridge and firewall legs


class Alerts:
    def __init__(self):
        self.lock, self.active, self.log, self.seq = threading.Lock(), {}, [], 0

    def sync(self, asset, scope, found):
        """Open alerts that are new, close ones in this scope that have cleared."""
        now = time.time()
        with self.lock:
            for rule, detail in found.items():
                if (asset, rule) not in self.active:
                    self.seq += 1
                    a = {"id": self.seq, "asset": asset, "rule": rule, "scope": scope,
                         "detail": detail, "opened": now, "closed": None}
                    self.active[asset, rule] = a
                    self.log.append(a)
                    print("ALERT", asset, rule, detail)
            for key in [k for k, a in self.active.items()
                        if k[0] == asset and a["scope"] == scope and k[1] not in found]:
                self.active.pop(key)["closed"] = now
            self.log = self.log[-2000:]

    def dump(self):
        with self.lock:
            return [dict(a) for a in self.log]


class Historian:
    def __init__(self):
        self.lock, self.damaged = threading.Lock(), False
        try:
            self.db = self.open(DB)
        except sqlite3.DatabaseError as e:
            print("historian damaged, buffering in memory:", e)
            self.damaged = True
            self.db = self.open(":memory:")

    @staticmethod
    def open(path):
        db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise sqlite3.DatabaseError("integrity check failed")
        db.execute(f"CREATE TABLE IF NOT EXISTS samples ({COLS})")
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS k ON samples(plc, ts)")
        return db

    def add(self, row):
        with self.lock:
            self.db.execute(f"INSERT OR IGNORE INTO samples VALUES ({','.join('?' * 12)})", row)

    def query(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def snapshot(self):
        with self.lock:
            return self.db.serialize()

    def restore(self, blob):
        """Swap in the backup, then add back whatever was buffered since the failure."""
        tmp = DB + ".new"
        with open(tmp, "wb") as f:
            f.write(blob)
        self.open(tmp).close()                       # refuses a damaged file before touching the live one
        with self.lock:
            rows = self.db.execute(f"SELECT {COLS} FROM samples").fetchall() if self.damaged else []
            self.db.close()
            os.replace(tmp, DB)
            self.db = self.open(DB)
            self.db.executemany(f"INSERT OR IGNORE INTO samples VALUES ({','.join('?' * 12)})", rows)
            self.damaged = False


alerts, hist = Alerts(), Historian()
latest, inventory, stats = {}, {}, {"polls": 0, "started": time.time()}


def read_plc(ip):
    with Client(ip) as c:
        i, h = c.inputs(0, 9), c.holding(0, 2)
    return {"level": i[0] / 100, "flow": i[1] / 10, "temp": i[2] / 10, "vib": i[3] / 100,
            "heartbeat": i[4], "pump": i[5], "running": i[6], "crc": i[7] << 16 | i[8],
            "low_sp": h[0] / 10, "high_sp": h[1] / 10}


def poll(name):
    p = PROGRAMS[name]
    health = Health({"crc": crc(p), "low_sp": p["low_sp"], "high_sp": p["high_sp"]}, VIBRATION[name])
    while True:
        t = time.time()
        try:
            r = read_plc(PLCS[name]["ip"])
        except (OSError, ModbusError):
            r = None
        alerts.sync(name, "health", health.check(r))
        stats["polls"] += 1
        latest[name] = {"ts": t, "reading": r}
        if r:
            hist.add((t, name, *r.values()))
        time.sleep(max(0, POLL - (time.time() - t)))


def seen(ip, **facts):
    now = time.time()
    e = inventory.setdefault(ip, {"ip": ip, "first_seen": now, "approved": ip in KNOWN})
    e.update(facts, last_seen=now)


def identify(ip):
    try:
        with Client(ip, timeout=0.4) as c:
            seen(ip, **c.identity())
    except (OSError, ModbusError):
        pass


def sweep():
    """Ask every address in the control zone who it is, a few at a time. Even a device that
    ignores the question must answer the firewall's ARP request, so it is still found."""
    base = CFG["zones"]["control"]
    with ThreadPoolExecutor(32) as pool:
        while True:
            t = time.time()
            list(pool.map(identify, [f"{base}{n}" for n in range(2, 254)]))
            alerts.sync("monitor", "historian",
                        {"historian_damaged": "history file failed its integrity check"} if hist.damaged else {})
            time.sleep(max(0, SWEEP - (time.time() - t)))


def inventory_alerts():
    now = time.time()
    for ip, e in list(inventory.items()):
        found, known = {}, KNOWN.get(ip)
        if known is None:
            if now - e["last_seen"] < 30:
                found["unknown_device"] = f"{ip} ({e.get('mac', 'no MAC yet')}) is not in the approved inventory"
        elif e.get("revision") and e["revision"] != known.get("revision"):
            found["firmware_mismatch"] = f"firmware {e['revision']}, approved {known.get('revision')}"
        alerts.sync(known["id"] if known else ip, "inventory", found)


def firewall_report(body):
    for ip, mac in body["arp"]:
        if ip not in LAB:
            seen(ip, mac=mac)
    inventory_alerts()
    by_src = {}
    for src, dst, port in body["denied"]:
        by_src.setdefault(src, set()).add(f"{dst}:{port}")
    for src in {s for s, _ in list(alerts.active)} | set(by_src):
        targets = sorted(by_src.get(src, ()))
        alerts.sync(src, "firewall", {"blocked_traffic": "refused: " + ", ".join(targets[:5])
                                      + (f" and {len(targets) - 5} more" if len(targets) > 5 else "")} if targets else {})


def status():
    return {"time": time.time(), "stats": stats, "plcs": dict(latest), "inventory": list(inventory.values()),
            "alerts": alerts.dump(), "historian_damaged": hist.damaged}


def publish():
    while True:
        try:
            call("PUT", "http://10.10.30.10:8080/status", json.dumps(status()).encode(), 2)
        except OSError:
            pass
        time.sleep(2)


class API(http.server.BaseHTTPRequestHandler):
    def reply(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0)))

    def do_GET(self):
        if not key_ok(self.headers):
            return self.reply(403)
        if self.path == "/status":
            return self.reply(200, json.dumps(status()).encode())
        if self.path == "/backup":
            return self.reply(409 if hist.damaged else 200, b"" if hist.damaged else hist.snapshot())
        self.reply(404)

    def do_PUT(self):
        if not key_ok(self.headers):
            return self.reply(403)
        try:
            if self.path == "/firewall":
                firewall_report(json.loads(self.body()))
            elif self.path == "/restore":
                hist.restore(self.body())
            else:
                return self.reply(404)
            self.reply(204)
        except (ValueError, KeyError, sqlite3.DatabaseError) as e:
            self.reply(400, str(e).encode())

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    for name in PLCS:
        threading.Thread(target=poll, args=(name,), daemon=True).start()
    threading.Thread(target=sweep, daemon=True).start()
    threading.Thread(target=publish, daemon=True).start()
    http.server.ThreadingHTTPServer(("", 8000), API).serve_forever()

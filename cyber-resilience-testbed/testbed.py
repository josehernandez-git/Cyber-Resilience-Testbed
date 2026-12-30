#!/usr/bin/env python3
"""Control script for the OT cyber resilience testbed. Needs Docker and Python 3.9+, nothing else.

  python3 testbed.py up            build and start the plant
  python3 testbed.py status        PLC readings, open alerts, asset inventory
  python3 testbed.py dashboard     write docs/index.html
  python3 testbed.py experiment    run every experiment, write results/results.md (--rounds N)
  python3 testbed.py soak          count false alarms with no faults (--minutes N)
  python3 testbed.py baseline      relearn normal vibration from a healthy plant
  python3 testbed.py down          stop; add --wipe to delete the stored data too
"""
import argparse
import json
import random
import secrets
import statistics
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "results"
PROGRAMS = json.loads((ROOT / "config/programs.json").read_text())
PLC_IP = {"plc1": "10.10.10.11", "plc2": "10.10.10.12", "plc3": "10.10.10.13"}
IMAGE, NETWORK = "ot-testbed:local", "ot-testbed_control"


def run(*cmd, check=True):
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(cmd)}\n{p.stderr.strip()}")
    return p.stdout


def compose(*args, **kw):
    return run("docker", "compose", *args, **kw)


def inside(service, *cmd, **kw):
    return compose("exec", "-T", service, *cmd, **kw)


def timed(service, script):
    """Run a shell script in a container; return the container clock just before it ran."""
    out = inside(service, "sh", "-c", "date +%s.%N; " + script)
    return float(out.split()[0])


GET_STATUS = "from common import http; print(http('GET', 'http://127.0.0.1:8000/status').decode())"


def status():
    return json.loads(inside("monitor", "python3", "-c", GET_STATUS))


def wait(test, limit, every=0.4):
    end = time.time() + limit
    while time.time() < end:
        try:
            r = test()
        except (RuntimeError, ValueError):       # the monitor may be restarting
            r = None
        if r:
            return r
        time.sleep(every)
    return None


class Watch(threading.Thread):
    """One shared status poller, so parallel trials do not each start their own."""
    def __init__(self):
        super().__init__(daemon=True)
        self.s, self.stop = status(), False
        self.start()

    def run(self):
        while not self.stop:
            try:
                self.s = status()
            except (RuntimeError, ValueError):
                pass
            time.sleep(0.3)

    def alert(self, asset, rule, since):
        return next((a for a in self.s["alerts"]
                     if a["asset"] == asset and a["rule"] == rule and a["opened"] >= since), None)

    def quiet(self, asset):
        return not any(a["asset"] == asset and a["closed"] is None for a in self.s["alerts"])


# ---------------------------------------------------------------- commands

def up():
    env = ROOT / ".env"
    if not env.exists():
        env.write_text(f"TESTBED_KEY={secrets.token_hex(16)}\nBACKUP_KEY={secrets.token_hex(32)}\n")
        env.chmod(0o600)
    if not run("docker", "images", "-q", IMAGE).strip() or "--build" in sys.argv:
        print("building image (first run takes a minute) ...")
        compose("build")
    compose("up", "-d", "--no-build")
    ok = wait(lambda: all(p["reading"] for p in status()["plcs"].values()) and len(status()["plcs"]) == 3, 30)
    if not ok:
        sys.exit("The monitor cannot reach the PLCs through the firewall.\n"
                 "On Linux, check: sysctl net.bridge.bridge-nf-call-iptables   (it must be 0 for this lab,\n"
                 "otherwise Docker drops traffic that the firewall container forwards).")
    print("plant is running: 3 PLCs, 5 zones, segmented policy")


def show():
    s = status()
    for n, p in sorted(s["plcs"].items()):
        r = p["reading"]
        print(n, "OFFLINE" if not r else f"level {r['level']:5.1f}%  temp {r['temp']:4.1f}C  "
              f"pump {'on ' if r['pump'] else 'off'}  setpoints {r['low_sp']}-{r['high_sp']}  program {r['crc']:08x}")
    print("\nopen alerts:")
    for a in [a for a in s["alerts"] if not a["closed"]] or [None]:
        print("  none" if a is None else f"  {a['asset']}: {a['rule']} ({a['detail']})")
    print("\nasset inventory:")
    for d in sorted(s["inventory"], key=lambda d: d["ip"]):
        print(f"  {d['ip']:<13} {d.get('mac', '-'):<18} {d.get('vendor') or '-':<9} {d.get('product') or '-':<7} "
              f"{d.get('revision') or '-':<6} {'approved' if d['approved'] else 'NOT APPROVED'}")


# ---------------------------------------------------------------- experiments

SERVICES = [f"{ip}:{port}" for ip in PLC_IP.values() for port in (502, 9100)] + ["10.10.20.10:8000", "10.10.30.10:8080"]
ZONE_OF = {"workstation": "10.10.40.", "report": "10.10.30.", "monitor": "10.10.20.", "backup": "10.10.50.", "plc1": "10.10.10."}
NEEDED = {("monitor", f"{ip}:502") for ip in PLC_IP.values()} | {("backup", f"{ip}:9100") for ip in PLC_IP.values()} \
    | {("monitor", "10.10.30.10:8080"), ("workstation", "10.10.30.10:8080"), ("backup", "10.10.20.10:8000")}


def policy(name):
    inside("firewall", "nft", "-f", f"/firewall/{name}.nft")


def probe_all():
    def one(src):
        targets = [t for t in SERVICES if not t.startswith(ZONE_OF[src])]
        return src, json.loads(inside(src, "python3", "probe.py", "scan", ",".join(targets)))
    with ThreadPoolExecutor(5) as pool:
        return {(src, t): ok for src, r in pool.map(one, ZONE_OF) for t, ok in r.items()}


def try_write(src, plc="plc1"):
    """Attempt a setpoint change (low setpoint to 41.0), then put the approved value back."""
    r = json.loads(inside(src, "python3", "probe.py", "write", PLC_IP[plc], "0", "410"))
    inside(plc, "python3", "probe.py", "write", "127.0.0.1", "0", str(int(PROGRAMS[plc]["low_sp"] * 10)))
    return r["changed"]


def segmentation():
    out = {}
    try:
        for name in ("flat", "segmented"):
            policy(name)
            reach = probe_all()
            out[name] = {"paths": len(reach), "reachable": sum(reach.values()),
                         "unneeded_reachable": sum(ok for k, ok in reach.items() if k not in NEEDED),
                         "needed_working": sum(reach[k] for k in NEEDED), "needed": len(NEEDED),
                         "office_can_change_setpoint": try_write("workstation"),
                         "monitor_can_change_setpoint": try_write("monitor")}
    finally:
        policy("segmented")
    # Can a machine dodge the firewall by routing through the Docker host instead?
    p = subprocess.run(["docker", "run", "--rm", "--network", "ot-testbed_enterprise", "--cap-add", "NET_ADMIN",
                        "--entrypoint", "sh", IMAGE, "-c",
                        "ip route replace default via 10.10.40.1; python3 probe.py scan 10.10.10.11:502"],
                       capture_output=True, text=True)
    out["bypass_via_host"] = json.loads(p.stdout)["10.10.10.11:502"]
    return out


def rogue_devices(watch, n=6):
    """Plug unapproved devices into the control zone at random moments."""
    def one(i):
        ip, name = f"10.10.10.{100 + i}", f"ot-testbed-rogue-{i}"
        time.sleep(i * 1.7 + random.random())
        run("docker", "run", "-d", "--rm", "--name", name, "--network", NETWORK, "--ip", ip,
            "--entrypoint", "sh", IMAGE, "-c", "date +%s.%N; exec sleep 120")
        t = float(wait(lambda: run("docker", "logs", name), 5, 0.1))      # the moment the device came up
        a = wait(lambda: watch.alert(ip, "unknown_device", t), 25)
        run("docker", "rm", "-f", name)
        return round(a["opened"] - t, 2) if a else None
    with ThreadPoolExecutor(n) as pool:
        return list(pool.map(one, range(n)))


def fault_cmd(kind):
    return f"echo '{{\"type\": \"{kind}\"}}' > /tmp/fault.json.new && mv /tmp/fault.json.new /tmp/fault.json"


def changed_program(plc):
    p = dict(PROGRAMS[plc], high_sp=95.0)
    return "python3 - <<'X'\nfrom common import http\n" \
           f"http('PUT', 'http://127.0.0.1:9100/program', b'''{json.dumps(p)}''')\nX"


FAULTS = {   # name -> alert rule that should appear
    "stuck_sensor": "stuck_sensor", "frozen_scan": "frozen_scan", "overheat": "temp_high",
    "device_offline": "offline", "setpoint_change": "setpoint_changed", "logic_change": "logic_changed"}


def fault_trial(watch, plc, kind):
    cid = compose("ps", "-q", plc).strip()
    time.sleep(random.random())                      # do not line up with the poll cycle
    if kind == "device_offline":
        t = timed(plc, "true")
        run("docker", "pause", cid)
    elif kind == "setpoint_change":
        t = timed(plc, "python3 probe.py write 127.0.0.1 1 950")
    elif kind == "logic_change":
        t = timed(plc, changed_program(plc))
    else:
        t = timed(plc, fault_cmd(kind))
    a = wait(lambda: watch.alert(plc, FAULTS[kind], t), 25, 0.2)
    extra = sorted({x["rule"] for x in watch.s["alerts"]
                    if x["asset"] == plc and x["opened"] >= t and x["rule"] != FAULTS[kind]})
    if kind == "device_offline":
        run("docker", "unpause", cid)
    elif kind == "setpoint_change":
        inside(plc, "python3", "probe.py", "write", "127.0.0.1", "1", str(int(PROGRAMS[plc]["high_sp"] * 10)))
    elif kind == "logic_change":
        inside("backup", "python3", "backup.py", "restore", plc)
    else:
        inside(plc, "rm", "-f", "/tmp/fault.json")
    time.sleep(1)
    cleared = wait(lambda: watch.quiet(plc), 20) is not None
    return {"plc": plc, "fault": kind, "latency": round(a["opened"] - t, 2) if a else None,
            "extra_alerts": extra, "cleared": cleared}


def faults(watch, rounds):
    def one(plc):
        order = list(FAULTS) * rounds
        random.shuffle(order)
        return [fault_trial(watch, plc, k) for k in order]
    with ThreadPoolExecutor(3) as pool:
        return [t for r in pool.map(one, PLC_IP) for t in r]


def plc_recovery(watch, rounds):
    """Erase a PLC's program and restart it blank, then restore from the vault."""
    def one(plc):
        out = []
        for _ in range(rounds):
            t = timed(plc, "rm -f /data/program.json")
            # A separate stop and start: `restart -t 0` sometimes leaves the container down.
            compose("stop", "-t", "1", plc)
            compose("start", plc)
            a = wait(lambda: watch.alert(plc, "plc_stopped", t), 25, 0.2)
            r = json.loads(inside("backup", "python3", "backup.py", "restore", plc))
            wait(lambda: watch.quiet(plc), 20, 0.2)
            closed = [x["closed"] for x in watch.s["alerts"] if x["asset"] == plc and x["opened"] >= t]
            ok = bool(r["ok"] and a and closed and None not in closed)
            out.append({"plc": plc, "ok": ok, "detected": round(a["opened"] - t, 2) if a else None,
                        "running_again": round(max(closed) - t, 2) if ok else None})
        return out
    with ThreadPoolExecutor(3) as pool:
        return [t for r in pool.map(one, PLC_IP) for t in r]


TRACE = "import sqlite3, json; print(json.dumps(sqlite3.connect('file:/data/historian.db?mode=ro', uri=True)" \
        ".execute(\"select ts, vib from samples where plc='plc1' and ts between %f and %f order by ts\").fetchall()))"


def early_warning(watch, rounds):
    """Wear a bearing slowly. Compare the statistical drift rule with the fixed alarm limit."""
    def one(plc):
        out = []
        for _ in range(rounds):
            time.sleep(random.random())
            t = timed(plc, fault_cmd("bearing_wear"))
            limit = wait(lambda: watch.alert(plc, "vib_high", t), 90)
            drift = watch.alert(plc, "vibration_drift", t)
            inside(plc, "rm", "-f", "/tmp/fault.json")
            time.sleep(1)
            wait(lambda: watch.quiet(plc), 60)
            out.append({"plc": plc, "drift_rule": round(drift["opened"] - t, 2) if drift else None,
                        "fixed_limit": round(limit["opened"] - t, 2) if limit else None})
            if plc == "plc1" and len(out) == 1 and limit:       # keep one run for the chart
                rows = json.loads(inside("monitor", "python3", "-c", TRACE % (t - 15, limit["opened"] + 1)))
                out[0]["trace"] = [[round(ts - t, 1), vib] for ts, vib in rows]
        return out
    with ThreadPoolExecutor(3) as pool:
        return [t for r in pool.map(one, PLC_IP) for t in r]


def baseline():
    """Mean and spread of vibration with the pump on and off, from recorded healthy history."""
    rows = json.loads(inside("monitor", "python3", "-c", "import sqlite3, json; print(json.dumps(sqlite3.connect("
                             "'file:/data/historian.db?mode=ro', uri=True).execute('select plc, pump, vib from samples').fetchall()))"))
    out = {}
    for plc in PLC_IP:
        for pump, name in ((0, "pump_off"), (1, "pump_on")):
            v = [r[2] for r in rows if r[0] == plc and r[1] == pump]
            if len(v) < 60:
                sys.exit(f"{plc} has only {len(v)} readings with {name}; let the plant run a few minutes first")
            out.setdefault(plc, {})[name] = {"mean": round(statistics.mean(v), 4), "sd": round(statistics.stdev(v), 4), "readings": len(v)}
    (ROOT / "config/vibration_baseline.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(out, indent=1), "\nrun `testbed.py up --build` to load it")


def tampering():
    """Alter backups three ways; the restore must skip them all and use an older good set."""
    now = lambda: json.loads(inside("backup", "python3", "backup.py", "now"))["id"]
    good = now()
    flipped, resigned = now(), now()
    inside("backup", "sh", "-c", f"echo ' ' >> /vault/{flipped}/plc1.json")
    # An intruder edits the program AND recomputes its checksum, but has no signing key.
    inside("backup", "python3", "-c", "import hashlib, json; d='/vault/%s/'; p=json.load(open(d+'plc1.json')); "
           "p['high_sp']=95.0; b=json.dumps(p).encode(); open(d+'plc1.json','wb').write(b); "
           "m=json.load(open(d+'manifest.json')); m['sha256']['plc1.json']=hashlib.sha256(b).hexdigest(); "
           "json.dump(m, open(d+'manifest.json','w'))" % resigned)
    # The PLC itself was altered before the backup ran: correctly signed, still wrong.
    timed("plc1", changed_program("plc1"))
    poisoned = now()
    r = json.loads(inside("backup", "python3", "backup.py", "restore", "plc1"))
    reasons = {x["id"]: x["reason"] for x in r["rejected"]}
    return {"attempts": 3, "rejected": sum(i in reasons for i in (flipped, resigned, poisoned)),
            "reasons": [reasons.get(i) for i in (flipped, resigned, poisoned)],
            "restored_from_good_set": r["ok"] and r["from"] <= good}


COUNT = "import json, sqlite3; print(json.dumps(sqlite3.connect('file:/data/historian.db?mode=ro', uri=True).execute(" \
        "'select count(*), max(ts) from samples').fetchone()))"


def historian_recovery():
    inside("backup", "python3", "backup.py", "now")
    time.sleep(8)                                     # history written after the backup is what we stand to lose
    compose("stop", "-t", "1", "monitor")
    volume_cmd = ["docker", "run", "--rm", "-v", "ot-testbed_historian-data:/data", "--entrypoint", "python3", IMAGE, "-c"]
    before = json.loads(run(*volume_cmd, COUNT))
    run(*volume_cmd, "f=open('/data/historian.db','r+b'); f.seek(0); f.write(b'\\0'*8192)")
    t = time.time()
    compose("start", "monitor")
    wait(lambda: any(a["rule"] == "historian_damaged" for a in status()["alerts"]), 20)
    detected = time.time() - t
    time.sleep(3)                                     # readings keep arriving into memory meanwhile
    r = json.loads(inside("backup", "python3", "backup.py", "restore", "historian"))
    ok = wait(lambda: not status()["historian_damaged"], 10)
    kept = json.loads(inside("monitor", "python3", "-c", COUNT.replace("from samples", f"from samples where ts <= {before[1]}")))[0]
    return {"ok": bool(r["ok"] and ok), "rows_before": before[0], "rows_recovered": kept,
            "rows_lost": before[0] - kept, "seconds_of_history_lost": round((before[0] - kept) / 3, 1),
            "detected": round(detected, 2), "restored": round(time.time() - t, 2)}


def island(seconds=20):
    """Lose the firewall, monitor and backup together. Do the PLCs keep the plant in range?"""
    read = ("import json,time\nfrom modbus import Client\nout=[]\nfor _ in range(%d):\n c=Client('127.0.0.1')\n "
            "out.append(c.inputs(0,5))\n c.sock.close()\n time.sleep(1)\nprint(json.dumps(out))" % seconds)
    compose("stop", "-t", "1", "firewall", "monitor", "backup")
    try:
        with ThreadPoolExecutor(3) as pool:
            data = dict(zip(PLC_IP, pool.map(lambda p: json.loads(inside(p, "python3", "-c", read)), PLC_IP)))
    finally:
        compose("start", "firewall")
        compose("up", "-d", "--no-build")
        back = wait(lambda: len([p for p in status()["plcs"].values() if p["reading"]]) == 3, 30)
    ok = {}
    for p, rows in data.items():
        lo, hi = PROGRAMS[p]["low_sp"] - 1, PROGRAMS[p]["high_sp"] + 1
        ok[p] = all(lo <= r[0] / 100 <= hi for r in rows) and all(a[4] != b[4] for a, b in zip(rows, rows[1:]))
    return {"seconds": seconds, "plcs_in_range": sum(ok.values()), "plcs": 3, "monitoring_returned": bool(back)}


def experiment(rounds):
    t0 = time.time()
    if not wait(lambda: all(a["closed"] for a in status()["alerts"]), 70):
        sys.exit("there are open alerts; run `testbed.py status` first")
    inside("backup", "python3", "backup.py", "now")
    res = {"date": time.strftime("%Y-%m-%d"), "rounds": rounds}
    print("1/6 segmentation ...", flush=True)
    res["segmentation"] = segmentation()
    watch = Watch()
    wait(lambda: watch.quiet("plc1"), 20)
    print(f"2/6 rogue devices and 3/6 {rounds * 18} faults ...", flush=True)
    with ThreadPoolExecutor(2) as pool:              # these do not touch the same machines
        rogue, trial = pool.submit(rogue_devices, watch), pool.submit(faults, watch, rounds)
        res["rogue_devices"], res["faults"] = rogue.result(), trial.result()
    print("4/6 PLC recovery ...", flush=True)
    res["plc_recovery"] = plc_recovery(watch, rounds)
    print("     early warning (slow bearing wear) ...", flush=True)
    res["early_warning"] = early_warning(watch, min(rounds, 3))
    watch.stop = True
    print("5/6 backup tampering and historian recovery ...", flush=True)
    res["tampering"] = tampering()
    res["historian"] = historian_recovery()
    print("6/6 loss of all supervision ...", flush=True)
    res["island"] = island()
    res["minutes"] = round((time.time() - t0) / 60, 1)
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "results.json").write_text(json.dumps(res, indent=1))
    write_report()
    problems = check(res)
    print("\nALL CHECKS PASSED" if not problems else "\nCHECKS FAILED: " + "; ".join(problems))
    sys.exit(bool(problems))


def check(r):
    """What must hold for the design to be working. Used by the automated build."""
    s, tests = r["segmentation"]["segmented"], {}
    tests["segmentation leaves unneeded paths open"] = s["unneeded_reachable"] == 0
    tests["a needed path is blocked"] = s["needed_working"] == s["needed"]
    tests["a setpoint can be changed across zones"] = not (s["office_can_change_setpoint"] or s["monitor_can_change_setpoint"])
    tests["the firewall can be bypassed"] = not r["segmentation"]["bypass_via_host"]
    tests["a rogue device was missed"] = None not in r["rogue_devices"]
    tests["a fault was missed"] = all(t["latency"] is not None for t in r["faults"])
    tests["slow wear was missed"] = all(t["drift_rule"] is not None for t in r["early_warning"])
    tests["a PLC was not recovered"] = all(t["ok"] for t in r["plc_recovery"])
    tests["an altered backup was accepted"] = r["tampering"]["rejected"] == 3 and r["tampering"]["restored_from_good_set"]
    tests["the historian was not recovered"] = r["historian"]["ok"]
    tests["the plant did not run by itself"] = r["island"]["plcs_in_range"] == 3 and r["island"]["monitoring_returned"]
    return [name for name, ok in tests.items() if not ok]


def soak(minutes):
    s0, t0 = status(), time.time()
    time.sleep(minutes * 60)
    s = status()
    new = [a for a in s["alerts"] if a["opened"] > s0["time"]]
    out = {"minutes": round((time.time() - t0) / 60, 1), "polls": s["stats"]["polls"] - s0["stats"]["polls"],
           "false_alarms": len(new), "alerts": [[a["asset"], a["rule"], a["detail"]] for a in new]}
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "soak.json").write_text(json.dumps(out, indent=1))
    print(out)
    if (RESULTS / "results.json").exists():
        write_report()


def spread(xs):
    xs = [x for x in xs if x is not None]
    return f"{statistics.median(xs):.1f} s | {max(xs):.1f} s" if xs else "- | -"


def write_report():
    r = json.loads((RESULTS / "results.json").read_text())
    f, s = r["segmentation"]["flat"], r["segmentation"]["segmented"]
    yes = lambda b: "yes" if b else "no"
    L = [f"# Measured results ({r['date']})", "",
         "Generated by `python3 testbed.py experiment`. All traffic is simulated on one computer, so the times show "
         "how the design behaves, not how fast a real plant would be.", "", "## Segmentation", "",
         "| Measure | Flat network | Segmented network |", "|---|---|---|",
         f"| Cross-zone paths tested | {f['paths']} | {s['paths']} |",
         f"| Unneeded paths open | {f['unneeded_reachable']} | {s['unneeded_reachable']} |",
         f"| Needed paths working | {f['needed_working']} of {f['needed']} | {s['needed_working']} of {s['needed']} |",
         f"| Office computer can change a PLC setpoint | {yes(f['office_can_change_setpoint'])} | {yes(s['office_can_change_setpoint'])} |",
         f"| Monitoring server can change a PLC setpoint | {yes(f['monitor_can_change_setpoint'])} | {yes(s['monitor_can_change_setpoint'])} |",
         "", f"Office computer reached a PLC by routing around the firewall: {yes(r['segmentation']['bypass_via_host'])}.",
         "", "## Detection", "", "| Event | Detected | Median time | Slowest |", "|---|---|---|---|"]
    rg = r["rogue_devices"]
    L.append(f"| Unapproved device joins control zone | {sum(x is not None for x in rg)} of {len(rg)} | {spread(rg)} |")
    for k in FAULTS:
        x = [t["latency"] for t in r["faults"] if t["fault"] == k]
        L.append(f"| {k.replace('_', ' ').capitalize()} | {sum(v is not None for v in x)} of {len(x)} | {spread(x)} |")
    allx = [t["latency"] for t in r["faults"]]
    L.append(f"| **All faults** | {sum(v is not None for v in allx)} of {len(allx)} | {spread(allx)} |")
    L += ["", f"Trials that also raised an unrelated alert: {sum(bool(t['extra_alerts']) for t in r['faults'])} of {len(allx)}."]
    if (RESULTS / "soak.json").exists():
        k = json.loads((RESULTS / "soak.json").read_text())
        L.append(f"False alarms with no fault present: {k['false_alarms']} in {k['minutes']:.0f} minutes ({k['polls']} PLC polls).")
    e = r["early_warning"]
    L += ["", "## Early warning of slow wear", "", "| Rule | Detected | Median time | Slowest |", "|---|---|---|---|"]
    for key, name in (("drift_rule", "Statistical drift rule (EWMA)"), ("fixed_limit", "Fixed alarm limit")):
        x = [t[key] for t in e]
        L.append(f"| {name} | {sum(v is not None for v in x)} of {len(x)} | {spread(x)} |")
    L += ["", "Simulated bearing wear adds 0.05 mm/s of vibration every second, far faster than real wear."]
    p, h, t, i = r["plc_recovery"], r["historian"], r["tampering"], r["island"]
    L += ["", "## Recovery", "", "| Drill | Success | Median time | Slowest |", "|---|---|---|---|",
          f"| Erased PLC detected | {sum(x['detected'] is not None for x in p)} of {len(p)} | {spread([x['detected'] for x in p])} |",
          f"| Erased PLC running its approved program again | {sum(x['ok'] for x in p)} of {len(p)} | {spread([x['running_again'] for x in p])} |",
          "", f"- Damaged historian restored: {yes(h['ok'])}. {h['rows_recovered']} of {h['rows_before']} rows recovered; "
          f"{h['rows_lost']} rows, about {h['seconds_of_history_lost']} s of history, were newer than the last backup and were lost.",
          f"- Altered backups refused: {t['rejected']} of {t['attempts']} ({'; '.join(str(x) for x in t['reasons'])}). "
          f"Older good copy used instead: {yes(t['restored_from_good_set'])}.",
          f"- Firewall, monitor and backup all stopped for {i['seconds']} s: {i['plcs_in_range']} of {i['plcs']} PLCs kept "
          f"their tanks in range. Monitoring came back by itself: {yes(i['monitoring_returned'])}.", ""]
    (RESULTS / "results.md").write_text("\n".join(L))
    print("\n".join(L))


# ---------------------------------------------------------------- dashboard

def dashboard():
    rows = json.loads(inside("monitor", "python3", "-c",
        "import sqlite3, json, time; d=sqlite3.connect('file:/data/historian.db?mode=ro', uri=True); "
        "print(json.dumps(d.execute('select ts,plc,level,temp from samples where ts>? order by ts', (time.time()-600,)).fetchall()))"))
    data = {"status": status(), "history": rows, "programs": PROGRAMS,
            "assets": json.loads((ROOT / "config/assets.json").read_text())["assets"]}
    if (RESULTS / "results.json").exists():
        data["results"] = json.loads((RESULTS / "results.json").read_text())
    page = (ROOT / "dashboard.template.html").read_text().replace("__DATA__", json.dumps(data).replace("<", "\\u003c"))
    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "docs/index.html").write_text(page)          # docs/ is what GitHub Pages serves
    print("wrote docs/index.html")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["up", "status", "dashboard", "experiment", "soak", "report", "baseline", "down"])
    ap.add_argument("--rounds", type=int, default=1)
    ap.add_argument("--minutes", type=float, default=5)
    ap.add_argument("--wipe", action="store_true")
    ap.add_argument("--build", action="store_true", help="rebuild the image after changing the code")
    a = ap.parse_args()
    if a.command == "down":
        compose("down", "-t", "1", *(["-v"] if a.wipe else []))
    else:
        {"up": up, "status": show, "dashboard": dashboard, "report": write_report, "baseline": baseline,
         "experiment": lambda: experiment(a.rounds), "soak": lambda: soak(a.minutes)}[a.command]()

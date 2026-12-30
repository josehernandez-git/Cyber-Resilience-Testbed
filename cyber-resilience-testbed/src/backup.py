"""Backup vault. Pulls PLC programs and the historian, signs every backup set, and restores
only from a set whose signature is valid and whose program matches the approved checksum.

  backup.py serve | now | list | restore <plc1|plc2|plc3|historian>
"""
import hashlib
import hmac
import json
import os
import shutil
import sys
import time

from common import crc, http, load

VAULT, EVERY, KEEP = "/vault", 30, 40
SIGN = os.environ.get("BACKUP_KEY", "").encode()
CFG, PROGRAMS = load("assets.json"), load("programs.json")
PLC_IP = {a["id"]: a["ip"] for a in CFG["assets"] if a["type"] == "PLC"}
MONITOR = "http://10.10.20.10:8000"


def sign(data):
    return hmac.new(SIGN, data, hashlib.sha256).hexdigest()


def take():
    files, missing = {}, []
    for name, ip in PLC_IP.items():
        try:
            files[name + ".json"] = http("GET", f"http://{ip}:9100/program", timeout=2)
        except OSError:
            missing.append(name)
    try:
        files["historian.db"] = http("GET", MONITOR + "/backup")
    except OSError:
        missing.append("historian")
    set_id = str(time.time_ns() // 1_000_000)
    tmp = f"{VAULT}/.{set_id}"
    os.mkdir(tmp)
    for name, data in files.items():
        with open(f"{tmp}/{name}", "wb") as f:
            f.write(data)
    manifest = json.dumps({"id": set_id, "missing": missing,
                           "sha256": {n: hashlib.sha256(d).hexdigest() for n, d in files.items()}}).encode()
    with open(f"{tmp}/manifest.json", "wb") as f:
        f.write(manifest)
    with open(f"{tmp}/manifest.sig", "w") as f:
        f.write(sign(manifest))
    os.rename(tmp, f"{VAULT}/{set_id}")            # a half-written set is never visible
    prune()
    return {"id": set_id, "missing": missing}


def sets():
    return sorted((d for d in os.listdir(VAULT) if d.isdigit()), reverse=True)


def read(set_id, name):
    """Return the file, or raise ValueError with the reason it cannot be trusted."""
    d = f"{VAULT}/{set_id}"
    try:
        with open(f"{d}/manifest.json", "rb") as f:
            manifest = f.read()
        with open(f"{d}/manifest.sig") as f:
            if not hmac.compare_digest(f.read(), sign(manifest)):
                raise ValueError("bad signature")
        want = json.loads(manifest)["sha256"].get(name)
        if want is None:
            raise ValueError("not in this set")
        with open(f"{d}/{name}", "rb") as f:
            data = f.read()
    except OSError as e:
        raise ValueError(f"unreadable: {e}")
    if hashlib.sha256(data).hexdigest() != want:
        raise ValueError("contents changed after backup")
    if name[:-5] in PROGRAMS and crc(json.loads(data)) != crc(PROGRAMS[name[:-5]]):
        raise ValueError("program is not the approved version")
    return data


def newest_good(item):
    name = "historian.db" if item == "historian" else item + ".json"
    rejected = []
    for s in sets():
        try:
            return s, read(s, name), rejected
        except ValueError as e:
            rejected.append({"id": s, "reason": str(e)})
    return None, None, rejected


def prune():
    """Keep recent sets, and never delete the newest good copy of anything."""
    needed = {newest_good(i)[0] for i in [*PLC_IP, "historian"]}
    for s in sets()[KEEP:]:
        if s not in needed:
            shutil.rmtree(f"{VAULT}/{s}")


def restore(item):
    t = time.time()
    set_id, data, rejected = newest_good(item)
    if data is None:
        return {"ok": False, "rejected": rejected}
    if item == "historian":
        http("PUT", MONITOR + "/restore", data)
    else:
        url = f"http://{PLC_IP[item]}:9100/program"
        http("PUT", url, data)
        if crc(json.loads(http("GET", url))) != crc(PROGRAMS[item]):   # read back, do not assume
            return {"ok": False, "rejected": rejected, "error": "read-back mismatch"}
    return {"ok": True, "item": item, "from": set_id, "rejected": rejected, "seconds": round(time.time() - t, 3)}


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "serve":
        time.sleep(3)                              # let the PLCs finish starting
        while True:
            print("backup", take())
            time.sleep(EVERY)
    result = {"now": take, "list": sets}[cmd]() if cmd != "restore" else restore(sys.argv[2])
    print(json.dumps(result))

"""A simulated PLC: a tank that drains, and a pump the control logic switches on and off.

Port 502 is Modbus. Port 9100 is the engineering port used to read or load the program.
Without a valid program the PLC goes to STOP and turns its pump off.
"""
import http.server
import json
import os
import random
import threading
import time

from common import crc, key_ok, load
from modbus import Server

SCAN = 0.2
PROGRAM = "/data/program.json"
FAULT = "/tmp/fault.json"      # written only by the experiment driver, through docker exec


def valid(p):
    try:
        return 0 < p["low_sp"] < p["high_sp"] < 100 and 0 < p["max_temp"] < 150
    except (TypeError, KeyError):
        return False


class PLC:
    def __init__(self, name):
        asset = next(a for a in load("assets.json")["assets"] if a["id"] == name)
        self.identity = [asset["vendor"], asset["product"], asset["revision"]]
        self.level, self.temp, self.vib = random.uniform(45, 55), 45.0, 1.5
        self.pump, self.heartbeat, self.fault = False, 0, {}
        self.frozen_level, self.wear = None, 0.0
        self.program = None
        if not os.path.exists("/data/commissioned"):   # factory commissioning, first start only
            self.save(load("programs.json")[name])
            open("/data/commissioned", "w").close()
        try:
            with open(PROGRAM) as f:
                self.install(json.load(f))
        except (OSError, ValueError):
            print("no valid program: STOP")

    def save(self, program):
        with open(PROGRAM + ".tmp", "w") as f:
            json.dump(program, f)
        os.replace(PROGRAM + ".tmp", PROGRAM)

    def install(self, program):
        if not valid(program):
            raise ValueError("invalid program")
        self.low, self.high = program["low_sp"], program["high_sp"]
        self.program = program

    # --- Modbus view of the device ---
    def inputs(self):
        level = self.frozen_level if self.frozen_level is not None else self.level
        c = crc(self.program)
        return [int(level * 100), 1200 if self.pump else 0, int(self.temp * 10),
                int(self.vib * 100), self.heartbeat, int(self.pump),
                int(self.program is not None), c >> 16, c & 0xFFFF]

    def holding(self):
        return [int(self.low * 10), int(self.high * 10)] if self.program else [0, 0]

    def write(self, reg, value):
        if self.program:
            if reg == 0:
                self.low = value / 10
            else:
                self.high = value / 10

    # --- one scan: read sensors, run logic, drive the pump ---
    def scan(self):
        try:
            with open(FAULT) as f:
                self.fault = json.load(f)
        except (OSError, ValueError):
            self.fault = {}
        kind = self.fault.get("type")
        if kind == "frozen_scan":
            return
        self.frozen_level = (self.frozen_level or self.level) if kind == "stuck_sensor" else None
        self.heartbeat = (self.heartbeat + 1) & 0xFFFF
        if self.program:
            if self.temp > self.program["max_temp"]:
                self.pump = False                      # safety trip
            elif self.level < self.low:
                self.pump = True
            elif self.level > self.high:
                self.pump = False
        else:
            self.pump = False
        self.level += (0.7 if self.pump else -0.5) * SCAN + random.gauss(0, 0.02)
        self.level = min(100, max(0, self.level))
        if kind == "overheat":
            self.temp += 5 * SCAN
        else:
            target = 55 if self.pump else 45
            if self.temp > 70:
                self.temp = 60                          # cooled down after the test fault
            self.temp += (target - self.temp) * 0.02 + random.gauss(0, 0.05)
        self.wear = self.wear + 0.05 * SCAN if kind == "bearing_wear" else 0.0    # mm/s of extra vibration
        self.vib = 1.5 + (0.6 if self.pump else 0) + self.wear + random.gauss(0, 0.03)


def engineering(plc):
    class H(http.server.BaseHTTPRequestHandler):
        def reply(self, code, body=b""):
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if not key_ok(self.headers):
                return self.reply(403)
            self.reply(200, json.dumps(plc.program).encode())

        def do_PUT(self):
            if not key_ok(self.headers):
                return self.reply(403)
            try:
                program = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                plc.install(program)
            except (ValueError, TypeError):
                return self.reply(400)
            plc.save(program)
            self.reply(204)

        def log_message(self, *_):
            pass
    return http.server.ThreadingHTTPServer(("", 9100), H)


if __name__ == "__main__":
    plc = PLC(os.environ["PLC"])
    threading.Thread(target=Server(("", 502), plc).serve_forever, daemon=True).start()
    threading.Thread(target=engineering(plc).serve_forever, daemon=True).start()
    while True:
        plc.scan()
        time.sleep(SCAN)

"""Logic tests that need no Docker:  python3 -m unittest discover tests"""
import json
import os
import random
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
os.environ.update(CONFIG_DIR=str(ROOT / "config"), BACKUP_KEY="test-key", TESTBED_KEY="k")
sys.path.insert(0, str(ROOT / "src"))
import backup  # noqa: E402
import modbus  # noqa: E402
from common import canonical, crc  # noqa: E402
from rules import Ewma, Health  # noqa: E402

VIB = {"pump_on": {"mean": 2.1, "sd": 0.03}, "pump_off": {"mean": 1.5, "sd": 0.03}}
BASE = {"crc": 7, "low_sp": 40.0, "high_sp": 60.0}


def reading(n, **kw):
    return {"level": 50 + n * 0.1, "temp": 45.0, "vib": 1.5, "pump": 0, "heartbeat": n, "running": 1,
            "crc": 7, "low_sp": 40.0, "high_sp": 60.0, **kw}


class Rules(unittest.TestCase):
    def feed(self, readings):
        h = Health(BASE, VIB)
        return [set(h.check(r)) for r in readings]

    def test_healthy_plc_raises_nothing(self):
        self.assertEqual(self.feed(reading(n) for n in range(50)), [set()] * 50)

    def test_one_missed_poll_is_tolerated_two_are_not(self):
        self.assertEqual(self.feed([reading(1), None, None]), [set(), set(), {"offline"}])

    def test_stuck_sensor_needs_five_identical_levels(self):
        out = self.feed(reading(n, level=50.0) for n in range(5))
        self.assertEqual(out, [set()] * 4 + [{"stuck_sensor"}])

    def test_frozen_scan_is_not_also_called_a_stuck_sensor(self):
        self.assertEqual(self.feed([reading(1)] * 6)[-1], {"frozen_scan"})

    def test_single_temperature_spike_is_ignored(self):
        out = self.feed([reading(1), reading(2, temp=90.0), reading(3), reading(4, temp=90.0), reading(5, temp=90.0)])
        self.assertEqual(out[1:], [set(), set(), set(), {"temp_high"}])

    def test_changes_from_the_approved_program(self):
        self.assertEqual(self.feed([reading(1, high_sp=95.0)]), [{"setpoint_changed"}])
        self.assertEqual(self.feed([reading(1, crc=8)]), [{"logic_changed"}])


class Drift(unittest.TestCase):
    def test_no_false_alarm_in_a_simulated_day_of_noise(self):
        rng, chart = random.Random(1), Ewma(VIB)
        self.assertFalse(any(chart.drifting(rng.gauss(2.1, 0.03), 1) for _ in range(86_400)))

    def test_small_shift_is_found_long_before_a_fixed_limit(self):
        rng, chart = random.Random(2), Ewma(VIB)
        hit = next(n for n in range(200) if chart.drifting(rng.gauss(2.1 + 0.01 * n, 0.03), 1))
        self.assertLess(hit, 20)                      # the 4.0 limit would need 190 readings

    def test_pump_starting_is_not_drift(self):
        chart = Ewma(VIB)
        self.assertFalse(any(chart.drifting(2.1 if n % 20 > 9 else 1.5, n % 20 > 9) for n in range(200)))


class Device:
    identity = ["V", "P", "1.0"]

    def __init__(self):
        self.h = [400, 600]

    def holding(self):
        return self.h

    def inputs(self):
        return [1, 2, 65535]

    def write(self, reg, value):
        self.h[reg] = value


class Modbus(unittest.TestCase):
    def setUp(self):
        self.server = modbus.Server(("127.0.0.1", 0), Device())
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.port = self.server.server_address[1]
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def test_read_write_identify(self):
        with modbus.Client("127.0.0.1", self.port) as c:
            self.assertEqual(c.inputs(0, 3), [1, 2, 65535])
            c.write(1, 700)
            self.assertEqual(c.holding(0, 2), [400, 700])
            self.assertEqual(c.identity(), {"vendor": "V", "product": "P", "revision": "1.0"})

    def test_bad_requests_get_an_error_not_a_crash(self):
        with modbus.Client("127.0.0.1", self.port) as c:
            for call in (lambda: c.inputs(2, 5), lambda: c.write(9, 1), lambda: c.request(b"\x07")):
                self.assertRaises(modbus.ModbusError, call)
            self.assertEqual(c.inputs(0, 1), [1])

    def test_garbage_closes_only_that_connection(self):
        with socket.create_connection(("127.0.0.1", self.port), 2) as s:
            s.sendall(b"GET / HTTP/1.1\r\n\r\n")
            self.assertEqual(s.recv(10), b"")
        with modbus.Client("127.0.0.1", self.port) as c:
            self.assertEqual(c.inputs(0, 1), [1])


class Vault(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        backup.VAULT = self.dir.name

    def make(self, set_id, program):
        data = canonical(program)
        d = Path(self.dir.name, set_id)
        d.mkdir()
        manifest = json.dumps({"id": set_id, "sha256": {"plc1.json": backup.hashlib.sha256(data).hexdigest()}}).encode()
        (d / "plc1.json").write_bytes(data)
        (d / "manifest.json").write_bytes(manifest)
        (d / "manifest.sig").write_text(backup.sign(manifest))

    def test_restore_skips_a_signed_backup_of_an_unapproved_program(self):
        good = backup.PROGRAMS["plc1"]
        self.make("1", good)
        self.make("2", dict(good, high_sp=95.0))
        set_id, data, rejected = backup.newest_good("plc1")
        self.assertEqual((set_id, crc(json.loads(data))), ("1", crc(good)))
        self.assertEqual(rejected, [{"id": "2", "reason": "program is not the approved version"}])

    def test_pruning_keeps_the_only_good_copy(self):
        self.make("1", backup.PROGRAMS["plc1"])
        for n in range(2, 60):
            self.make(str(n), dict(backup.PROGRAMS["plc1"], high_sp=95.0))
        backup.prune()
        self.assertEqual(len(backup.sets()), backup.KEEP + 1)
        self.assertEqual(backup.newest_good("plc1")[0], "1")


if __name__ == "__main__":
    unittest.main()

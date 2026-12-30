"""Health rules. Pure functions of recent readings, so they can be unit tested."""
import math
from collections import deque

LIMITS = {"temp": 70.0, "vib": 4.0}      # warn below the PLC's own 75-80 C safety trip
STUCK_POLLS = 5                           # a live level always moves between polls
FROZEN_POLLS = 3
OFFLINE_POLLS = 2
CONFIRM_POLLS = 2                         # threshold must be crossed twice in a row


class Ewma:
    """Exponentially weighted moving average control chart (Roberts, 1959).

    Averages the recent differences from normal vibration, so a slow drift adds up while
    random noise cancels out. The limit is `width` standard deviations of that average:
    5 rather than the textbook 3, because this chart is checked every second, all year.
    """
    def __init__(self, baseline, weight=0.2, width=5.0):
        self.baseline, self.weight, self.z = baseline, weight, 0.0
        self.limit = width * math.sqrt(weight / (2 - weight))

    def drifting(self, value, pump):
        b = self.baseline["pump_on" if pump else "pump_off"]    # a running pump vibrates more
        self.z += self.weight * ((value - b["mean"]) / b["sd"] - self.z)
        return self.z > self.limit


class Health:
    def __init__(self, baseline, vibration):
        self.baseline = baseline          # approved crc, low_sp, high_sp
        self.vibration = vibration        # normal mean and sd, pump on and pump off
        self.ewma = Ewma(vibration)
        self.history = deque(maxlen=STUCK_POLLS)
        self.missed = 0

    def check(self, r):
        """r is a reading dict, or None when the PLC did not answer. Returns {rule: detail}."""
        if r is None:
            self.missed += 1
            self.history.clear()
            self.ewma = Ewma(self.vibration)
            return {"offline": f"no answer to {self.missed} polls"} if self.missed >= OFFLINE_POLLS else {}
        self.missed = 0
        self.history.append(r)
        h, out = list(self.history), {}
        if len(h) >= FROZEN_POLLS and len({x["heartbeat"] for x in h[-FROZEN_POLLS:]}) == 1:
            out["frozen_scan"] = "PLC answers but its control loop is not running"
        elif len(h) == STUCK_POLLS and len({x["level"] for x in h}) == 1:
            out["stuck_sensor"] = f"level has read exactly {r['level']} for {STUCK_POLLS} polls"
        for name, limit in LIMITS.items():
            if len(h) >= CONFIRM_POLLS and all(x[name] > limit for x in h[-CONFIRM_POLLS:]):
                out[name + "_high"] = f"{name} {r[name]} is above {limit}"
        if self.ewma.drifting(r["vib"], r["pump"]):
            out["vibration_drift"] = f"vibration {r['vib']} mm/s is drifting above its normal level"
        if not r["running"]:
            out["plc_stopped"] = "PLC has no valid program"
        elif r["crc"] != self.baseline["crc"]:
            out["logic_changed"] = f"program checksum {r['crc']:08x}, approved {self.baseline['crc']:08x}"
        elif (r["low_sp"], r["high_sp"]) != (self.baseline["low_sp"], self.baseline["high_sp"]):
            out["setpoint_changed"] = (f"setpoints {r['low_sp']}/{r['high_sp']}, approved "
                                       f"{self.baseline['low_sp']}/{self.baseline['high_sp']}")
        return out

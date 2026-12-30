"""Connection tests run from inside a container.
  probe.py scan <ip:port,...>            which of these can this machine reach?
  probe.py write <ip> <register> <value> try to change a PLC setpoint
"""
import json
import socket
import sys
from concurrent.futures import ThreadPoolExecutor

from modbus import Client


def reach(target):
    ip, port = target.split(":")
    try:
        socket.create_connection((ip, int(port)), 1.5).close()
        return target, True
    except OSError:
        return target, False


if sys.argv[1] == "scan":
    with ThreadPoolExecutor(16) as pool:
        print(json.dumps(dict(pool.map(reach, sys.argv[2].split(",")))))
else:
    ip, reg, value = sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
    try:
        with Client(ip, timeout=1.5) as c:
            before = c.holding(reg, 1)[0]
            c.write(reg, value)
            print(json.dumps({"changed": c.holding(reg, 1)[0] == value, "before": before}))
    except OSError as e:
        print(json.dumps({"changed": False, "error": str(e)}))

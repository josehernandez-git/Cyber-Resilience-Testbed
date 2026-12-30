"""Loads the firewall policy, then tells the monitor which devices the firewall can see
(ARP table) and which connections it refused."""
import json
import subprocess
import time

from common import http


def nft(*args):
    return subprocess.run(["nft", *args], check=True, capture_output=True, text=True).stdout


def denied():
    for item in json.loads(nft("-j", "list", "set", "inet", "plant", "denied"))["nftables"]:
        for e in item.get("set", {}).get("elem", []):
            yield (e["elem"]["val"] if "elem" in e else e)["concat"]


def arp():
    with open("/proc/net/arp") as f:
        for line in list(f)[1:]:
            ip, _, flags, mac, *_ = line.split()
            if int(flags, 16) & 2:                 # 2 = the device really answered
                yield ip, mac


nft("-f", "/firewall/segmented.nft")
print("policy loaded")
while True:
    try:
        http("PUT", "http://10.10.20.10:8000/firewall",
             json.dumps({"arp": list(arp()), "denied": list(denied())}).encode(), 2)
    except (OSError, subprocess.CalledProcessError) as e:
        print("report failed:", e)
    time.sleep(1)

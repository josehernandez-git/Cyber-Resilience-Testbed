import hmac
import json
import os
import urllib.request
import zlib

KEY = os.environ.get("TESTBED_KEY", "")
CONFIG = os.environ.get("CONFIG_DIR", "/config")


def load(name):
    with open(f"{CONFIG}/{name}") as f:
        return json.load(f)


def canonical(program):
    """One exact byte form per program, so equal programs always have equal checksums."""
    return json.dumps(program, sort_keys=True, separators=(",", ":")).encode()


def crc(program):
    return zlib.crc32(canonical(program)) if program else 0


def key_ok(headers):
    return bool(KEY) and hmac.compare_digest(headers.get("X-Key", ""), KEY)


def http(method, url, body=None, timeout=5):
    req = urllib.request.Request(url, data=body, method=method, headers={"X-Key": KEY})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()

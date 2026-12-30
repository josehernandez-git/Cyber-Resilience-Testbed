"""Minimal Modbus/TCP, the protocol most PLCs speak. No external packages.

Message = 7-byte header (transaction id, protocol 0, length, unit id) + function
code + data. Implemented here: 3 read holding registers, 4 read input registers,
6 write one register, 43/14 read device identification.
Modbus has no login and no encryption, which is why the firewall matters.
"""
import socket
import socketserver
import struct


class ModbusError(Exception):
    pass


def _recv(sock, n):
    buf = b""
    while len(buf) < n:
        part = sock.recv(n - len(buf))
        if not part:
            raise ConnectionError("closed")
        buf += part
    return buf


def _read_message(sock):
    tid, proto, length, unit = struct.unpack(">HHHB", _recv(sock, 7))
    if proto != 0 or not 2 <= length <= 254:
        raise ConnectionError("not Modbus")
    return tid, unit, _recv(sock, length - 1)


class Client:
    def __init__(self, host, port=502, timeout=0.8):
        self.sock = socket.create_connection((host, port), timeout)
        self.tid = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.sock.close()

    def request(self, pdu):
        self.tid = (self.tid + 1) & 0xFFFF
        self.sock.sendall(struct.pack(">HHHB", self.tid, 0, len(pdu) + 1, 1) + pdu)
        tid, _, reply = _read_message(self.sock)
        if tid != self.tid:
            raise ModbusError("transaction id mismatch")
        if reply[0] & 0x80:
            raise ModbusError(f"exception code {reply[1]}")
        return reply

    def _read(self, fc, start, count):
        r = self.request(struct.pack(">BHH", fc, start, count))
        return list(struct.unpack(f">{count}H", r[2:2 + 2 * count]))

    def holding(self, start, count):
        return self._read(3, start, count)

    def inputs(self, start, count):
        return self._read(4, start, count)

    def write(self, reg, value):
        self.request(struct.pack(">BHH", 6, reg, value))

    def identity(self):
        r = self.request(bytes([43, 14, 1, 0]))
        out, pos = {}, 7
        for _ in range(r[6]):
            oid, size = r[pos], r[pos + 1]
            out[oid] = r[pos + 2:pos + 2 + size].decode()
            pos += 2 + size
        return {"vendor": out.get(0), "product": out.get(1), "revision": out.get(2)}


class Server(socketserver.ThreadingTCPServer):
    """`device` needs: inputs(), holding() -> lists; write(reg, value); identity -> 3 strings."""
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, device):
        self.device = device
        super().__init__(addr, _Handler)


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(30)
        try:
            while True:
                tid, unit, pdu = _read_message(self.request)
                reply = self.answer(pdu)
                self.request.sendall(struct.pack(">HHHB", tid, 0, len(reply) + 1, unit) + reply)
        except (OSError, struct.error):
            pass

    def answer(self, pdu):
        dev, fc = self.server.device, pdu[0]
        if fc in (3, 4) and len(pdu) == 5:
            start, count = struct.unpack(">HH", pdu[1:])
            regs = dev.holding() if fc == 3 else dev.inputs()
            if not 1 <= count <= 125:
                return bytes([fc | 0x80, 3])
            if start + count > len(regs):
                return bytes([fc | 0x80, 2])          # illegal data address
            return struct.pack(f">BB{count}H", fc, 2 * count, *regs[start:start + count])
        if fc == 6 and len(pdu) == 5:
            reg, value = struct.unpack(">HH", pdu[1:])
            if reg >= len(dev.holding()):
                return bytes([0x86, 2])
            dev.write(reg, value)
            return pdu
        if fc == 43 and pdu[1:2] == b"\x0e":
            objs = b"".join(bytes([i, len(s)]) + s.encode() for i, s in enumerate(dev.identity))
            return bytes([43, 14, 1, 1, 0, 0, len(dev.identity)]) + objs
        return bytes([(fc | 0x80) & 0xFF, 1])            # illegal function

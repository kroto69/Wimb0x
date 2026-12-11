#!/usr/bin/env python3
"""Benchmark baca /interface via MikroTik API (8728) vs WinBox native.
Protokol API: word = varlen-length + bytes; sentence diakhiri word kosong.
Login: /login -> =ret=challenge -> /login =name= =response=00md5(00+pw+chal)
Usage: bench_api.py <host> <port> <user> <pass>
"""
import socket, hashlib, time, sys

def enc_len(n):
    if n < 0x80: return bytes([n])
    if n < 0x4000: return bytes([(n >> 8) | 0x80, n & 0xFF])
    if n < 0x200000: return bytes([(n >> 16) | 0xC0, (n >> 8) & 0xFF, n & 0xFF])
    if n < 0x10000000: return bytes([(n >> 24) | 0xE0, (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF])
    return bytes([0xF0, (n >> 24) & 0xFF, (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF])

class Api:
    def __init__(self, host, port):
        self.s = socket.create_connection((host, port), timeout=10)
        self.bytes_in = 0
    def _read_len(self):
        b0 = self.s.recv(1)[0]
        if b0 & 0x80 == 0: return b0
        if b0 & 0xC0 == 0x80: return ((b0 & 0x3F) << 8) | self.s.recv(1)[0]
        if b0 & 0xE0 == 0xC0:
            b = self.s.recv(2); return ((b0 & 0x1F) << 16) | (b[0] << 8) | b[1]
        if b0 & 0xF0 == 0xE0:
            b = self.s.recv(3); return ((b0 & 0x0F) << 24) | (b[0] << 16) | (b[1] << 8) | b[2]
        b = self.s.recv(4); return (b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]
    def _read_word(self):
        n = self._read_len(); self.bytes_in += n
        data = b""
        while len(data) < n:
            chunk = self.s.recv(n - len(data)); data += chunk
        return data
    def talk(self, words):
        out = b"".join(enc_len(len(w)) + w for w in words) + enc_len(0)
        self.s.sendall(out)
        resp = []
        while True:
            w = self._read_word()
            if w == b"": break
            resp.append(w)
        return resp
    def login(self, user, pw):
        r = self.talk([b"/login"])
        chal = None
        for w in r:
            if w.startswith(b"=ret="): chal = bytes.fromhex(w[5:].decode())
        if chal is None: raise RuntimeError("no challenge: %r" % r[:3])
        md5 = hashlib.md5(b"\x00" + pw.encode() + chal).hexdigest()
        r2 = self.talk([b"/login", ("=name=" + user).encode(),
                        ("=response=00" + md5).encode()])
        if not any(w == b"!done" for w in r2):
            raise RuntimeError("login gagal: %r" % r2[:3])
    def getall(self, path):
        words = [("/" + path).encode()]
        resp = self.talk(words)
        rows, cur = [], {}
        for w in resp:
            if w == b"!re": cur = {}; rows.append(cur)
            elif w.startswith(b"="):
                k, _, v = w[1:].partition(b"=")
                cur[k.decode()] = v.decode()
        return rows
    def close(self): self.s.close()

def main():
    host, port, user, pw = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
    api = Api(host, port)
    t0 = time.time(); api.login(user, pw); t_login = time.time() - t0
    # baca /interface 3x (seperti pola polling app)
    t0 = time.time()
    rows = None
    for _ in range(3):
        rows = api.getall("interface")
    t_read = (time.time() - t0) / 3
    print(f"API 8728: login={t_login*1000:.0f}ms read/interface(avg3)={t_read*1000:.0f}ms rows={len(rows)} bytes_in_total={api.bytes_in}")
    api.close()

main()

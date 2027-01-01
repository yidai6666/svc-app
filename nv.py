#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
纯 Python 标准库 VLESS-over-WebSocket 服务端（无第三方依赖，单文件）
用途：暗针 recon 判定容器「有 python3 无 node」时的内核兜底，行为与 node_vless.js 一致。
env: NV_UUID  NV_PORT  NV_PATH(默认 /ws，'*' = 任意路径)  NV_HOST(默认 0.0.0.0)  NV_LOG
协议：VLESS 请求头 = ver(1) uuid(16) addonlen(1) addons cmd(1) port(2) atyp(1) addr ...
      VLESS 响应头 = ver(1) addonlen(1)，之后即裸 TCP 流，每个 WS 二进制帧 = 一段流数据
"""
import os
import sys
import socket
import struct
import hashlib
import base64
import threading
import time

UUID = (os.environ.get("NV_UUID") or "").lower().replace("-", "")
PORT = int(os.environ.get("NV_PORT") or "0")
PATH = os.environ.get("NV_PATH") or "/ws"
HOST = os.environ.get("NV_HOST") or "0.0.0.0"
LOG = os.environ.get("NV_LOG") or ""
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
UHEX = bytes.fromhex(UUID) if len(UUID) == 32 else b""


def log(s):
    if not LOG:
        return
    try:
        with open(LOG, "a") as f:
            f.write("%s %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"), s))
    except Exception:
        pass


def dns_a(name, servers=(("1.1.1.1", 53), ("8.8.8.8", 53)), timeout=4):
    """容器 DNS 被污染(0.0.0.0)时的兜底：直连公共 DNS 做 UDP A 查询。"""
    import random
    for srv in servers:
        try:
            tid = random.randint(0, 65535)
            q = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
            for part in name.rstrip(".").split("."):
                q += bytes([len(part)]) + part.encode()
            q += b"\x00" + struct.pack("!HH", 1, 1)
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(timeout)
            s.sendto(q, srv)
            data, _ = s.recvfrom(1024)
            s.close()
            if len(data) < 12:
                continue
            ancount = struct.unpack("!H", data[6:8])[0]
            if not ancount:
                continue
            off = 12
            while off < len(data) and data[off] != 0:
                off += data[off] + 1
            off += 5
            for _ in range(ancount):
                if off >= len(data):
                    break
                if data[off] & 0xC0 == 0xC0:
                    off += 2
                else:
                    while off < len(data) and data[off] != 0:
                        off += data[off] + 1
                    off += 1
                if off + 10 > len(data):
                    break
                rtype, _rc, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
                off += 10
                if rtype == 1 and rdlen == 4 and off + 4 <= len(data):
                    ip = ".".join(str(b) for b in data[off:off + 4])
                    if not ip.startswith("0."):
                        return ip
                off += rdlen
        except Exception:
            continue
    return None


def doh_a(name, timeout=6):
    """DoH 兜底：容器 DNS 被污染 + UDP 53 被劫持时，用 HTTPS 查 A 记录。"""
    import json as _json
    import ssl
    for ip, sni, path in (("1.1.1.1", "cloudflare-dns.com", "/dns-query?name=%s&type=A"),
                          ("8.8.8.8", "dns.google", "/resolve?name=%s&type=A")):
        try:
            ctx = ssl.create_default_context()
            s = socket.create_connection((ip, 443), timeout=timeout)
            ss = ctx.wrap_socket(s, server_hostname=sni)
            req = ("GET " + (path % name) + " HTTP/1.1\r\nHost: " + sni +
                   "\r\nAccept: application/dns-json\r\nConnection: close\r\n\r\n")
            ss.sendall(req.encode())
            buf = b""
            while True:
                d = ss.recv(4096)
                if not d:
                    break
                buf += d
            ss.close()
            body = buf.split(b"\r\n\r\n", 1)[-1]
            j = _json.loads(body.decode("utf-8", "replace"))
            for a in (j.get("Answer") or []):
                if a.get("type") == 1:
                    ip4 = str(a.get("data") or "")
                    if ip4 and not ip4.startswith("0."):
                        return ip4
        except Exception:
            continue
    return None


def ws_send(sock, payload, op=2):
    n = len(payload)
    if n < 126:
        head = bytes([0x80 | op, n])
    elif n < 65536:
        head = bytes([0x80 | op, 126]) + struct.pack(">H", n)
    else:
        head = bytes([0x80 | op, 127]) + struct.pack(">II", 0, n)
    sock.sendall(head + payload)


class Reader(object):
    def __init__(self, sock):
        self.s = sock
        self.b = b""

    def take(self, n):
        while len(self.b) < n:
            d = self.s.recv(65536)
            if not d:
                raise EOFError("eof")
            self.b += d
        out = self.b[:n]
        self.b = self.b[n:]
        return out


def parse_vless(buf):
    if len(buf) < 18:
        return None
    ver = buf[0]
    uid = buf[1:17]
    if UHEX and uid != UHEX:
        return None
    al = buf[17]
    off = 18 + al
    if len(buf) < off + 4:
        return None
    cmd = buf[off]
    port = struct.unpack(">H", buf[off + 1:off + 3])[0]
    at = buf[off + 3]
    off += 4
    if at == 1:
        if len(buf) < off + 4:
            return None
        host = ".".join(str(x) for x in buf[off:off + 4])
        off += 4
    elif at == 2:
        if len(buf) < off + 1:
            return None
        ln = buf[off]
        if len(buf) < off + 1 + ln:
            return None
        host = buf[off + 1:off + 1 + ln].decode("utf-8", "replace")
        off += 1 + ln
    elif at == 3:
        if len(buf) < off + 16:
            return None
        host = ":".join("%x" % struct.unpack(">H", buf[off + i:off + i + 2])[0] for i in range(0, 16, 2))
        off += 16
    else:
        return None
    return (ver, cmd, port, host, buf[off:])


def handle(conn, addr):
    r = Reader(conn)
    while b"\r\n\r\n" not in r.b:
        d = conn.recv(4096)
        if not d:
            return
        r.b += d
    head, _, rest = r.b.partition(b"\r\n\r\n")
    r.b = rest
    lines = head.split(b"\r\n")
    parts = lines[0].decode("latin1").split(" ")
    path = parts[1].split("?")[0] if len(parts) > 1 else "/"
    if PATH != "*" and not path.endswith(PATH):
        try:
            conn.close()
        except Exception:
            pass
        return
    hdrs = {}
    for l in lines[1:]:
        if b":" in l:
            k, v = l.split(b":", 1)
            hdrs[k.strip().lower().decode("latin1")] = v.strip().decode("latin1")
    key = hdrs.get("sec-websocket-key")
    if not key:
        try:
            conn.close()
        except Exception:
            pass
        return
    acc = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()
    conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                  "Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n" % acc).encode())
    try:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except Exception:
        pass

    st = {"started": False, "up": None, "closed": False}
    lock = threading.Lock()
    frag = []

    def send(payload, op=2):
        if st["closed"]:
            return
        try:
            with lock:
                ws_send(conn, payload, op)
        except Exception:
            close()

    def close():
        if st["closed"]:
            return
        st["closed"] = True
        try:
            conn.close()
        except Exception:
            pass
        u = st["up"]
        if u:
            try:
                u.close()
            except Exception:
                pass

    try:
        while True:
            h = r.take(2)
            b0, b1 = h[0], h[1]
            fin = bool(b0 & 0x80)
            op = b0 & 0x0F
            masked = bool(b1 & 0x80)
            ln = b1 & 0x7F
            if ln == 126:
                ln = struct.unpack(">H", r.take(2))[0]
            elif ln == 127:
                ln = struct.unpack(">II", r.take(8))[1]
            mask = r.take(4) if masked else None
            pl = bytearray(r.take(ln))
            if mask:
                for i in range(len(pl)):
                    pl[i] ^= mask[i & 3]
            pl = bytes(pl)
            if op == 0x8:
                close()
                return
            if op == 0x9:
                send(pl, 0xA)
                continue
            if op == 0xA:
                continue
            if op in (0x1, 0x2, 0x0):
                frag.append(pl)
                if not fin:
                    continue
                data = b"".join(frag)
                del frag[:]
                if not st["started"]:
                    st["started"] = True
                    v = parse_vless(data)
                    if not v:
                        log("bad vless header")
                        close()
                        return
                    ver, cmd, port, host, rest2 = v
                    try:
                        _h4 = None
                        try:
                            _ai = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
                            if _ai:
                                _h4 = _ai[0][4][0]
                        except Exception:
                            _h4 = None
                        if (not _h4) or _h4.startswith("0."):
                            _h4 = dns_a(host) or doh_a(host) or _h4
                        t = socket.create_connection((_h4 or host, port), timeout=12)
                    except Exception as e:
                        log("tcp err %r" % (e,))
                        close()
                        return
                    try:
                        t.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    except Exception:
                        pass
                    t.settimeout(None)
                    st["up"] = t
                    log("tcp %s:%d" % (host, port))
                    send(bytes([ver, 0]), 2)
                    if rest2:
                        try:
                            t.sendall(rest2)
                        except Exception:
                            close()
                            return

                    def pipe(t=t):
                        try:
                            while True:
                                d = t.recv(65536)
                                if not d:
                                    break
                                send(d, 2)
                        except Exception:
                            pass
                        try:
                            send(b"", 0x8)
                        except Exception:
                            pass
                        close()

                    threading.Thread(target=pipe, daemon=True).start()
                elif st["up"] and data:
                    try:
                        st["up"].sendall(data)
                    except Exception:
                        close()
                        return
    except Exception as e:
        log("conn err %r" % (e,))
        close()
    finally:
        close()


def main():
    if not PORT or len(UHEX) != 16:
        sys.stderr.write("need NV_PORT and 16-byte NV_UUID\n")
        sys.exit(2)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((HOST, PORT))
    except Exception as e:
        log("listen err %r" % (e,))
        sys.exit(3)
    srv.listen(128)
    print("vless-ws(py) up %s:%d path=%s" % (HOST, PORT, PATH))
    sys.stdout.flush()
    while True:
        try:
            c, a = srv.accept()
        except Exception as e:
            log("accept err %r" % (e,))
            time.sleep(0.2)
            continue
        threading.Thread(target=handle, args=(c, a), daemon=True).start()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass

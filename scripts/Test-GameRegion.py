"""Real Carbon core, two disposable SOCKS5 + STUN simulators and no upstream traffic."""
if not __debug__:
    raise SystemExit("CarbonVPN checks require Python assertions. Remove -O and PYTHONOPTIMIZE.")

import json
import http.client
import secrets
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
from contextlib import ExitStack
from pathlib import Path

LOCAL = "127.0.0.1"
REGION = "eu-central-1"
# Only a destination field in the SOCKS datagram. The relay never forwards it.
DEST = "1.1.1.1"


def read(connection, n):
    result = bytearray()
    while len(result) != n:
        part = connection.recv(n - len(result))
        if not part:
            raise ConnectionError
        result.extend(part)
    return bytes(result)


class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        control = self.request
        control.settimeout(12)
        try:
            assert read(control, 3) == b"\x05\x01\x00"
            control.sendall(b"\x05\x00")
            assert read(control, 4) == b"\x05\x03\x00\x01"
            read(control, 6)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.bind((LOCAL, 0))
                udp.settimeout(4)
                control.sendall(b"\x05\x00\x00\x01" + socket.inet_aton(LOCAL) +
                                struct.pack("!H", udp.getsockname()[1]))
                for i in range(8):
                    frame, peer = udp.recvfrom(1024)
                    assert peer[0] == LOCAL and len(frame) == 30
                    assert frame[:10] == b"\x00\x00\x00\x01" + socket.inet_aton(DEST) + struct.pack("!H", 443)
                    assert frame[10:18] == b"\x00\x01\x00\x00\x21\x12\xa4\x42"
                    self.server.transactions.add(frame[18:])
                    if self.server.loss and i == 2:
                        continue
                    payload = (b"\x01\x01\x00\x0c" + frame[14:] +
                               b"\x00\x20\x00\x08\x00\x01\x00\x01\x01\x02\x03\x04")
                    time.sleep(.025 if self.server.loss else .005)
                    udp.sendto(frame[:10] + payload, peer)
                control.recv(1)
        except OSError:
            pass


def run():
    with ExitStack() as stack:
        path = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        proxies = []
        relays = []
        for i in range(2):
            server = stack.enter_context(socketserver.ThreadingTCPServer((LOCAL, 0), Relay))
            server.daemon_threads = True
            server.loss = i == 1
            server.transactions = set()
            threading.Thread(target=server.serve_forever, args=(.02,), daemon=True).start()
            stack.callback(server.shutdown)
            relays.append(server)
            proxies.append(dict(name="cvpn-" + "a" * 32 + "-" + str(i) * 24,
                                type="socks5", server=LOCAL, port=server.server_address[1], udp=True))
        with socket.socket() as sock:
            sock.bind((LOCAL, 0))
            api = sock.getsockname()[1]
        secret = secrets.token_hex(24)
        names = [p["name"] for p in proxies]
        doc = {"external-controller": f"{LOCAL}:{api}", "secret": secret,
               "log-level": "error", "mode": "rule", "allow-lan": False, "tun": {"enable": False},
               "hosts": {f"stun.kinesisvideo.{REGION}.amazonaws.com": DEST},
               "proxies": proxies, "rules": ["MATCH,REJECT"]}
        file = path / "config.yaml"
        file.write_text(json.dumps(doc), encoding="utf-8")
        binary = Path(__file__).resolve().parents[1] / "artifacts/core/mihomo.exe"
        proc = subprocess.Popen([str(binary), "-d", str(path), "-f", str(file)], cwd=path,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        stack.callback(proc.wait, timeout=6)
        stack.callback(proc.terminate)

        def post(body, code, auth=True):
            c = http.client.HTTPConnection(LOCAL, api, timeout=14)
            try:
                c.request("POST", "/carbon/game", json.dumps(body),
                          {"Authorization": "Bearer " + secret} if auth else {})
                r = c.getresponse()
                assert r.status == code, (r.status, code)
                if code == 200:
                    return json.loads(r.read())
            finally:
                c.close()

        for _ in range(120):
            try:
                post({}, 401, False)
                break
            except OSError:
                time.sleep(.03)
        else:
            raise TimeoutError
        valid = dict(region=REGION, servers=names)
        for override in [dict(servers=["DIRECT"]), dict(servers=[]), dict(servers=names * 2),
                         dict(servers=["MAIN-VPN"]), dict(region="other"), dict(host=LOCAL), dict(port=22)]:
            post({**valid, **override}, 400)
        assert not any(s.transactions for s in relays)
        scores = post(valid, 200)
        assert len(scores) == 2 and all(len(row) == 8 for row in scores), scores
        assert all(t > 0 for t in scores[0]), scores
        assert scores[1].count(0) == 1 and scores[1][2] == 0, scores
        assert len(relays[0].transactions | relays[1].transactions) == 16
        post(valid, 429)
        print("PASS local region check: 8/8 and 7/8 replies, unique transactions, rejected unsafe requests and repeat")


if __name__ == "__main__":
    run()

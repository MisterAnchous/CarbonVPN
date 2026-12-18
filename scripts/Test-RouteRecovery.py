"""Exercise active, quiet, one-way and failed connections on disposable SOCKS servers.
--baseline accepts the 2.1.4 core. No real destination, system proxy, TUN or DNS.
"""
import argparse
import http.client
import json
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
GEMINI = "SMART_GOOGLE_AI"
MAIN = "MAIN-VPN"
TUNNEL = "TUNNEL_voice"


def read(s, n):
    data = b""
    while len(data) < n:
        part = s.recv(n - len(data))
        if not part:
            raise ConnectionError
        data += part
    return data


class Node(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.request
        s.settimeout(20)
        try:
            if self.server.failed.is_set():
                return
            assert read(s, 3) == b"\5\1\0"
            s.sendall(b"\5\0")
            assert read(s, 4) == b"\5\1\0\1"
            read(s, 6)
            s.sendall(b"\5\0\0\1" + bytes(6))
            while chunk := s.recv(2048):
                if not self.server.failed.is_set():
                    if chunk.startswith((b"GET ", b"HEAD ")):
                        # Give the legacy auto group an unambiguous initial winner.
                        time.sleep(.25 if self.server.marker == b"B" and b" /health " in chunk else .015)
                        status = b"200 OK" if b" /portal " in chunk else b"204 No Content"
                        s.sendall(b"HTTP/1.1 " + status + b"\r\nConnection: close\r\n\r\n")
                        return
                    s.sendall(self.server.marker + chunk)
        except OSError:
            pass


def ports():
    # Windows may reserve different ranges for TCP and UDP. The mixed
    # listener needs both protocols on the same port.
    with socket.socket() as api:
        api.bind((LOCAL, 0))
        for _ in range(24):
            with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
                try:
                    port = 20000 + secrets.randbelow(25000)
                    tcp.bind((LOCAL, port))
                    udp.bind((LOCAL, port))
                    return api.getsockname()[1], port
                except OSError:
                    pass
        raise OSError("No joint test port for TCP and UDP")


def check_udp_policy(stack, mixed, target, control):
    """A TCP-only VPN choice must never cause a later direct rule to win."""
    assoc = stack.enter_context(socket.create_connection((LOCAL, mixed), 5))
    assoc.sendall(b"\5\1\0")
    assert read(assoc, 2) == b"\5\0"
    assoc.sendall(b"\5\3\0\1" + b"\0" * 6)
    reply = read(assoc, 10)
    assert reply[:4] == b"\5\0\0\1"
    def send(sender, destination):
        frame = b"\0\0\0\1" + socket.inet_aton(LOCAL) + struct.pack(">H", destination.getsockname()[1])
        sender.sendto(frame + b"demo", (LOCAL, struct.unpack(">H", reply[8:])[0]))

    def must_block(sender):
        send(sender, target)
        target.settimeout(.75)
        try:
            target.recv(128)
        except TimeoutError:
            return
        raise AssertionError("Unexpected fallback for UDP on TCP-only route")

    control.settimeout(3)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as first, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as second:
        # A fresh sender and a sender with a pre-existing, allowed direct
        # destination must both respect the protected target.
        must_block(first)
        send(first, control)
        assert control.recv(128) == b"demo"
        send(second, control)
        assert control.recv(128) == b"demo"
        must_block(second)
        send(second, control)
        assert control.recv(128) == b"demo"


def verify(root, baseline):
    with ExitStack() as stack:
        path = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        nodes, proxies = [], []
        for marker in (b"A", b"B", b"C"):
            server = stack.enter_context(socketserver.ThreadingTCPServer((LOCAL, 0), Node))
            server.daemon_threads = True
            server.failed = threading.Event()
            server.marker = marker
            nodes.append(server)
            threading.Thread(target=server.serve_forever, args=(.02,), daemon=True).start()
            stack.callback(server.shutdown)
            proxies.append(dict(name=marker.decode(), type="socks5", server=LOCAL,
                                port=server.server_address[1]))
        api, mixed = ports()
        secret = secrets.token_hex(24)
        blocked, permitted, game = [stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) for _ in range(3)]
        for sock in (blocked, permitted, game):
            sock.bind((LOCAL, 0))
        pinned = "cvpn-" + "0" * 32 + "-game"
        proxies.append({**proxies[0], "name": pinned})
        config = {
            "mixed-port": mixed, "external-controller": f"{LOCAL}:{api}", "secret": secret,
            "allow-lan": False, "tun": {"enable": False}, "log-level": "error",
            "proxies": proxies, "profile": {"store-selected": False},
            "proxy-groups": [
                {"name": GEMINI, "type": "select", "proxies": ["A", "B"]},
                {"name": MAIN, "type": "select", "proxies": ["C"]},
                {"name": "COUNTRY_DE", "type": "url-test", "proxies": ["A", "B"],
                 "url": "http://127.0.0.1/health", "interval": 120, "lazy": True, "timeout": 3000},
                {"name": TUNNEL, "type": "select", "proxies": ["COUNTRY_DE", "B"]}],
            "rules": ["DST-PORT,443," + GEMINI, "DST-PORT,8443," + TUNNEL,
                      "DST-PORT,%d,%s" % (blocked.getsockname()[1], TUNNEL),
                      "DST-PORT,%d,%s" % (game.getsockname()[1], pinned),
                      "NETWORK,UDP,DIRECT", "MATCH," + MAIN],
        }
        cfg = path / "config.yaml"
        cfg.write_text(json.dumps(config), encoding="utf-8")
        core = subprocess.Popen([str(root / "artifacts/core/mihomo.exe"), "-d", str(path), "-f", str(cfg)],
                                cwd=path, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        stack.callback(core.wait, timeout=6)
        stack.callback(core.terminate)

        def call(route, target=None, code=200, auth=True):
            c = http.client.HTTPConnection(LOCAL, api, timeout=4)
            try:
                c.request("PUT" if target else "GET", "/" + route,
                          json.dumps({"name": target}) if target else None,
                          {"Authorization": "Bearer " + secret} if auth else {})
                r = c.getresponse()
                assert r.status == code, (route, r.status, code)
                return json.loads(r.read() or b"null")
            finally:
                c.close()

        for _ in range(100):
            try:
                version = call("version")["version"]
                with socket.create_connection((LOCAL, mixed), .1):
                    print("core", version, flush=True)
                break
            except OSError:
                time.sleep(.02)
        else:
            raise TimeoutError

        def connect(port):
            s = stack.enter_context(socket.create_connection((LOCAL, mixed), 5))
            s.sendall(b"\5\1\0")
            assert read(s, 2) == b"\5\0"
            s.sendall(b"\5\1\0\1" + socket.inet_aton(LOCAL) + struct.pack(">H", port))
            assert read(s, 10)[:2] == b"\5\0"
            return s

        def echo(s, prefix):
            s.sendall(b"hello")
            assert read(s, 6) == prefix + b"hello"

        def signals():
            return set(call("carbon/health"))

        assert call("proxies/A/delay?timeout=1400&url=http://127.0.0.1/health")["delay"] > 0
        voice, plain, other = connect(443), connect(8443), connect(80)
        echo(voice, b"A")
        echo(plain, b"A")
        echo(other, b"C")
        if not baseline:
            call("carbon/health", code=401, auth=False)
            check_udp_policy(stack, mixed, blocked, permitted)
            check_udp_policy(stack, mixed, game, permitted)
            assert not signals()
        # A captive portal can return a fast HTTP 200 on an unavailable exit.
        delay = "proxies/" + MAIN + "/delay?timeout=1400&url=http://127.0.0.1:1/"
        assert call(delay + "ok&expected=204")["delay"] > 0
        assert call(delay + "portal")["delay"] > 0
        call(delay + "portal&expected=204", code=200 if baseline else 503)
        print("unexpected 200 counted as success:", baseline)
        # A pause or a normally finished conversation is not a failure.
        finished = connect(443)
        echo(finished, b"A")
        finished.close()
        time.sleep(3.2)
        if not baseline:
            assert not signals()
        nodes[0].failed.set()
        started = time.monotonic()
        observed = set()
        first_signal = None
        # Give the baseline longer than a reactive cycle with verification.
        for _ in range(24 if baseline else 9):
            voice.sendall(b"audio")
            plain.sendall(b"audio")
            echo(other, b"C")
            time.sleep(.5)
            if not baseline:
                observed.update(signals())
                if observed and first_signal is None:
                    first_signal = round(time.monotonic() - started, 2)
        print("one-way after %.2fs" % (time.monotonic() - started), "signals", sorted(observed),
              "first signal (s)", first_signal, "Gemini", call("proxies/" + GEMINI)["now"],
              "auto", call("proxies/COUNTRY_DE")["now"])
        assert call("proxies/" + GEMINI)["now"] == "A"
        assert call("proxies/COUNTRY_DE")["now"] == "A"
        if not baseline:
            assert observed == {GEMINI, TUNNEL}, observed
        try:
            failed = connect(443)
            failed.sendall(b"test")
            assert not failed.recv(1)
        except ConnectionError:
            pass
        if not baseline:
            assert signals() == {GEMINI}
            assert not signals()
        # Simulate the controller's checked replacement and verify real traffic.
        for group, port in ((GEMINI, 443), (TUNNEL, 8443)):
            call("proxies/" + group, "B", 204)
            assert call("proxies/" + group)["now"] == "B"
            echo(connect(port), b"B")
        echo(other, b"C")
        assert call("proxies/" + MAIN)["now"] == "C"
        for server in nodes:
            server.failed.set()
        try:
            offline = connect(80)
            offline.sendall(b"test")
            assert not offline.recv(1)
        except ConnectionError:
            pass
        if not baseline:
            assert signals() == {MAIN}
        print("replacement / isolation / offline OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--baseline", action="store_true")
    verify(Path(__file__).resolve().parents[1], parser.parse_args().baseline)

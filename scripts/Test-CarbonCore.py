"""Black-box test of the packaged core. All servers and clients are loopback-only.
No external DNS, real proxy, credentials, elevation, or TUN adapter are used."""
import json
import secrets
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from contextlib import ExitStack
from pathlib import Path

LOCAL = "127.0.0.1"
WIRE = "cvpn-" + ("ab" * 16) + "-0123456789"
PAYLOAD = bytes(range(251)) * 11


def exact(conn, n):
    result = b""
    while len(result) < n:
        part = conn.recv(n - len(result))
        if not part:
            raise ConnectionError("Unexpected EOF")
        result += part
    return result


def addr(port):
    return b"\x01" + socket.inet_aton(LOCAL) + struct.pack(">H", port)


def negotiate(conn):
    conn.sendall(b"\x05\x01\x00")
    assert exact(conn, 2) == b"\x05\x00"


class Socks(socketserver.BaseRequestHandler):
    def handle(self):
        c = self.request
        c.settimeout(8)
        ver, methods = exact(c, 2)
        assert ver == 5 and 0 in exact(c, methods)
        c.sendall(b"\x05\x00")
        ver, cmd, _, kind = exact(c, 4)
        assert ver == 5
        exact(c, {1: 4, 4: 16}.get(kind, 0) if kind != 3 else exact(c, 1)[0])
        exact(c, 2)
        if cmd == 3:
            c.sendall(b"\x05\x00\x00" + addr(self.server.udp_port))
            try:
                while c.recv(1):
                    pass
            except ConnectionResetError:
                pass  # The test core closes its association at process teardown.
        else:
            assert cmd == 1
            c.sendall(b"\x05\x00\x00" + addr(1))
            while data := c.recv(8192):
                c.sendall(data)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        with self.request as conn:
            conn.sendall(exact(conn, len(PAYLOAD)))


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, server = self.request
        server.sendto(data, self.client_address)


class Dns(socketserver.BaseRequestHandler):
    def handle(self):
        data, server = self.request
        end = data.index(b"\x00", 12) + 5
        server.sendto(data[:2] + bytes.fromhex("81800001000100000000") + data[12:end] +
                      bytes.fromhex("c00c000100010000003c0004c0000201"), self.client_address)


def test(root):
    with ExitStack() as stack:
        def serve(handler, udp=False):
            typ = socketserver.ThreadingUDPServer if udp else socketserver.ThreadingTCPServer
            srv = stack.enter_context(typ((LOCAL, 0), handler))
            srv.daemon_threads = True
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": .03}, daemon=True).start()
            stack.callback(srv.shutdown)
            return srv

        socks = serve(Socks)
        socks.udp_port = serve(UdpEcho, udp=True).server_address[1]
        direct = serve(Echo).server_address[1]
        resolver = serve(Dns, udp=True).server_address[1]
        with socket.socket() as a, socket.socket() as b:
            a.bind((LOCAL, 0))
            b.bind((LOCAL, 0))
            api, mixed = a.getsockname()[1], b.getsockname()[1]
        path = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="CarbonVPN-Core-Test-")))
        secret = secrets.token_hex(24)
        config = {
            "mixed-port": mixed, "external-controller": f"{LOCAL}:{api}", "secret": secret,
            "allow-lan": False, "tun": {"enable": False}, "log-level": "error",
            "dns": {"enable": True, "nameserver": [f"udp://{LOCAL}:{resolver}"], "ipv6": False},
            "proxies": [{"name": WIRE, "type": "socks5", "server": LOCAL, "port": socks.server_address[1], "udp": True}],
            "proxy-groups": [{"name": "MAIN-VPN", "type": "select", "proxies": [WIRE]}],
            "rules": [f"DST-PORT,{direct},DIRECT", "MATCH,MAIN-VPN"],
        }
        cfg = path / "config.yaml"
        cfg.write_text(json.dumps(config), encoding="utf-8")
        core = subprocess.Popen([str(root / "artifacts/core/mihomo.exe"), "-d", str(path), "-f", str(cfg)],
                                cwd=path, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        stack.callback(core.wait, timeout=6)
        stack.callback(core.terminate)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def call(route, method="GET", auth=True):
            req = urllib.request.Request(f"http://{LOCAL}:{api}/{route}", method=method)
            if auth:
                req.add_header("Authorization", "Bearer " + secret)
            with opener.open(req, timeout=4) as resp:
                return json.loads(resp.read() or b"null")

        for _ in range(120):
            try:
                assert "carbon" in call("version")["version"]
                break
            except urllib.error.URLError:
                if core.poll() is not None:
                    raise RuntimeError("Core did not start")
                time.sleep(.025)
        else:
            raise TimeoutError("Controller is not ready")

        try:
            call("carbon/traffic", auth=False)
            raise AssertionError("Traffic API did not require a bearer")
        except urllib.error.HTTPError as ex:
            assert ex.code == 401
        assert not call("carbon/traffic")["rows"]

        assert call("carbon/main") == {"id": WIRE, "addresses": []}
        assert call("carbon/main?resolve=1") == {"id": WIRE, "addresses": [LOCAL]}

        def tcp(port):
            with socket.create_connection((LOCAL, mixed), 4) as conn:
                negotiate(conn)
                conn.sendall(b"\x05\x01\x00" + addr(port))
                assert exact(conn, 10)[:2] == b"\x05\x00"
                conn.sendall(PAYLOAD)
                assert exact(conn, len(PAYLOAD)) == PAYLOAD

        tcp(direct)
        assert not call("carbon/traffic")["rows"]
        for _ in range(12):
            tcp(443)
        with socket.create_connection((LOCAL, mixed), 4) as control, socket.socket(type=socket.SOCK_DGRAM) as sock:
            negotiate(control)
            control.sendall(b"\x05\x03\x00" + addr(0))
            assert exact(control, 10)[:2] == b"\x05\x00"
            sock.settimeout(5)
            request = b"\x00\x00\x00" + addr(443) + PAYLOAD[:720]
            for _ in range(9):
                sock.sendto(request, (LOCAL, mixed))
                assert sock.recvfrom(4096)[0][10:] == PAYLOAD[:720]

        expected = 12 * len(PAYLOAD) + 9 * 720
        snapshot = call("carbon/traffic")
        assert not call(f"carbon/traffic?session={snapshot['session']}&after={snapshot['cursor']}")["rows"]
        assert call("carbon/traffic?session=previous&after=999999")["rows"]
        for field in ("upload", "download"):
            assert sum(r[field] for r in snapshot["rows"]) == expected, snapshot
        assert all(r["provider"] == "ab"*16 for r in snapshot["rows"])
        print("TCP+UDP:", expected, "bytes each way. DIRECT ignored. Auth OK.")
        call("carbon/traffic", "DELETE")
        assert not call("carbon/traffic")["rows"]
        token = call("carbon/dns", "POST")["watch"]
        endpoint = "carbon/dns?watch=" + token
        for _ in range(2):
            assert call("dns/query?name=test.invalid&type=A")["Status"] == 0
        rows = call(endpoint)
        assert len(rows) == 2 and rows[0]["source"] == LOCAL and rows[1]["cached"], rows
        assert all(r["domain"] == "test.invalid" and r["answers"] == ["192.0.2.1"] for r in rows), rows
        assert not call(endpoint + "&after=2")
        call(endpoint, "DELETE")
        try:
            call(endpoint)
            raise AssertionError("Journal survived unsubscribe")
        except urllib.error.HTTPError as ex:
            assert ex.code == 410
        print("DNS request, answer, upstream, cache, cursor and unsubscribe OK.")


if __name__ == "__main__":
    test(Path(__file__).resolve().parents[1])

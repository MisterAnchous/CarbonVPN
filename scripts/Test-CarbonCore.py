"""Black-box test of the packaged core. All servers and clients are loopback-only.
No external DNS, real proxy, credentials, elevation, or TUN adapter are used."""
if not __debug__:
    raise SystemExit("CarbonVPN checks require Python assertions. Remove -O and PYTHONOPTIMIZE.")

import http.client
import json
import secrets
import socket
import socketserver
import struct
import sys
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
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
            data = exact(conn, len(PAYLOAD))
            conn.sendall(data if data == PAYLOAD else b"d" * 1_000_000)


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


def free_tcp_udp_port():
    for _ in range(128):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
            tcp.bind((LOCAL, 0))
            port = tcp.getsockname()[1]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                try:
                    udp.bind((LOCAL, port))
                    return port
                except OSError:
                    continue
    raise RuntimeError("Could not allocate a free TCP+UDP loopback port")


def test_speed_limits(mixed, direct, call):
    # Warm up existing sockets first so a rule that only affects new flows fails.
    name = Path(sys.executable).name.upper()

    def apply(down, up):
        call("carbon/limits", "PUT", body=[{"process": name, "download": down, "upload": up}])

    def echo(conn, size):
        # Drain replies between chunks even when the runner has small socket buffers.
        while size:
            block = b"x" * min(size, 65536)
            conn.sendall(block)
            assert exact(conn, len(block)) == block
            size -= len(block)

    with ExitStack() as stack, ThreadPoolExecutor(4) as pool:
        connections = []
        for _ in range(4):
            conn = stack.enter_context(socket.create_connection((LOCAL, mixed), 6))
            negotiate(conn)
            conn.sendall(b"\x05\x01\x00" + addr(443))
            assert exact(conn, 10)[:2] == b"\x05\x00"
            echo(conn, 1)
            connections.append(conn)

        def transfer(size):
            start = time.perf_counter()
            list(pool.map(lambda conn: echo(conn, size), connections))
            return time.perf_counter() - start

        apply(60, 0)
        elapsed = transfer(2_000_000)
        mbps = 64 / elapsed
        print(f"Four TCP downloads, shared cap 60 Mbps: {mbps:.2f} Mbps")
        assert 35 < mbps < 65, mbps
        apply(0, 8)
        # As for four parallel downloads, allow scheduler overhead down to
        # ~60% of the requested rate, but reject a 2x regression on loopback.
        upload = transfer(250_000)
        assert .9 < upload < 1.65, upload
        call("carbon/limits", "PUT", body=[])
        assert transfer(250_000) < .8

        apply(1, 0)
        with socket.create_connection((LOCAL, mixed), 4) as control, socket.socket(type=socket.SOCK_DGRAM) as sock:
            negotiate(control)
            control.sendall(b"\x05\x03\x00" + addr(0))
            assert exact(control, 10)[:2] == b"\x05\x00"
            sock.bind((LOCAL, 0))
            sock.settimeout(4)
            request = b"\x00\x00\x00" + addr(443) + PAYLOAD[:1200]
            start = time.perf_counter()
            for _ in range(100):
                sock.sendto(request, (LOCAL, mixed))
                assert sock.recvfrom(4096)[0][10:] == PAYLOAD[:1200]
            elapsed = time.perf_counter() - start
            print(f"UDP download, cap 1 Mbps: {0.96 / elapsed:.2f} Mbps")
            assert .9 < elapsed < 1.6, elapsed

        with socket.create_connection((LOCAL, mixed), 4) as conn:
            negotiate(conn)
            conn.sendall(b"\x05\x01\x00" + addr(direct))
            assert exact(conn, 10)[:2] == b"\x05\x00"
            apply(8, 0)
            start = time.perf_counter()
            conn.sendall(b"d" * len(PAYLOAD))
            assert exact(conn, 1_000_000) == b"d" * 1_000_000
            elapsed = time.perf_counter() - start
            print(f"DIRECT download, cap 8 Mbps: {8 / elapsed:.2f} Mbps")
            assert .9 < elapsed < 1.65, elapsed
        call("carbon/limits", "PUT", body=[])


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
        with socket.socket() as a:
            a.bind((LOCAL, 0))
            api = a.getsockname()[1]
        mixed = free_tcp_udp_port()
        path = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="CarbonVPN-Core-Test-")))
        secret = secrets.token_hex(24)
        config = {
            "find-process-mode": "always",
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

        def call(route, method="GET", auth=True, body=None, headers=None):
            data = json.dumps(body).encode("utf-8") if body is not None else None
            req = urllib.request.Request(f"http://{LOCAL}:{api}/{route}", data=data, method=method)
            if body is not None:
                req.add_header("Content-Type", "application/json")
            if auth:
                req.add_header("Authorization", "Bearer " + secret)
            if headers:
                for k, v in headers.items():
                    req.add_header(k, v)
            with opener.open(req, timeout=4) as resp:
                return json.loads(resp.read() or b"null")

        def expect_status(route, expected_codes, method="GET", auth=True, body=None, headers=None):
            # Some requests are rejected before the server reads their body.
            # Keep HTTP/1.1 open until the rejection has been read. urllib's
            # Connection: close can race the body write and reset the socket on Windows.
            request_headers = dict(headers or {})
            if auth:
                request_headers["Authorization"] = "Bearer " + secret
            if body is not None:
                request_headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode() if body is not None else None
            client = http.client.HTTPConnection(LOCAL, api, timeout=4)
            try:
                client.request(method, "/" + route, data, request_headers)
                with client.getresponse() as response:
                    assert response.status in expected_codes, f"{method} /{route}: expected {expected_codes}, got {response.status}"
                    assert not response.headers.get("Access-Control-Allow-Origin"), f"Unexpected CORS header on {route}"
                    assert not response.headers.get("Access-Control-Allow-Private-Network"), f"Unexpected PNA header on {route}"
                    response.read()
            finally:
                client.close()

        for _ in range(120):
            try:
                startup = call("version")
                if startup["listenersReady"] is None:
                    time.sleep(.025)
                    continue
                assert startup["listenersReady"] is True, "Core failed to bind local listeners"
                version = startup["version"]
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

        upstream_manifest = json.loads((root / "core/upstream.json").read_text(encoding="utf-8"))
        expected_version = upstream_manifest["version"]
        assert expected_version == version, (expected_version, version)

        # Verify REST controller hardening against live mihomo.exe
        expect_status("upgrade?force=true", (404, 405), method="POST")
        expect_status("upgrade/ui", (404, 405), method="POST")
        expect_status("restart", (404, 405), method="POST")
        expect_status("storage/evil", (404, 405), method="PUT", body={"k": "v"})
        expect_status("configs", (405,), method="PATCH", body={"mode": "direct"})
        expect_status("configs/geo", (404, 405), method="POST")
        expect_status("configs", (403,), method="PUT", body={"payload": "mode: direct\n"})
        expect_status("configs", (403,), method="PUT", body={"path": str(path / "other.yaml")})
        expect_status("version", (403,), headers={"Origin": "https://evil.invalid"})
        expect_status("version", (403,), headers={"Host": f"evil.invalid:{api}"})
        expect_status("version", (403,), headers={"Host": LOCAL})
        expect_status("configs", (403,), method="OPTIONS")
        # Reloading the active validated config path still succeeds
        call("configs?force=false", method="PUT", body={"path": str(cfg)})
        print("Controller hardening (upgrade/restart/storage/PATCH/payload/path/Host/portless/Origin) OK.")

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
        expect_status("carbon/limits", (401,), method="PUT", auth=False, body=[])
        expect_status("carbon/limits", (400,), method="PUT", body=[
            {"process": "bad.exe", "download": -1}])
        if sys.platform == "win32":
            test_speed_limits(mixed, direct, call)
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

        # Verify real TLS ClientHello fragmentation on the wire via tls-fragment outbound
        captured = []
        captured_done = threading.Event()

        class TlsTrap(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(3)
                buf = bytearray()
                try:
                    while len(buf) < 4096:
                        chunk = self.request.recv(4096)
                        if not chunk:
                            break
                        buf.extend(chunk)
                        # Count TLS Handshake records (0x16 0x03 ...)
                        pos = 0
                        records = []
                        while pos + 5 <= len(buf) and buf[pos] == 0x16 and buf[pos + 1] == 0x03:
                            rlen = (buf[pos + 3] << 8) | buf[pos + 4]
                            if pos + 5 + rlen > len(buf):
                                break
                            records.append(bytes(buf[pos:pos + 5 + rlen]))
                            pos += 5 + rlen
                        if len(records) >= 5:
                            captured.extend(records)
                            captured_done.set()
                            break
                except OSError:
                    pass

        trap_port = serve(TlsTrap).server_address[1]
        with socket.socket() as a2:
            a2.bind((LOCAL, 0))
            api2 = a2.getsockname()[1]
        mixed2 = free_tcp_udp_port()
        frag_path = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="CarbonVPN-Frag-Test-")))
        frag_cfg = {
            "mixed-port": mixed2, "external-controller": f"{LOCAL}:{api2}", "secret": secret,
            "allow-lan": False, "tun": {"enable": False}, "log-level": "error",
            "proxies": [{
                "name": "frag-trojan", "type": "trojan", "server": LOCAL, "port": trap_port,
                "password": "test-password", "sni": "fragmented-sni.example.invalid",
                "skip-cert-verify": True,
                "tls-fragment": {"enabled": True, "length": "10-20", "interval": "1-2"},
            }],
            "proxy-groups": [{"name": "MAIN-VPN", "type": "select", "proxies": ["frag-trojan"]}],
            "rules": ["MATCH,MAIN-VPN"],
        }
        frag_cfg_path = frag_path / "config.yaml"
        frag_cfg_path.write_text(json.dumps(frag_cfg), encoding="utf-8")
        core2 = subprocess.Popen([str(root / "artifacts/core/mihomo.exe"), "-d", str(frag_path), "-f", str(frag_cfg_path)],
                                 cwd=frag_path, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        stack.callback(core2.wait, timeout=6)
        stack.callback(core2.terminate)
        for _ in range(120):
            try:
                req = urllib.request.Request(f"http://{LOCAL}:{api2}/version")
                req.add_header("Authorization", "Bearer " + secret)
                with opener.open(req, timeout=4) as resp:
                    startup = json.loads(resp.read())
                    if startup["listenersReady"] is None:
                        time.sleep(.025)
                        continue
                    assert startup["listenersReady"] is True, "Fragment core failed to bind local listeners"
                    ver = startup["version"]
                    assert expected_version == ver, f"Expected {expected_version}, got {ver}"
                    break
            except urllib.error.URLError:
                if core2.poll() is not None:
                    raise RuntimeError("Fragment core did not start")
                time.sleep(.025)
        else:
            raise TimeoutError("Fragment controller is not ready")

        try:
            with socket.create_connection((LOCAL, mixed2), 4) as conn:
                conn.settimeout(2)
                negotiate(conn)
                conn.sendall(b"\x05\x01\x00" + addr(443))
                conn.recv(16)
        except OSError:
            pass
        assert captured_done.wait(4), f"Expected fragmented TLS ClientHello records, got {len(captured)}"
        assert len(captured) >= 5, len(captured)
        assert all((r[3] << 8 | r[4]) <= 20 for r in captured), captured
        assert all(b"fragmented-sni.example.invalid" not in r for r in captured), "SNI leaked in single TLS record"
        print(f"TLS ClientHello fragmentation OK ({len(captured)} records, <=20B each, SNI split).")

        # Verify /carbon/main chain detection (exit node vs physical first hop via dialer-proxy)
        hop1_id = "cvpn-" + ("11" * 16) + "-hop1"
        exit_id = "cvpn-" + ("22" * 16) + "-exit"
        with socket.socket() as a3:
            a3.bind((LOCAL, 0))
            api3 = a3.getsockname()[1]
        mixed3 = free_tcp_udp_port()
        chain_path = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="CarbonVPN-Chain-Test-")))
        chain_cfg = {
            "mixed-port": mixed3, "external-controller": f"{LOCAL}:{api3}", "secret": secret,
            "allow-lan": False, "tun": {"enable": False}, "log-level": "error",
            "proxies": [
                {"name": hop1_id, "type": "socks5", "server": LOCAL, "port": socks.server_address[1]},
                {"name": exit_id, "type": "socks5", "server": "198.51.100.10", "port": 1080, "dialer-proxy": hop1_id},
            ],
            "proxy-groups": [{"name": "MAIN-VPN", "type": "select", "proxies": [exit_id]}],
            "rules": ["MATCH,MAIN-VPN"],
        }
        chain_cfg_path = chain_path / "config.yaml"
        chain_cfg_path.write_text(json.dumps(chain_cfg), encoding="utf-8")
        core3 = subprocess.Popen([str(root / "artifacts/core/mihomo.exe"), "-d", str(chain_path), "-f", str(chain_cfg_path)],
                                 cwd=chain_path, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        stack.callback(core3.wait, timeout=6)
        stack.callback(core3.terminate)
        for _ in range(120):
            try:
                req = urllib.request.Request(f"http://{LOCAL}:{api3}/carbon/main?resolve=1")
                req.add_header("Authorization", "Bearer " + secret)
                with opener.open(req, timeout=4) as resp:
                    main_chain = json.loads(resp.read())
                    assert main_chain == {"id": exit_id, "firstHop": hop1_id, "addresses": [LOCAL]}, main_chain
                    break
            except urllib.error.URLError:
                if core3.poll() is not None:
                    raise RuntimeError("Chain core did not start")
                time.sleep(.025)
        else:
            raise TimeoutError("Chain controller is not ready")
        req = urllib.request.Request(f"http://{LOCAL}:{api3}/version")
        req.add_header("Authorization", "Bearer " + secret)
        with opener.open(req, timeout=4) as resp:
            version = json.loads(resp.read())["version"]
            assert expected_version == version, (expected_version, version)
        print("Chain route detection (/carbon/main id vs firstHop + resolve=1) OK.")


if __name__ == "__main__":
    test(Path(__file__).resolve().parents[1])

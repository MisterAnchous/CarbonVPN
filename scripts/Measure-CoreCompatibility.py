"""Isolated loopback benchmark for the CarbonVPN core pinned in core/upstream.json.
Measures connection success rate, setup latency (p50/p95), bulk throughput (MiB/s),
and stability across TCP, UDP, and dialer-proxy chains.
Uses loopback sockets only — no TUN adapter, no Guard modification, no external traffic."""

from __future__ import annotations

if not __debug__:
    raise SystemExit("CarbonVPN checks require Python assertions. Remove -O and PYTHONOPTIMIZE.")

import argparse
import json
import os
import queue
import secrets
import shutil
import socket
import socketserver
import statistics
import struct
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


def exact(conn: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Unexpected EOF")
        buf.extend(chunk)
    return bytes(buf)


def socks_addr(port: int) -> bytes:
    return b"\x01" + socket.inet_aton(LOCAL) + struct.pack(">H", port)


def socks_handshake(conn: socket.socket, target_port: int) -> None:
    conn.sendall(b"\x05\x01\x00")
    if exact(conn, 2) != b"\x05\x00":
        raise ConnectionError("SOCKS5 method negotiation failed")
    conn.sendall(b"\x05\x01\x00" + socks_addr(target_port))
    rep = exact(conn, 10)
    if rep[:2] != b"\x05\x00":
        raise ConnectionError(f"SOCKS5 CONNECT failed: {rep[:4]!r}")


def free_tcp_udp_port() -> int:
    for _ in range(128):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
            try:
                tcp.bind((LOCAL, 20000 + secrets.randbelow(25000)))
            except OSError:
                continue
            port = tcp.getsockname()[1]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                try:
                    udp.bind((LOCAL, port))
                    return port
                except OSError:
                    continue
    raise RuntimeError("No free loopback TCP+UDP port")


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, round((p / 100.0) * (len(ordered) - 1))))
    return ordered[idx]


class SocksServer(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        c = self.request
        c.settimeout(10)
        try:
            ver, nmethods = exact(c, 2)
            if ver != 5 or 0 not in exact(c, nmethods):
                return
            c.sendall(b"\x05\x00")
            ver, cmd, _, atyp = exact(c, 4)
            if ver != 5:
                return
            if atyp == 1:
                host = socket.inet_ntoa(exact(c, 4))
            elif atyp == 3:
                host = exact(c, exact(c, 1)[0]).decode("ascii")
            else:
                host = socket.inet_ntop(socket.AF_INET6, exact(c, 16))
            port = struct.unpack(">H", exact(c, 2))[0]

            if cmd == 3:
                c.sendall(b"\x05\x00\x00" + socks_addr(self.server.udp_port))
                while c.recv(1):
                    pass
                return

            if cmd != 1 or host != LOCAL:
                return
            with socket.create_connection((host, port), timeout=5) as remote:
                c.sendall(b"\x05\x00\x00" + socks_addr(1))
                stop = threading.Event()

                def pump(src: socket.socket, dst: socket.socket) -> None:
                    try:
                        while not stop.is_set():
                            data = src.recv(65536)
                            if not data:
                                break
                            dst.sendall(data)
                    except OSError:
                        pass
                    finally:
                        stop.set()
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass

                t1 = threading.Thread(target=pump, args=(c, remote), daemon=True)
                t2 = threading.Thread(target=pump, args=(remote, c), daemon=True)
                t1.start()
                t2.start()
                t1.join()
                t2.join()
        except OSError:
            pass


class EchoTarget(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        c = self.request
        c.settimeout(10)
        try:
            while True:
                data = c.recv(65536)
                if not data:
                    break
                c.sendall(data)
        except OSError:
            pass


class SinkTarget(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        c = self.request
        c.settimeout(15)
        total = 0
        try:
            while True:
                data = c.recv(65536)
                if not data:
                    break
                total += len(data)
        except OSError:
            pass
        finally:
            self.server.received.put(total)


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data, sock = self.request
        sock.sendto(data, self.client_address)


def run_benchmark(root: Path, *, extended: bool = False) -> dict:
    core_exe = root / "artifacts/core/mihomo.exe"
    manifest = json.loads((root / "core/upstream.json").read_text(encoding="utf-8"))

    with ExitStack() as stack:
        def serve(handler, udp: bool = False):
            cls = socketserver.ThreadingUDPServer if udp else socketserver.ThreadingTCPServer
            cls.allow_reuse_address = True
            srv = stack.enter_context(cls((LOCAL, 0), handler))
            srv.daemon_threads = True
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            stack.callback(srv.shutdown)
            return srv

        socks1 = serve(SocksServer)
        socks1.udp_port = serve(UdpEcho, udp=True).server_address[1]
        socks2 = serve(SocksServer)
        socks2.udp_port = socks1.udp_port
        echo_port = serve(EchoTarget).server_address[1]
        sink = serve(SinkTarget)
        sink.received = queue.Queue()
        sink_port = sink.server_address[1]

        with socket.socket() as a:
            a.bind((LOCAL, 0))
            api_port = a.getsockname()[1]
        mixed_port = free_tcp_udp_port()
        secret = secrets.token_hex(24)
        work_dir = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="CarbonVPN-CoreBench-")))

        cfg = {
            "mixed-port": mixed_port,
            "external-controller": f"{LOCAL}:{api_port}",
            "secret": secret,
            "allow-lan": False,
            "bind-address": LOCAL,
            "log-level": "error",
            "tun": {"enable": False},
            "proxies": [
                {"name": "bench-direct-socks", "type": "socks5", "server": LOCAL, "port": socks1.server_address[1], "udp": True},
                {"name": "bench-chain-hop", "type": "socks5", "server": LOCAL, "port": socks2.server_address[1], "udp": True},
                {
                    "name": "bench-chain-exit",
                    "type": "socks5",
                    "server": LOCAL,
                    "port": socks1.server_address[1],
                    "udp": True,
                    "dialer-proxy": "bench-chain-hop",
                },
            ],
            "proxy-groups": [
                {"name": "MAIN-VPN", "type": "select", "proxies": ["bench-direct-socks", "bench-chain-exit"]},
            ],
            "rules": ["MATCH,MAIN-VPN"],
        }
        cfg_path = work_dir / "config.yaml"
        cfg_path.write_text(json.dumps(cfg), encoding="utf-8")

        proc = subprocess.Popen(
            [str(core_exe), "-d", str(work_dir), "-f", str(cfg_path)],
            cwd=work_dir,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        stack.callback(proc.wait, timeout=6)
        stack.callback(proc.terminate)

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def api_call(path: str, method: str = "GET", body: dict | None = None):
            data = json.dumps(body).encode("utf-8") if body is not None else None
            req = urllib.request.Request(f"http://{LOCAL}:{api_port}/{path}", data=data, method=method)
            req.add_header("Authorization", "Bearer " + secret)
            if data is not None:
                req.add_header("Content-Type", "application/json")
            with opener.open(req, timeout=4) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else None

        core_version = ""
        for _ in range(120):
            try:
                core_version = api_call("version")["version"]
                break
            except urllib.error.URLError:
                if proc.poll() is not None:
                    raise RuntimeError("mihomo exited early")
                time.sleep(0.025)
        else:
            raise TimeoutError("mihomo API did not become ready")

        def measure_tcp_setup(proxy_name: str, runs: int) -> dict:
            api_call("proxies/MAIN-VPN", method="PUT", body={"name": proxy_name})
            latencies: list[float] = []
            ok = 0
            probe = b"CARBONVPN-PING-0123456789"
            for _ in range(runs):
                t0 = time.perf_counter()
                try:
                    with socket.create_connection((LOCAL, mixed_port), timeout=4) as conn:
                        conn.settimeout(4)
                        socks_handshake(conn, echo_port)
                        conn.sendall(probe)
                        if exact(conn, len(probe)) == probe:
                            ok += 1
                            latencies.append((time.perf_counter() - t0) * 1000.0)
                except OSError:
                    pass
            return {
                "runs": runs,
                "succeeded": ok,
                "successRatePct": round((ok / runs) * 100.0, 2),
                "setupLatencyP50Ms": round(percentile(latencies, 50), 2),
                "setupLatencyP95Ms": round(percentile(latencies, 95), 2),
                "setupLatencyMeanMs": round(statistics.mean(latencies), 2) if latencies else 0.0,
            }

        def measure_throughput(proxy_name: str, total_mib: int = 32, pace_mib_s: int = 0) -> dict:
            if not pace_mib_s:
                api_call("proxies/MAIN-VPN", method="PUT", body={"name": proxy_name})
            chunk = os.urandom(65536)
            total_bytes = total_mib * 1024 * 1024
            t0 = time.perf_counter()
            with socket.create_connection((LOCAL, mixed_port), timeout=5) as conn:
                conn.settimeout(15)
                socks_handshake(conn, sink_port)
                sent = 0
                while sent < total_bytes:
                    n = min(len(chunk), total_bytes - sent)
                    conn.sendall(chunk[:n])
                    sent += n
                    if pace_mib_s:
                        time.sleep(max(0, t0 + sent / (pace_mib_s * 1024 ** 2) - time.perf_counter()))
                conn.shutdown(socket.SHUT_WR)
                # Wait for EOF confirmation after flush
                try:
                    conn.recv(16)
                except OSError:
                    pass
            received = sink.received.get(timeout=5)
            if received != total_bytes:
                raise RuntimeError(f"Short bulk transfer: {received} of {total_bytes} bytes")
            elapsed = max(0.001, time.perf_counter() - t0)
            return {
                "totalMiB": total_mib,
                "elapsedSec": round(elapsed, 3),
                "throughputMiBs": round(total_mib / elapsed, 1),
            }

        def measure_udp(runs: int = 20, period: float = 0) -> dict:
            if not period:
                api_call("proxies/MAIN-VPN", method="PUT", body={"name": "bench-direct-socks"})
            latencies: list[float] = []
            ok = 0
            payload = b"CARBON-UDP-PAYLOAD-STAGE14" * 8
            with socket.create_connection((LOCAL, mixed_port), timeout=4) as ctrl, socket.socket(type=socket.SOCK_DGRAM) as udp:
                ctrl.settimeout(4)
                udp.settimeout(4)
                ctrl.sendall(b"\x05\x01\x00")
                assert exact(ctrl, 2) == b"\x05\x00"
                ctrl.sendall(b"\x05\x03\x00" + socks_addr(0))
                assert exact(ctrl, 10)[:2] == b"\x05\x00"
                header = b"\x00\x00\x00" + socks_addr(443)
                started = time.perf_counter()
                for seq in range(runs):
                    if period:
                        time.sleep(max(0, started + seq * period - time.perf_counter()))
                    packet = header + struct.pack(">I", seq) + payload
                    t0 = time.perf_counter()
                    try:
                        udp.sendto(packet, (LOCAL, mixed_port))
                        resp, _ = udp.recvfrom(4096)
                        if resp[10:] == packet[10:]:
                            ok += 1
                            latencies.append((time.perf_counter() - t0) * 1000.0)
                    except OSError:
                        break
            return {
                "runs": runs,
                "succeeded": ok,
                "successRatePct": round((ok / runs) * 100.0, 2),
                "rttP50Ms": round(percentile(latencies, 50), 2),
                "rttP95Ms": round(percentile(latencies, 95), 2),
            }

        def observe_other_app(loaded: bool) -> dict:
            # Keep one selector throughout. A second application's UDP feedback
            # runs at 50 Hz for 4 s with and without a 4 MiB/s TCP upload.
            api_call("proxies/MAIN-VPN", method="PUT", body={"name": "bench-direct-socks"})

            def poll():
                for _ in range(4):
                    time.sleep(1)
                    if api_call("carbon/health") != []:
                        raise RuntimeError("False failure hint during healthy traffic")

            with ThreadPoolExecutor(max_workers=2) as workers:
                checks = workers.submit(poll) if manifest["carbonRevision"] >= 8 else None
                bulk = workers.submit(measure_throughput, "bench-direct-socks", 16, 4) if loaded else None
                observed = measure_udp(200, 0.02)
                if bulk:
                    observed["concurrentTcp"] = bulk.result()
                if checks:
                    checks.result()
                observed["healthPolls"] = 4 if checks else 0
                return observed

        direct_setup = measure_tcp_setup("bench-direct-socks", runs=175 if extended else 30)
        direct_tput = measure_throughput("bench-direct-socks", total_mib=32)
        chain_setup = measure_tcp_setup("bench-chain-exit", runs=70 if extended else 20)
        chain_tput = measure_throughput("bench-chain-exit", total_mib=16)
        udp_metrics = measure_udp(runs=125 if extended else 25)
        stability = measure_tcp_setup("bench-direct-socks", runs=50)

        v2rayn_found = bool(shutil.which("v2rayN") or shutil.which("xray"))
        return {
            "coreVersion": core_version,
            "manifestVersion": manifest["version"],
            "v2raynInstalledOnHost": v2rayn_found,
            "directTcp": {**direct_setup, **direct_tput},
            "chainedTcp": {**chain_setup, **chain_tput},
            "udpRelay": udp_metrics,
            "stability50Runs": stability,
            **({"observerIdle": observe_other_app(False), "observerLoaded": observe_other_app(True)}
               if extended else {}),
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--extended", action="store_true", help="Use larger TCP and UDP latency samples")
    result = run_benchmark(Path(__file__).resolve().parents[1], extended=parser.parse_args().extended)
    print(json.dumps(result, indent=2, ensure_ascii=False))

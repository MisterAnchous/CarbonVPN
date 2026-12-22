"""Measure a Release x64 --self-test process tree, using synthetic loopback peers only.

Requires psutil and, for WebView2 cycles, pywin32. The peers echo test data and never forward or resolve destinations.
The client creates the private no-TUN core and stops it when the pre-set hold ends.
"""
import argparse
import collections
import hashlib
import json
import math
import os
import runpy
import socket
import socketserver
import statistics
import struct
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path

import psutil

core_test = runpy.run_path(str(Path(__file__).with_name("Test-CarbonCore.py")))
LOCAL, exact, negotiate = (core_test[key] for key in ("LOCAL", "exact", "negotiate"))
TEST_IP = "192.0.2.15"
clock = time.perf_counter
MARK = b"carbon-local-test"


def address(host, port):
    return b"\x01" + socket.inet_aton(host) + struct.pack(">H", port)


def percent(values, p):
    return round(sorted(values)[math.ceil(len(values) * p / 100) - 1], 3)


class LocalPeer(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(8)
        try:
            if self.server.proxy:
                _, methods = exact(sock, 2)
                exact(sock, methods)
                sock.sendall(b"\x05\x00")
                _, cmd, _, kind = exact(sock, 4)
                exact(sock, exact(sock, 1)[0] if kind == 3 else {1: 4, 4: 16}[kind])
                port = struct.unpack(">H", exact(sock, 2))[0]
                sock.sendall(b"\x05\x00\x00" + address(LOCAL, self.server.udp_port))
                if cmd == 3:
                    # An active UDP association normally sends no more TCP
                    # bytes. Keep its control socket through the longest run.
                    sock.settimeout(630)
                    try:
                        while sock.recv(1):
                            pass
                    except TimeoutError:
                        self.server.stats["expiredAssociations"] += 1
                    return
                if port == 443:
                    self.server.stats["background"] += 1
                    return  # End the core's own HTTPS group test here, before TLS.
                self.server.stats["streams"] += 1
            while chunk := sock.recv(65536):
                sock.sendall(chunk)
        except (ConnectionError, TimeoutError):
            pass


def serve(stack, udp=False, proxy=False):
    class Server(socketserver.ThreadingTCPServer):
        request_queue_size = 512
    cls = socketserver.UDPServer if udp else Server
    srv = stack.enter_context(cls(("127.0.0.2" if proxy else LOCAL, 0), core_test["UdpEcho"] if udp else LocalPeer))
    srv.proxy = proxy
    srv.daemon_threads = True
    srv.stats = collections.Counter()
    threading.Thread(target=srv.serve_forever, args=(.03,), daemon=True).start()
    stack.callback(srv.shutdown)
    return srv


def stream(mixed, target, udp=False):
    conn = socket.create_connection((LOCAL, mixed), 5)
    try:
        negotiate(conn)
        conn.sendall(b"\x05\x03\x00" + address(LOCAL, 0) if udp else b"\x05\x01\x00" + target)
        assert exact(conn, 10)[:2] == b"\x05\x00"
        return conn
    except BaseException:
        conn.close()
        raise


def echo(conn, payload):
    conn.sendall(payload)
    assert exact(conn, len(payload)) == payload


def sample(root, counters):
    # A sandboxed WebView2 renderer may deny access to memory_full_info.
    # Ask Windows for the private working set of the owned processes instead.
    processes = [root, *root.children(recursive=True)]
    private = {}
    if counters is not None:
        query = "SELECT IDProcess,WorkingSetPrivate FROM Win32_PerfRawData_PerfProc_Process WHERE "
        query += " OR ".join(f"IDProcess={p.pid}" for p in processes)
        private = {int(row.IDProcess): int(row.WorkingSetPrivate) for row in counters.ExecQuery(query)}
    data = {}
    for process in processes:
        try:
            with process.oneshot():
                t = process.cpu_times()
                name = process.name().lower()
                memory = private.get(process.pid) if counters is not None else process.memory_full_info().uss
                data[process.pid] = (name, memory, t.user + t.system,
                                     process.num_ctx_switches().voluntary)
        except psutil.NoSuchProcess:
            continue
        except psutil.AccessDenied as error:
            # At shutdown Windows may revoke access before signalling exit.
            # Ignore only a confirmed exit, never omit a live process.
            try:
                process.wait(timeout=.25)
            except psutil.TimeoutExpired:
                raise error
    return clock(), data


def aggregate(samples):
    if len(samples) < 2:
        return None
    wall = cpu = switches = max_interval = 0
    long_intervals = 0
    private, client, browsers = [], [], []
    work = collections.Counter()
    wakeups = collections.Counter()
    for (prev_t, prev), (t, now) in zip(samples, samples[1:]):
        interval = t - prev_t
        if interval <= 0:
            raise ValueError("Non-monotonic timestamps in performance samples")
        max_interval = max(max_interval, interval)
        long_intervals += int(interval > 2)
        wall += interval
        # Do not silently drop a newly spawned renderer from the tree.
        if all(v[1] is not None for v in now.values()):
            private.append(sum(v[1] for v in now.values()) / 1048576)
            client.append(sum(v[1] for v in now.values() if v[0] == "carbonvpn.exe") / 1048576)
        browsers.append(sum(v[0] == "msedgewebview2.exe" for v in now.values()))
        for pid, row in now.items():
            if pid in prev:
                role = {"carbonvpn.exe": "client", "mihomo.exe": "core", "msedgewebview2.exe": "web"}.get(row[0], "other")
                elapsed = max(0, row[2] - prev[pid][2])
                changes = max(0, row[3] - prev[pid][3])
                cpu += elapsed
                switches += changes
                work[role] += elapsed
                wakeups[role] += changes
    if not wall:
        return None
    if not private:
        raise RuntimeError("No complete process memory samples")
    return dict(seconds=round(wall, 2), memorySamples=len(private), samples=len(samples)-1, treeMiB=percent(private, 50), clientMiB=percent(client, 50),
                p95MiB=percent(private, 95), peakMiB=round(max(private), 3),
                maxIntervalSeconds=round(max_interval, 3), gapsOver2s=long_intervals, cpuMsPerSec=round(cpu * 1000 / wall, 2),
                switchesPerSec=round(switches / wall, 2), maxBrowsers=max(browsers),
                cpuByRole={k: round(v * 1000 / wall, 2) for k, v in work.items()},
                switchesByRole={k: round(v / wall, 2) for k, v in wakeups.items()})


def measure_transfers(mixed, peer, direct, udp_direct, repeats, compare=None):
    ports = [mixed] if compare is None else [mixed, compare]
    neighbours = {port: [] for port in ports}
    ready = {port: threading.Event() for port in ports}
    times, other, deltas, slower = {}, {}, {}, {}
    payload = MARK.ljust(1024, b"!")
    vpn = address(TEST_IP, 8080)
    stop = threading.Event()

    def monitor(port):
        with stream(port, vpn) as call:
            while not stop.is_set():
                start = clock()
                echo(call, MARK)
                neighbours[port].append((clock() - start) * 1000)
                ready[port].set()
                stop.wait(.02)

    def transfer(port, mode, target, long):
        if mode == "tcp":
            with stream(port, target) as conn:
                if long:
                    for _ in range(64):
                        echo(conn, payload * 64)
                else:
                    echo(conn, payload)
        else:
            with stream(port, target, udp=True), socket.socket(type=socket.SOCK_DGRAM) as sock:
                sock.bind((LOCAL, 0))
                sock.settimeout(4)
                for i in range(128 if long else 1):
                    packet = bytes(3) + target + struct.pack(">H", i) + payload
                    sock.sendto(packet, (LOCAL, port))
                    assert sock.recvfrom(4096)[0] == packet

    with ThreadPoolExecutor(4 + len(ports)) as pool:
        voices = [pool.submit(monitor, port) for port in ports]
        try:
            assert all(event.wait(5) for event in ready.values())
            for mode in ("tcp", "udp"):
                for via in ("vpn", "direct"):
                    target = vpn if via == "vpn" else address(LOCAL, direct if mode == "tcp" else udp_direct)
                    for long in (False, True):
                        for count in (1, 4):
                            key = f"{mode}-{via}-{'long' if long else 'short'}-{count}"
                            series = {port: [] for port in ports}
                            for port in ports:
                                transfer(port, mode, target, long)
                            for trial in range(repeats):
                                for port in (ports if trial % 2 == 0 else ports[::-1]):
                                    start = clock()
                                    jobs = [pool.submit(transfer, port, mode, target, long) for _ in range(count)]
                                    for future in jobs:
                                        future.result()
                                    series[port].append((clock() - start) * 1000)
                            times[key] = round(statistics.median(series[mixed]), 3)
                            if compare is not None:
                                other[key] = round(statistics.median(series[compare]), 3)
                                diff = [b - a for a, b in zip(series[mixed], series[compare], strict=True)]
                                deltas[key] = round(statistics.median(diff), 3)
                                slower[key] = sum(value > 0 for value in diff)
        finally:
            stop.set()
            for voice in voices:
                voice.result()
    assert peer.stats["streams"] > 1 and all(neighbours.values())
    result = dict(p50Ms=times, neighbourP95Ms=percent(neighbours[mixed], 95), neighbourSamples=len(neighbours[mixed]))
    if compare is not None:
        result.update(pairs=repeats, compareP50Ms=other, deltaP50Ms=deltas, compareSlower=slower,
                      compareNeighbourP95Ms=percent(neighbours[compare], 95), compareNeighbourSamples=len(neighbours[compare]))
    return result


def sustained(mixed, direct, udp_direct, seconds):
    # Four persistent transfers share the same child core. The spare TCP
    # stream exchanges a short message at 50 Hz throughout the load.
    gate = threading.Barrier(5, timeout=8)

    def transfer(kind, host, port, size, interval):
        target = address(host, port)
        tcp = kind != "udp"
        payload = MARK.ljust(size, b"!")
        with ExitStack() as stack:
            conn = stack.enter_context(stream(mixed, target, udp=not tcp))
            if not tcp:
                datagram = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
                datagram.bind((LOCAL, 0))
                datagram.settimeout(4)
            gate.wait()
            start = clock()
            due = start
            times = []
            while clock() < start + seconds:
                begin = clock()
                if tcp:
                    echo(conn, payload)
                else:
                    packet = bytes(3) + target + struct.pack(">I", len(times)) + payload
                    datagram.sendto(packet, (LOCAL, mixed))
                    try:
                        assert datagram.recvfrom(4096)[0] == packet
                    except TimeoutError as error:
                        path = "direct" if host == LOCAL else "vpn"
                        raise TimeoutError(f"{path} UDP stopped after {len(times)} replies at {begin - start:.2f}s") from error
                times.append(1000 * (clock() - begin))
                due = max(due + interval, clock())
                time.sleep(max(0, due - clock()))
            return dict(replies=len(times), bytes=len(times)*size, medianMs=percent(times, 50),
                        p95Ms=percent(times, 95), maxMs=percent(times, 100))

    with ThreadPoolExecutor(5) as pool:
        jobs = {label: pool.submit(transfer, *params) for label, params in {
            "tcp-vpn": ("tcp", TEST_IP, 8080, 65536, .008),
            "tcp-direct": ("tcp", LOCAL, direct, 65536, .008),
            "udp-vpn": ("udp", TEST_IP, 8080, 1024, .01),
            "udp-direct": ("udp", LOCAL, udp_direct, 1024, .01),
            "neighbour": ("tcp", TEST_IP, 8001, len(MARK), .02),
        }.items()}
        return {key: job.result() for key, job in jobs.items()}


def owned_port(process, settings, deadline, milestones):
    while clock() < deadline and process.is_running():
        try:
            for child in process.children():
                if child.name().lower() != "mihomo.exe":
                    continue
                milestones.setdefault("child", clock())
                listening = {c.laddr.port for c in child.net_connections("tcp") if c.status == psutil.CONN_LISTEN}
                if listening:
                    # Opening a settings file on Windows can prevent its atomic
                    # replacement. Let the client finish writing the startup ports.
                    port = json.loads(settings.read_text(encoding="utf-8-sig"))["mixedPort"]
                    if port in listening:
                        return port
        except (FileNotFoundError, PermissionError, json.JSONDecodeError, KeyError, psutil.NoSuchProcess):
            pass
        time.sleep(.025)
    raise RuntimeError("The isolated child did not open its own mixed port")


@contextmanager
def temporary_profile():
    temp = tempfile.TemporaryDirectory(prefix="Carbon-Roadmap-")
    try:
        yield Path(temp.name)
    finally:
        # Windows releases the renderer's lockfile asynchronously after exit.
        for attempt in range(100):
            try:
                temp.cleanup()
                break
            except PermissionError:
                if attempt == 99:
                    raise
                time.sleep(.1)


def launch(stack, exe, peer, size, cycles, hold, legacy, advanced):
    folder = stack.enter_context(temporary_profile())
    seed, report = folder / "test.yaml", folder / "report.json"
    seed.write_text("proxies:\n" + "".join(
        f"  - {{name: Germany {i:03d}, type: socks5, server: {peer.server_address[0]}, "
        f"port: {peer.server_address[1]}, udp: true}}\n" for i in range(size)), encoding="ascii")
    data_dir = folder / "data"
    data_dir.mkdir()
    (data_dir / "config.json").write_text(json.dumps({
        "simpleMode": not advanced, "appMaintenance": "manual",
        "mainCountryCode": "DE", "mainRecovery": {"enabled": not legacy}
    }), encoding="utf-8")
    env = {**os.environ, "CARBONVPN_DATA_DIR": str(data_dir)}
    cmd = [str(exe), "--self-test", "--minimized", "--start-isolated-core", "--report", str(report),
           "--seed-file", str(seed), "--bench-cycles", str(cycles), "--deep-sleep-ms", "600",
           "--bench-open-ms", str(hold * 1000 if cycles else 0), "--hold-ms", str(hold * 1000)]
    start = clock()
    child = stack.enter_context(subprocess.Popen(cmd, cwd=folder, env=env, creationflags=subprocess.CREATE_NO_WINDOW))

    def finish_self_test():
        # Popen.__exit__ otherwise waits forever after a failed readiness check.
        try:
            child.wait(timeout=10)
        except subprocess.TimeoutExpired:
            child.terminate()
            child.wait(timeout=10)
    stack.callback(finish_self_test)
    milestones = {"process": clock()}
    root = psutil.Process(child.pid)
    try:
        port = owned_port(root, folder / "data/config.json", start + 35, milestones)
    except RuntimeError as err:
        # A failed startup writes the report immediately before process exit.
        if not report.is_file() and child.poll() is not None:
            raise RuntimeError(f"Isolated process ended before readiness with code {child.returncode}") from err
        if report.is_file():
            raise RuntimeError(json.loads(report.read_text(encoding="utf-8-sig")).get("error")) from err
        raise
    milestones["listening"] = clock()
    streams = peer.stats["streams"]
    with stream(port, address(TEST_IP, 8080)) as conn:
        echo(conn, MARK)
    ready = dict(firstEchoMs=round(1000 * (clock() - start), 2),
                 phases={k: round(1000 * (t - start), 2) for k, t in milestones.items()})
    assert peer.stats["streams"] > streams
    return port, root, child, report, start, ready


def validate(child, report, size, timeout):
    rc = child.wait(timeout)
    status = json.loads(report.read_text(encoding="utf-8-sig"))
    if rc != 0 or not status.get("ok"):
        error = status.get("error") or f"Isolated process failed with code {rc}"
        if stage := status.get("uiFailureStage"):
            error += f" ({stage} after {status['completedCycles']} cycles)"
        raise RuntimeError(error)
    assert status["ok"] and status["coldTrayZeroWindows"] and status["serverCount"] == size
    assert status["corePidBefore"] and status["corePidBefore"] == status["corePidAfter"]
    return status


def benchmark(exe, size, cycles, hold, repeats, legacy, advanced, soak, compare=None):
    counters = None
    if cycles:
        import win32com.client
        counters = win32com.client.GetObject("winmgmts:root/cimv2")
        counters.ExecQuery("SELECT IDProcess FROM Win32_PerfRawData_PerfProc_Process WHERE IDProcess=0").Count
    with ExitStack() as stack:
        peer = serve(stack, proxy=True)
        peer.udp_port = serve(stack, udp=True).server_address[1]
        direct = serve(stack).server_address[1]
        udp_direct = serve(stack, udp=True).server_address[1]
        port, root, child, report, start, ready = launch(stack, exe, peer, size, cycles, hold, legacy, advanced)
        if compare is not None:
            port2, _, child2, report2, start2, _ = launch(stack, compare, peer, size, 0, hold, legacy, advanced)
            assert port != port2
            # Exclude initial group checks from the paired transfer measurements.
            time.sleep(max(0., start2 + 10 - clock()))
            transfers = measure_transfers(port, peer, direct, udp_direct, repeats, port2)
            elapsed = round(clock() - start, 2)
            validate(child, report, size, hold + 10)
            validate(child2, report2, size, hold + 10)
            assert not peer.stats["expiredAssociations"]
            return dict(size=size, legacy=legacy, transfers=transfers, elapsedSeconds=elapsed)
        rows = []
        result = dict(size=size, cycles=cycles, legacy=legacy, advanced=advanced, **ready)
        load = None
        with ThreadPoolExecutor(1) as pool:
            while child.poll() is None:
                if clock() - start > 100 + 2 * hold + cycles * 4:
                    raise TimeoutError("Self-test has not finished")
                try:
                    rows.append(sample(root, counters))
                except psutil.NoSuchProcess:
                    break
                if not cycles and (repeats or soak) and not load and clock() - start > (15 if soak else hold / 2):
                    before = clock()
                    load = (pool.submit(sustained, port, direct, udp_direct, soak) if soak else
                            pool.submit(measure_transfers, port, peer, direct, udp_direct, repeats))
                if load and load.done() and "load" not in result:
                    result["transfers"] = load.result()
                    result["load"] = aggregate([r for r in rows if r[0] >= before])
                time.sleep(.15 if cycles else .25)
            if load:
                load.result()
        status = validate(child, report, size, 10)
        assert (not (repeats or soak) or cycles or "load" in result), "Increase --hold to observe every load sample"
        assert not peer.stats["expiredAssociations"]
        result["coreGroupConnections"] = peer.stats["background"]
        if cycles:
            assert status["webViewExitedAfterDeepSleep"]
            result["mainConfirmedAtOpen"] = status.get("mainConfirmedAtOpen")
            for key in ("deepSleepCount", "reopenP50Ms", "reopenP95Ms", "deepSleepReopenP95Ms"):
                result[key] = status[key]
            end = rows[-1][0]
            opened = next(t for t, data in rows if any(v[0] == "msedgewebview2.exe" for v in data.values()))
            result["window"] = aggregate([r for r in rows if opened + 3 < r[0] < opened + hold - 1])
            assert result["window"]["maxBrowsers"] > 0
            result["opening"] = aggregate([r for r in rows if opened + hold <= r[0] < end - hold])
            result["asleep"] = aggregate([r for r in rows if end - hold + 2 < r[0] < end - 2])
            assert result["asleep"]["maxBrowsers"] == 0
        else:
            end_idle = before - start if load else hold - 1
            result["idle"] = aggregate([r for r in rows if 5 < r[0] - start < end_idle])
            assert result["idle"]["maxBrowsers"] == 0
        return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("--compare", type=Path, help="Second Release client for alternating pairs")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--size", type=int, choices=(50, 500), required=True)
    parser.add_argument("--advanced", action="store_true", help="Run the same advanced window on both builds")
    parser.add_argument("--legacy", action="store_true", help="Use active legacy country selection")
    parser.add_argument("--cycles", type=int, choices=(0, 5, 25, 100), default=0)
    parser.add_argument("--hold", type=int, default=30)
    parser.add_argument("--repeats", type=int, default=7)
    parser.add_argument("--soak", type=int, default=0, help="Seconds of paced load, in place of transfer batches")
    a = parser.parse_args()
    if a.soak and (a.cycles or a.repeats or not 10 <= a.soak <= a.hold - 25):
        parser.error("Use --repeats 0 --cycles 0 and --hold at least 25 seconds longer than --soak")
    binary = a.exe.resolve(strict=True)
    if not a.cycles and a.repeats and a.hold < 20:
        parser.error("Use --hold 20 or longer when measuring transfers")
    compare = a.compare.resolve(strict=True) if a.compare else None
    if compare and (a.soak or a.cycles or a.repeats < 2 or a.repeats % 2):
        parser.error("Use an even number of transfer pairs without --cycles or --soak")
    if not 8 <= a.hold <= 600 or not 0 <= a.repeats <= 100 or a.out.exists():
        parser.error("Provide an isolated Release folder, a new output file and valid duration/repeats")
    cores = set()
    for client in (binary, compare) if compare else (binary,):
        core = client.with_name("runtime") / "mihomo.exe"
        if client.name.lower() != "carbonvpn.exe" or not core.is_file():
            parser.error("Provide an isolated Release folder with its local runtime")
        with core.open("rb") as runtime:
            cores.add(hashlib.file_digest(runtime, "sha256").digest())
    if len(cores) != 1:
        parser.error("Use identical core binaries when comparing clients")
    result = benchmark(binary, a.size, a.cycles, a.hold, a.repeats, a.legacy, a.advanced, a.soak, compare)
    a.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result))

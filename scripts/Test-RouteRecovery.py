"""Exercise active, quiet, one-way and failed connections on disposable SOCKS servers.
--baseline accepts the 2.1.4 core. No real destination, system proxy, TUN or DNS.
"""
if not __debug__:
    raise SystemExit("CarbonVPN checks require Python assertions. Remove -O and PYTHONOPTIMIZE.")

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
WEB = "GEMINI-ROUTE"
CODE = "ANTIGRAVITY-ROUTE"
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
            request = read(s, 4)
            read(s, 6)
            if request == b"\5\3\0\1":
                self.server.associating.set()
                if not self.server.release.wait(5):
                    return
                s.sendall(b"\5\0\0\1" + socket.inet_aton(LOCAL) +
                          struct.pack(">H", self.server.relay.getsockname()[1]))
                s.recv(1)
                return
            assert request == b"\5\1\0\1"
            s.sendall(b"\5\0\0\1" + bytes(6))
            while chunk := s.recv(2048):
                if not self.server.failed.is_set():
                    if chunk == b"silent":
                        continue
                    if chunk == b"abort":
                        return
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


def check_revocation(stack, mixed, nodes, config, cfg, call, connect, echo, blocked, permitted):
    """Use actual datagrams and an explicit handshake barrier, never a delayed snapshot."""
    def reload_config(rules, groups=(), endpoint=0):
        payload = dict(config)
        payload["rules"] = rules + ["MATCH,DIRECT"]
        payload["proxy-groups"] = config["proxy-groups"] + list(groups)
        payload["proxies"] = config["proxies"] + [
            {**config["proxies"][endpoint], "udp": True, "name": "same-exit"}]
        cfg.write_text(json.dumps(payload), encoding="utf-8")
        call("configs", {"path": str(cfg)}, 204)

    group = "cvpn-group-example"
    for name in (group, "FACEIT-MOSCOW", "FACEIT-FAR-UDP"):
        reload_config([f"DST-PORT,{blocked.getsockname()[1]},{name}"],
                      [{"name": name, "type": "select", "proxies": ["A"]}])
        check_udp_policy(stack, mixed, blocked, permitted)

    with socket.create_connection((LOCAL, mixed), 5) as assoc, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        assoc.sendall(b"\5\1\0")
        assert read(assoc, 2) == b"\5\0"
        assoc.sendall(b"\5\3\0\1" + bytes(6))
        reply = read(assoc, 10)
        assert reply[:4] == b"\5\0\0\1"
        dst = (LOCAL, struct.unpack(">H", reply[8:])[0])

        def send(port):
            sender.sendto(b"\0\0\0\1" + socket.inet_aton(LOCAL) + struct.pack(">H", port) + b"wire", dst)

        def received(node):
            node.relay.settimeout(3)
            assert node.relay.recv(256).endswith(b"wire")

        def quiet(node):
            node.relay.settimeout(.35)
            try:
                node.relay.recv(256)
            except TimeoutError:
                return
            raise AssertionError("A revoked route delivered data")

        def disconnected(peer):
            try:
                assert not peer.recv(64)
            except ConnectionError:
                pass

        select = [{"name": group, "type": "select", "proxies": ["same-exit", "REJECT"]}]
        base_rules = ["DST-PORT,9201,C", f"DST-PORT,9202,{group}"]
        old, new = nodes[:2]
        reload_config(base_rules, select)
        neighbor = connect(9201)
        echo(neighbor, b"C")
        previous = connect(9202)
        echo(previous, b"A")
        send(9202)
        received(old)
        reload_config(base_rules, select, endpoint=1)
        disconnected(previous)
        echo(connect(9202), b"B")
        send(9202)
        received(new)
        quiet(old)
        echo(neighbor, b"C")
        # A DIRECT rule, including an established UDP mapping, is revocable too.
        port = permitted.getsockname()[1]
        send(port)
        assert permitted.recv(64) == b"wire"
        reload_config([f"DST-PORT,{port},REJECT"] + base_rules, select, endpoint=1)
        send(port)
        permitted.settimeout(.4)
        try:
            permitted.recv(64)
        except TimeoutError:
            pass
        else:
            raise AssertionError("A withdrawn DIRECT route survived reload")
        for index, change in enumerate(("block", "withdraw", "switch", "replace")):
            port = 9210 + index
            rules = [f"DST-PORT,{port},{group}"] + base_rules
            reload_config(rules, select)
            old.release.clear()
            old.associating.clear()
            send(port)
            assert old.associating.wait(3), change
            if change == "switch":
                call("proxies/" + group, "REJECT", 204)
            elif change == "replace":
                reload_config(rules, select, endpoint=1)
            elif change == "withdraw":
                reload_config(["DST-PORT,9201,C", "MATCH,REJECT"])
            else:
                reload_config([f"DST-PORT,{port},REJECT"] + rules, select)
            old.release.set()
            quiet(old)
            send(port)
            if change == "replace":
                received(new)
            quiet(old)
            echo(neighbor, b"C")
        cfg.write_text(json.dumps(config), encoding="utf-8")
        call("configs", {"path": str(cfg)}, 204)
        print("revoked TCP, UDP, DIRECT, provider groups, delayed associations and unchanged neighbor OK")


def verify(root, baseline):
    with ExitStack() as stack:
        path = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        nodes, proxies = [], []
        for marker in (b"A", b"B", b"C"):
            server = stack.enter_context(socketserver.ThreadingTCPServer((LOCAL, 0), Node))
            server.daemon_threads = True
            server.failed = threading.Event()
            server.marker = marker
            server.associating = threading.Event()
            server.release = threading.Event()
            server.release.set()
            server.relay = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            server.relay.bind((LOCAL, 0))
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
        if not baseline:
            config["proxy-groups"].extend([
                {"name": WEB, "type": "select", "proxies": [GEMINI]},
                {"name": CODE, "type": "select", "proxies": [MAIN]},
                {"name": "PROBE-SELECT-2", "type": "select", "proxies": [WEB]},
            ])
            config["rules"][:0] = ["DST-PORT,9443," + WEB, "DST-PORT,9444," + CODE,
                                   "DST-PORT,9445,PROBE-SELECT-2"]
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
                          json.dumps(target if isinstance(target, dict) else {"name": target}) if target else None,
                          {"Authorization": "Bearer " + secret} if auth else {})
                r = c.getresponse()
                assert r.status == code, (route, r.status, code)
                return json.loads(r.read() or b"null")
            finally:
                c.close()

        for _ in range(100):
            try:
                startup = call("version")
                if startup["listenersReady"] is None:
                    time.sleep(.02)
                    continue
                assert startup["listenersReady"] is True, "Core failed to bind local listeners"
                version = startup["version"]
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

        def closed(port, message=b"test"):
            try:
                with connect(port) as failed:
                    failed.sendall(message)
                    assert not failed.recv(1)
            except ConnectionError:
                pass

        if not baseline:
            check_revocation(stack, mixed, nodes, config, cfg, call, connect, echo, blocked, permitted)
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
            # A request that ended before even the first poll still matters.
            closed(9444, b"abort")
            closed(9445, b"abort")
            for _ in range(50):
                if not any(str(c["metadata"]["destinationPort"]) in ("9444", "9445")
                           for c in call("connections")["connections"]):
                    break
                time.sleep(.01)
            else:
                raise AssertionError("Half-closed sockets still present")
            short = signals()
            assert short == {CODE}, short
            assert not signals()
            # One unanswered write (e.g. ClientHello), with no further sends.
            # Prefer the service over nested selectors. Ignore private probes.
            pending = [connect(port) for port in (9443, 9444, 9445)]
            for sock in pending:
                sock.sendall(b"silent")
            seen = []
            for _ in range(6):
                time.sleep(.5)
                seen.extend(signals())
            assert sorted(seen) == sorted([WEB, CODE]), seen
            for sock, marker in zip(pending, (b"A", b"C", b"A")):
                echo(sock, marker)
                sock.close()
            assert not signals()
            print("service-specific handshake, short failure and private probe exclusion OK")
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
        closed(443)
        if not baseline:
            assert signals() == {GEMINI}
            assert not signals()
            closed(9443)
            closed(9445)
            assert signals() == {WEB}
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
        closed(80)
        if not baseline:
            assert signals() == {MAIN}
            closed(9444)
            assert signals() == {CODE}
        print("replacement / isolation / offline OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--baseline", action="store_true")
    verify(Path(__file__).resolve().parents[1], parser.parse_args().baseline)

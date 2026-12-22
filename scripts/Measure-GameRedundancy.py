"""Two synthetic UDP paths on loopback only. No game, VPN or host network changes.

Test the value and cost of duplicates for a future client/VPS pair. Sequence
numbers here are for a simulated match only. This is not a WAN transport.
"""
if not __debug__:
    raise SystemExit("CarbonVPN checks require Python assertions. Remove -O and PYTHONOPTIMIZE.")
import heapq
import json
import socket
import statistics
import struct
import time
from contextlib import ExitStack

COUNT = 200
SIZE = 192
WINDOW = 128
LOCAL = "127.0.0.1"


class Receiver:
    """One bounded sequence window per simulated match, allowing reordering."""

    def __init__(self):
        self.highest = -1
        self.seen = 0

    def first(self, seq):
        if seq > self.highest:
            delta = seq - self.highest
            self.highest = seq
            self.seen = 0 if delta >= WINDOW else (self.seen << delta) & ((1 << WINDOW) - 1)
        offset = self.highest - seq
        if offset >= WINDOW or self.seen & (1 << offset):
            return False
        self.seen |= 1 << offset
        return True


def trial(stack, two, shared):
    def endpoint():
        sock = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        sock.bind((LOCAL, 0))
        sock.settimeout(1)
        return sock

    paths = [endpoint() for _ in range(2 if two else 1)]
    relay, match = endpoint(), endpoint()
    receiver = Receiver()
    deliveries, pending, emitted = [], [], set()
    duplicates = 0
    start = time.monotonic()
    for seq in range(COUNT):
        sent = start + seq * .016
        for path in range(len(paths)):
            # Route A misses six of 100 packets. Route B misses five.
            # Only one is shared unless the paths share the same failure.
            lost = {2, 14, 15, 42, 63, 90} if not path or shared else {7, 17, 42, 61, 93}
            if seq % 100 not in lost:
                delay = (.013 if not path else .025) + (.045 if seq % 11 == 0 else 0) * (1 - path)
                heapq.heappush(pending, (sent + delay, seq, path))
    while pending:
        arrival, seq, index = heapq.heappop(pending)
        time.sleep(max(0, arrival - time.monotonic()))
        payload = struct.pack('!I', seq) + bytes(SIZE - 4)
        paths[index].sendto(payload, relay.getsockname())
        frame, sender = relay.recvfrom(SIZE + 1)
        assert sender == paths[index].getsockname() and frame == payload
        incoming = struct.unpack_from('!I', frame)[0]
        if receiver.first(incoming):
            relay.sendto(frame, match.getsockname())
            delivered, source = match.recvfrom(SIZE + 1)
            assert source == relay.getsockname() and delivered == payload and incoming not in emitted
            emitted.add(incoming)
            deliveries.append(1000 * (time.monotonic() - start - seq * .016))
        else:
            duplicates += 1
    assert COUNT - len(emitted) == (2 if two and not shared else 12)
    # A delivers 188 frames and B delivers 190 (188 for a shared outage).
    # Each delivery is either unique or removed by the receiver.
    secondary = 188 if shared else 190
    assert duplicates + len(emitted) == 188 + (secondary if two else 0)
    return dict(paths=len(paths), correlated=shared, sent_payload=SIZE * COUNT * len(paths),
                received_once=len(emitted), duplicates_removed=duplicates,
                loss_pct=100 * (COUNT - len(emitted)) / COUNT,
                simulated_p50_ms=round(statistics.median(deliveries), 1),
                simulated_p95_ms=round(sorted(deliveries)[int(len(deliveries) * .95)], 1))


if __name__ == '__main__':
    window = Receiver()
    assert window.first(1) and window.first(0) and not window.first(1)
    assert window.first(500) and not window.first(0) and window.first(499)
    with ExitStack() as stack:
        print(json.dumps([trial(stack, *args) for args in [(False, False), (True, False), (True, True)]], indent=2))

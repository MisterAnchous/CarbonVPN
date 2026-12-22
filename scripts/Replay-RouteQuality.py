"""Offline route-quality experiment. No files, network connections or routing changes.

Each synthetic episode has a reference, two observation windows and an unseen
future window. Compare the warning with the result in that future window.
"""
if not __debug__:
    raise SystemExit("CarbonVPN checks require Python assertions. Remove -O and PYTHONOPTIMIZE.")
from collections import Counter
from dataclasses import dataclass
from math import ceil
from random import Random
from statistics import median


@dataclass(frozen=True)
class Quality:
    first_ms: float
    spread_ms: float
    loss_pct: float
    timeout_pct: float
    repeated_timeout: bool


def impaired(current, usual):
    return (current.repeated_timeout or current.loss_pct - usual.loss_pct >= 20 or
            current.first_ms >= max(usual.first_ms + 30, 1.5 * usual.first_ms) or
            current.spread_ms >= max(usual.spread_ms + 20, 2 * usual.spread_ms))


def preferable(a, b):
    """Would changing from a to b have helped this destination?"""
    return (a.first_ms - b.first_ms >= max(30, a.first_ms * .25) or
            a.spread_ms - b.spread_ms >= 20 or a.loss_pct - b.loss_pct >= 10 or
            a.timeout_pct - b.timeout_pct >= 10)


def warning(reference, observed, eligible):
    if not eligible or len(observed) != 2 or len(reference) < 3:
        return False
    affected = set(range(len(reference)))
    for window in observed:
        for i, ((current, spare), (usual, baseline)) in enumerate(zip(window, reference, strict=True)):
            if impaired(spare, baseline) or preferable(spare, current):
                return False
            if not impaired(current, usual) or not preferable(current, spare):
                affected.discard(i)
    return len(affected) >= 2


def sample(rng, effect, n):
    # Three simulated targets, never real domains or provider data.
    first, udp = [], []
    for i in range(n):
        first.append(1000 if effect == "timeout" and i % 10 in (3, 4)
                     else rng.uniform(-5, 5) + {"slow": 185, "near": 75, "fast": 50}.get(effect, 65))
        if effect != "loss" or i % 10 not in (2, 6, 8):
            udp.append(rng.uniform(38, 48) + (rng.uniform(50, 90) if effect == "jitter" and i % 5 == 0 else 0))
    return Quality(median(first), sorted(udp)[ceil(.95 * len(udp)) - 1] - median(udp),
                   100 * (n - len(udp)) / n, 100 * first.count(1000) / n,
                   any(a == b == 1000 for a, b in zip(first, first[1:])))


def pairs(rng, effect, n=10):
    for target in range(3):
        current, spare = {
            "site": ("slow" if target == 1 else "", ""),
            "shared": ("slow", "slow"),
            "small": ("near", "fast"),
            "tradeoff": ("slow", "loss" if target == 2 else ""),
        }.get(effect, (effect, ""))
        yield sample(rng, current, n), sample(rng, spare, n)


def run():
    # Keep safety controls separate. A benefit on a forbidden route is never a missed opportunity.
    scenarios = [
        ("stable", "", "", ""), ("75-vs-50", "small", "small", "small"),
        ("one-site", "site", "site", "site"), ("shared", "shared", "shared", "shared"),
        ("brief", "slow", "", ""), ("tradeoff", "tradeoff", "tradeoff", "tradeoff"),
        ("recovered", "slow", "slow", ""), ("sudden", "", "", "loss"),
        *((s, s, s, s) for s in ("slow", "loss", "timeout", "jitter")),
        *((s, "slow", "slow", "slow") for s in ("stale", "other-network", "pinned", "forbidden")),
    ]
    total = Counter()
    for label, early, recent, future in scenarios:
        eligible = label not in ("stale", "other-network", "pinned", "forbidden")
        counts = Counter()
        for seed in range(32):
            rng = Random(seed)
            ref = list(pairs(rng, "", 40))
            seen = [list(pairs(rng, effect)) for effect in (early, recent)]
            predicted = warning(ref, seen, eligible)
            later = list(pairs(rng, future, 20))
            actual = eligible and sum(preferable(a, b) for a, b in later) >= 2 and not any(
                preferable(b, a) for a, b in later)
            counts[("correct" if actual else "false") if predicted else ("miss" if actual else "quiet")] += 1
        if not eligible or label in ("stable", "one-site", "shared", "75-vs-50", "brief", "tradeoff"):
            assert counts["quiet"] == 32, (label, counts)
        if label in ("slow", "loss", "timeout", "jitter"):
            assert counts["correct"] == 32, (label, counts)
        total.update(counts)
        print(label, dict(counts))
    print("synthetic episodes", total.total(), dict(total))


if __name__ == "__main__":
    run()

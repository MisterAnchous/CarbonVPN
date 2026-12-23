"""Bounded local exercise of fixed retry delays. No system networking changes.
Two schedulers see the same synthetic outage and use a strict 204 response.
The observer measures another connection under load, not Internet quality.
"""
if not __debug__:
    raise SystemExit("CarbonVPN checks require Python assertions. Remove -O and PYTHONOPTIMIZE.")
import asyncio
import json
import statistics
import time

DURATION = 68
WINDOWS = [(2.1, 5.2), (13.1, 19.3), (28.1, 58.2)]
ZERO = 0


def clock():
    return time.perf_counter() - ZERO


async def serve(reader, writer):
    try:
        while msg := await reader.readline():
            healthy = not any(start <= clock() < end for start, end in WINDOWS)
            writer.write(b"204\n" if msg == b"check\n" and healthy else b"503\n" if msg == b"check\n" else msg)
            await asyncio.wait_for(writer.drain(), timeout=2)
    except (asyncio.TimeoutError, ConnectionError):
        writer.transport.abort()
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=1)
        except (asyncio.TimeoutError, ConnectionError):
            writer.transport.abort()


async def exercise(port, interval):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    latencies, checks = [], 0
    for start, end in WINDOWS:
        # Simulate the confirmed failure signal, not periodic healthy probes.
        # A Windows event loop may wake a few milliseconds early.
        while clock() < start:
            await asyncio.sleep(max(.001, start - clock()))
        while clock() < DURATION:
            checks += 1
            writer.write(b"check\n")
            await writer.drain()
            if await reader.readline() == b"204\n":
                latencies.append(round(clock() - end, 3))
                break
            await asyncio.sleep(interval)
    writer.close()
    await writer.wait_closed()
    assert len(latencies) == len(WINDOWS)
    assert all(0 <= latency < interval + .35 for latency in latencies), (interval, latencies)
    return dict(interval=interval, secondsAfterReturn=latencies, checks=checks,
                probesPerMinute=round(checks / DURATION * 60, 2))


async def observe(port, load):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    samples = []
    payload = (b"x" * (32000 if load else 32)) + b"\n"
    while clock() < DURATION:
        tick = time.perf_counter()
        writer.write(payload)
        await writer.drain()
        assert await reader.readline() == payload
        samples.append((time.perf_counter() - tick) * 1000)
        await asyncio.sleep(.005 if load else .05)
    writer.close()
    await writer.wait_closed()
    return dict(load=load, responses=len(samples), p95Ms=round(statistics.quantiles(samples, n=20)[18], 3))


async def main():
    global ZERO
    async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        ZERO = time.perf_counter()
        print(json.dumps(await asyncio.gather(exercise(port, 2), exercise(port, 5),
                                              observe(port, False), observe(port, True)), indent=2))


if __name__ == "__main__":
    asyncio.run(main())

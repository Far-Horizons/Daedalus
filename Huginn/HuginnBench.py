# The benchmark tool: how fast Huginn can resolve, measured against a stub DNS server on this machine.
# Not part of a run; for development: `python -m Huginn.HuginnBench --help`.
#
# Nothing here leaves the machine: the stub listens on 127.0.0.1, every resolver in a benchmark is pointed at it,
# and point_at_stub() refuses to go on if a resolver would ask anything else.
#
# The stub answers like a zone where (almost) nothing exists, which is what a real scan looks like:
#   - a name whose first label starts with "hit-" has an A record (192.0.2.1) and no AAAA;
#   - every other name is NXDOMAIN.
# It can also drop a share of the queries (loss) and wait before answering (delay), to imitate a real network.
from dataclasses import dataclass
from Huginn.HuginnConfig import HuginnConfig
from Huginn.HuginnResolver import HuginnResolver
import argparse
import asyncio
import ipaddress
import multiprocessing
import os
import platform
import random
import socket
import struct
import time
import dns.asyncresolver, dns.exception, dns.resolver

HIT_PREFIX = "hit-"         # the wildcard probes use only letters and digits, so a probe never looks like a hit
HIT_IP = bytes([192, 0, 2, 1])
BENCH_PARENT = "bench.example.com"      # every benchmark name is directly under this; example.com is reserved for examples

TYPE_A = 1
FLAGS_ANSWER = 0x8180       # QR (this is a response), RD (copied from the query), RA; rcode 0 (NOERROR)
RCODE_NXDOMAIN = 3


# --- the stub server ---

def build_response(query: bytes) -> bytes | None:
    # the answer to one query, built by hand: header + the question copied back (+ one A record for a hit). None for junk
    if len(query) < 12:
        return None
    query_id, flags = struct.unpack("!HH", query[:4])
    position = 12
    labels = []
    while position < len(query) and query[position] != 0:        # the name: length-prefixed labels, ended by a 0 byte
        length = query[position]
        labels.append(query[position + 1:position + 1 + length])
        position += 1 + length
    question_end = position + 5     # the 0 byte, then 2 bytes type and 2 bytes class
    if question_end > len(query) or not labels:
        return None
    question = query[12:question_end]
    query_type = struct.unpack("!H", query[position + 1:position + 3])[0]
    response_flags = FLAGS_ANSWER | (flags & 0x0100)
    if labels[0].startswith(HIT_PREFIX.encode()):
        if query_type == TYPE_A:
            # 0xC00C: a pointer to the name at byte 12 (in the question), so the name isn't written twice
            answer = b"\xc0\x0c" + struct.pack("!HHIH", TYPE_A, 1, 60, len(HIT_IP)) + HIT_IP
            return struct.pack("!HHHHHH", query_id, response_flags, 1, 1, 0, 0) + question + answer
        return struct.pack("!HHHHHH", query_id, response_flags, 1, 0, 0, 0) + question     # exists, but no such record
    return struct.pack("!HHHHHH", query_id, response_flags | RCODE_NXDOMAIN, 1, 0, 0, 0) + question


class _StubProtocol(asyncio.DatagramProtocol):
    def __init__(self, loss: float, delay: float, seed: int):
        self.loss = loss
        self.delay = delay
        self.random = random.Random(seed)
        self.counts = {"received": 0, "answered": 0, "dropped": 0}
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.counts["received"] += 1
        response = build_response(data)
        if response is None or self.random.random() < self.loss:
            self.counts["dropped"] += 1
            return
        self.counts["answered"] += 1
        if self.delay > 0:
            asyncio.get_running_loop().call_later(self.delay, self.transport.sendto, response, addr)
        else:
            self.transport.sendto(response, addr)


def _serve(ready, stop, counts_out, loss: float, delay: float, seed: int) -> None:
    # runs in its own process, so the stub never competes with the code being measured for the same CPU core
    async def main():
        loop = asyncio.get_running_loop()
        transport, protocol = await loop.create_datagram_endpoint(lambda: _StubProtocol(loss, delay, seed), local_addr=("127.0.0.1", 0))
        # a bigger receive buffer (8 MB), so a burst of queries isn't dropped by the operating system before the stub reads it
        transport.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
        ready.put(transport.get_extra_info("sockname")[1])
        while not stop.is_set():
            await asyncio.sleep(0.05)
        await asyncio.sleep(delay)      # let delayed answers go out
        counts_out.put(protocol.counts)
        transport.close()
    asyncio.run(main())


class StubServer:
    """A DNS server on 127.0.0.1 in its own process. Use it with `with StubServer() as stub:`; stub.port is where it listens,
    and after the with-block stub.counts says how many queries it received, answered and dropped."""

    def __init__(self, loss: float = 0.0, delay: float = 0.0, seed: int = 0):
        self.loss, self.delay, self.seed = loss, delay, seed
        self.port = None
        self.counts = None

    def __enter__(self) -> "StubServer":
        context = multiprocessing.get_context("spawn")     # a fresh Python process, no state copied from this one
        self._ready, self._counts, self._stop = context.Queue(), context.Queue(), context.Event()
        self._process = context.Process(target=_serve, args=(self._ready, self._stop, self._counts, self.loss, self.delay, self.seed), daemon=True)
        self._process.start()
        self.port = self._ready.get(timeout=30)
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        self.counts = self._counts.get(timeout=30)
        self._process.join(timeout=30)


# --- pointing resolvers at the stub ---

def is_loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


def point_at_stub(resolver: HuginnResolver, port: int) -> None:
    # replaces the resolver's dnspython resolver by one that only knows the stub (configure=False: /etc/resolv.conf is not read)
    stub_resolver = dns.asyncresolver.Resolver(configure=False)
    stub_resolver.nameservers = ["127.0.0.1"]
    stub_resolver.port = port
    stub_resolver.timeout = resolver.resolver.timeout
    stub_resolver.lifetime = resolver.resolver.lifetime
    # the same rule as the test guard (conftest.py): this machine only, and not port 53, where a forwarder to the internet may listen
    if port == 53 or not all(is_loopback(address) for address in stub_resolver.nameservers):
        raise RuntimeError("a benchmark resolver must only ask the stub on 127.0.0.1, on a port other than 53")
    resolver.resolver = stub_resolver


# --- the benchmarks ---

@dataclass
class BenchResult:
    mode: str               # what was measured: "huginn" (the whole resolver) or "dnspython" (the library alone, as a ceiling)
    concurrency: int        # resolver_workers for huginn, tasks for dnspython: how many lookups can be in flight
    delay_ms: float
    loss: float
    names: int
    seconds: float
    queries: int            # what the stub received: the real number of lookups, probes and retries included
    found: int              # names that resolved
    expected: int           # names that should resolve
    failed: int             # names given up on

    @property
    def names_per_second(self) -> float:
        return self.names / self.seconds if self.seconds else 0.0

    @property
    def queries_per_second(self) -> float:
        return self.queries / self.seconds if self.seconds else 0.0


def bench_names(count: int, hit_share: float, seed: int = 0) -> tuple[list[str], set[str]]:
    # count names under BENCH_PARENT; hit_share of them are hits. Returns the names and the ones that should resolve
    rng = random.Random(seed)
    hits = round(count * hit_share)
    names = [f"{HIT_PREFIX}{i}.{BENCH_PARENT}" for i in range(hits)]
    names += [f"n{i}x{rng.getrandbits(32):08x}.{BENCH_PARENT}" for i in range(count - hits)]
    rng.shuffle(names)
    return names, {name for name in names if name.startswith(HIT_PREFIX)}


def bench_huginn(names: list[str], expected: set[str], workers: int, delay: float = 0.0, loss: float = 0.0,
                 **settings) -> BenchResult:
    # the whole resolver as a run uses it: probes, queue, workers, retries. The rate is set out of the way, so this
    # measures how fast the code can go; in a real run resolver_rate is the limit. settings are more HuginnConfig
    # settings, e.g. resolver_timeout=0.1
    settings = {"resolver_rate": 10_000_000, **settings}
    config = HuginnConfig(scope=["example.com"], silent=True, resolved_path=None, resolver_workers=workers, **settings)
    with StubServer(loss=loss, delay=delay) as stub:
        resolver = HuginnResolver(config)
        point_at_stub(resolver, stub.port)
        start = time.perf_counter()
        result = resolver.resolve_all(names)
        seconds = time.perf_counter() - start
    found = {domain.name for domain in result.resolved}
    failed = {failure.name for failure in result.failed}
    return BenchResult("huginn", workers, delay * 1000, loss, len(names), seconds, stub.counts["received"],
                       len(found & expected), len(expected), len(failed))


def bench_dnspython(names: list[str], expected: set[str], concurrency: int, delay: float = 0.0, loss: float = 0.0,
                    timeout: float = 2.0) -> BenchResult:
    # dnspython's resolver alone, one A lookup per name, no retries: the most the current way of asking can do
    async def run(port: int) -> tuple[set[str], set[str]]:
        resolver = dns.asyncresolver.Resolver(configure=False)
        resolver.nameservers = ["127.0.0.1"]
        resolver.port = port
        resolver.timeout = resolver.lifetime = timeout
        queue = asyncio.Queue()
        for name in names:
            queue.put_nowait(name)
        found, failed = set(), set()

        async def worker():
            while not queue.empty():
                name = queue.get_nowait()
                try:
                    await resolver.resolve(name, "A")
                    found.add(name)
                except dns.resolver.NXDOMAIN:
                    pass
                except (dns.exception.Timeout, dns.resolver.NoNameservers):
                    failed.add(name)

        await asyncio.gather(*(worker() for _ in range(concurrency)))
        return found, failed

    with StubServer(loss=loss, delay=delay) as stub:
        start = time.perf_counter()
        found, failed = asyncio.run(run(stub.port))
        seconds = time.perf_counter() - start
    return BenchResult("dnspython", concurrency, delay * 1000, loss, len(names), seconds, stub.counts["received"],
                       len(found & expected), len(expected), len(failed))


# --- output ---

def format_table(results: list[BenchResult]) -> str:
    header = f"{'mode':<10} {'in flight':>9} {'delay':>7} {'loss':>5} {'names':>7} {'seconds':>8} {'names/s':>9} {'queries/s':>10} {'found':>9} {'failed':>7}"
    lines = [header, "-" * len(header)]
    for r in results:
        lines.append(f"{r.mode:<10} {r.concurrency:>9} {r.delay_ms:>5.0f}ms {r.loss:>5.0%} {r.names:>7} {r.seconds:>8.2f} "
                     f"{r.names_per_second:>9.0f} {r.queries_per_second:>10.0f} {f'{r.found}/{r.expected}':>9} {r.failed:>7}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m Huginn.HuginnBench", description="Measure how fast Huginn resolves, against a stub DNS server on 127.0.0.1 (no traffic leaves this machine)")
    parser.add_argument("--names", type=int, default=10_000, help="names per benchmark (default 10000)")
    parser.add_argument("--hit-share", type=float, default=0.01, help="share of the names that exist (default 0.01)")
    parser.add_argument("--in-flight", type=int, nargs="+", default=[20, 200, 1000], help="lookups in flight to try: resolver_workers for huginn (default 20 200 1000)")
    parser.add_argument("--delay-ms", type=float, nargs="+", default=[0, 20], help="answer delays to try, in milliseconds (default 0 20)")
    parser.add_argument("--loss", type=float, default=0.0, help="share of the queries the stub drops (default 0)")
    parser.add_argument("--modes", nargs="+", choices=["huginn", "dnspython"], default=["huginn", "dnspython"])
    args = parser.parse_args(argv)

    names, expected = bench_names(args.names, args.hit_share)
    print(f"Python {platform.python_version()}, {os.cpu_count()} CPU cores; {args.names} names, {len(expected)} of them exist", flush=True)
    results = []
    for delay_ms in args.delay_ms:
        for in_flight in args.in_flight:
            for mode in args.modes:
                bench = bench_huginn if mode == "huginn" else bench_dnspython
                results.append(bench(names, expected, in_flight, delay=delay_ms / 1000, loss=args.loss))
                print(format_table(results[-1:]).splitlines()[-1], flush=True)
    print()
    print(format_table(results))


if __name__ == "__main__":
    main()

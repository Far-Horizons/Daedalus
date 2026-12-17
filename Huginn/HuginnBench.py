# The benchmark tool: how fast Huginn can resolve, measured against a stub DNS server on this machine.
# Not part of a run; for development: `python -m Huginn.HuginnBench --help`.
#
# Nothing here leaves the machine: the stub listens on 127.0.0.1, every resolver in a benchmark is pointed at it,
# and point_at_stub() refuses port 53, where a forwarder to the internet may listen.
#
# The stub answers like a zone where (almost) nothing exists, which is what a real scan looks like. By the first label:
#   - "hit-...": an A record (192.0.2.1), no AAAA;
#   - "fail-...": SERVFAIL;
#   - "refused-...": REFUSED, with the reason "Blocked" (an Extended DNS Error, code 15);
#   - "noauth-...": SERVFAIL, with the reason "No Reachable Authority" (code 22);
#   - "dangle-...": a CNAME to gone.test, which doesn't exist (NXDOMAIN with the chain: a dangling CNAME);
#   - anything directly under a parent named "dwild" (x.dwild.bench.example.com): the same, like a dangling wildcard;
#   - "big-...": over UDP an empty answer with TC (truncated) set, over TCP the A record, like an answer too big for UDP;
#   - "forge-...": first a forged answer (the right ID, another question), then the real NXDOMAIN 50 ms later;
#   - "one.one.one.one": 1.1.1.1 and 1.0.0.1, so the resolver pool's canary checks pass;
#   - everything else: NXDOMAIN.
# It can also drop a share of the UDP queries (loss), answer at most rate_limit of them per second and drop the rest (like
# a resolver that limits how fast one client may ask), and wait before answering (delay), to imitate a real network,
# and behave like a bad public resolver: "hijack" answers 198.51.100.7 for names that don't exist (NXDOMAIN hijacking),
# "wrong_known" gives one.one.one.one a wrong address, and "liar" passes both canaries but lies about some names: an
# address for "lie-..." names (which don't exist) and NXDOMAIN for "hit-..." names (which do). "not_recursive" acts like a
# server that only answers for its own zones: RA off, and an empty NOERROR (a referral) for everything. "refuse_target"
# passes both canaries (one.one.one.one, and a made-up name right under example.com) but refuses everything else with the
# reason "Blocked", like a resolver that filters the target's domain. "strip_chains" answers a dangling CNAME with a plain
# NXDOMAIN, dropping the chain (so the name looks like it doesn't exist), and everything else honestly. "compact" answers
# like a resolver in front of Cloudflare's nameservers (compact denial of existence, RFC 9824): a name that doesn't exist
# gets NOERROR, and only when the query asks for DNSSEC records (DO) an NSEC for that name listing NXNAME; "txt-..." exists
# without an address (its NSEC lists TXT); "dangle-..." is a CNAME to gone.compact.test, denied the same way.
# It listens on UDP and TCP, on the same port number.
from dataclasses import dataclass
from Huginn.HuginnConfig import HuginnConfig
from Huginn.HuginnEngine import HuginnEngine
from Huginn.HuginnResolver import HuginnResolver
import argparse
import asyncio
import multiprocessing
import os
import platform
import random
import resource
import socket
import struct
import time
import dns.asyncresolver, dns.exception, dns.flags, dns.message, dns.name, dns.rdatatype, dns.resolver, dns.rrset

HIT_PREFIX = "hit-"         # the wildcard probes use only letters and digits, so a probe never looks like any of these
HIT_IP = bytes([192, 0, 2, 1])
DANGLING_TARGET = "gone.test"
BENCH_PARENT = "bench.example.com"      # every benchmark name is directly under this; example.com is reserved for examples

TYPE_A = 1
TYPE_CNAME = 5
FLAGS_ANSWER = 0x8180       # QR (this is a response), RD (copied from the query), RA; rcode 0 (NOERROR)
FLAG_TC = 0x0200
FLAG_RA = 0x0080
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
RCODE_REFUSED = 5
EDE_BLOCKED = 15
EDE_NO_REACHABLE_AUTHORITY = 22
FORGE_GAP = 0.05            # how long after the forged answer the real one follows
KNOWN_NAME_IPS = [bytes([1, 1, 1, 1]), bytes([1, 0, 0, 1])]     # one.one.one.one
HIJACK_IP = bytes([198, 51, 100, 7])
WRONG_KNOWN_IP = bytes([203, 0, 113, 9])
LIAR_IP = bytes([198, 51, 100, 66])


# --- the stub server ---

def _name_bytes(name: str) -> bytes:
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"


def _split_query(query: bytes) -> tuple[int, int, bytes, bytes, int] | None:
    # (ID, flags, first label, the question as bytes, the type asked), or None for junk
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
    query_type = struct.unpack("!H", query[position + 1:position + 3])[0]
    return query_id, flags, labels[0], query[12:question_end], query_type


def _second_label(question: bytes) -> bytes:
    # the label after the first one (b"" if there is none): the question starts with the name's length-prefixed labels
    first_length = question[0]
    position = 1 + first_length
    return question[position + 1:position + 1 + question[position]]


def build_response(query: bytes, over_tcp: bool = False, behaviour: str = "honest") -> bytes | None:
    # the answer to one query, built by hand: header + the question copied back (+ records). None for junk
    split = _split_query(query)
    if split is None:
        return None
    query_id, flags, first_label, question, query_type = split
    response_flags = FLAGS_ANSWER | (flags & 0x0100)

    def header(rcode=0, answers=0, extra_flags=0, additional=0):
        return struct.pack("!HHHHHH", query_id, response_flags | extra_flags | rcode, 1, answers, 0, additional)

    def error_with_reason(rcode, ede_code):
        # an OPT record (EDNS) holding one option: an Extended DNS Error (option 15) with its info code and no text
        option = struct.pack("!HHH", 15, 2, ede_code)
        opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, len(option)) + option
        return header(rcode=rcode, additional=1) + question + opt

    if behaviour == "not_recursive":
        return struct.pack("!HHHHHH", query_id, (response_flags & ~FLAG_RA), 1, 0, 0, 0) + question

    def a_record(ip=HIT_IP):
        # 0xC00C: a pointer to the name at byte 12 (in the question), so the name isn't written twice
        return b"\xc0\x0c" + struct.pack("!HHIH", TYPE_A, 1, 60, len(ip)) + ip

    if question[:-4] == _name_bytes("one.one.one.one"):
        if query_type != TYPE_A:
            return header() + question
        ips = [WRONG_KNOWN_IP] if behaviour == "wrong_known" else KNOWN_NAME_IPS
        return header(answers=len(ips)) + question + b"".join(a_record(ip) for ip in ips)

    if behaviour == "refuse_target" and question[:-4] != bytes([len(first_label)]) + first_label + _name_bytes("example.com"):
        return error_with_reason(RCODE_REFUSED, EDE_BLOCKED)
    if behaviour == "liar" and first_label.startswith(b"lie-"):
        return header(answers=1) + question + a_record(LIAR_IP) if query_type == TYPE_A else header() + question
    if behaviour == "liar" and first_label.startswith(HIT_PREFIX.encode()):
        return header(rcode=RCODE_NXDOMAIN) + question
    if first_label.startswith(HIT_PREFIX.encode()):
        if query_type == TYPE_A:
            return header(answers=1) + question + a_record()
        return header() + question      # exists, but no such record
    if first_label.startswith(b"fail-"):
        return header(rcode=RCODE_SERVFAIL) + question
    if first_label.startswith(b"refused-"):
        return error_with_reason(RCODE_REFUSED, EDE_BLOCKED)
    if first_label.startswith(b"noauth-"):
        return error_with_reason(RCODE_SERVFAIL, EDE_NO_REACHABLE_AUTHORITY)
    if first_label.startswith(b"dangle-") or _second_label(question) == b"dwild":
        if behaviour == "strip_chains":
            return header(rcode=RCODE_NXDOMAIN) + question     # the chain left out: "doesn't exist"
        target = _name_bytes(DANGLING_TARGET)
        cname = b"\xc0\x0c" + struct.pack("!HHIH", TYPE_CNAME, 1, 60, len(target)) + target
        return header(rcode=RCODE_NXDOMAIN, answers=1) + question + cname
    if first_label.startswith(b"big-"):
        if not over_tcp:
            return header(extra_flags=FLAG_TC) + question       # "doesn't fit, ask again over TCP"
        return header(answers=1) + question + a_record()
    if behaviour == "hijack":
        # what an NXDOMAIN-hijacking resolver does: an address (often an ad or search page) instead of "doesn't exist"
        return header(answers=1) + question + a_record(HIJACK_IP) if query_type == TYPE_A else header() + question
    return header(rcode=RCODE_NXDOMAIN) + question


def build_compact_response(query: bytes) -> bytes | None:
    # built with dnspython: this behaviour is for tests, not for speed
    try:
        message = dns.message.from_wire(query)
    except dns.exception.DNSException:
        return None
    question = message.question[0]
    name, rtype = question.name, question.rdtype
    response = dns.message.make_response(message, recursion_available=True)
    wants_proof = bool(message.ednsflags & dns.flags.DO)
    first = name.labels[0]

    def nsec(owner, *types):
        if wants_proof:
            response.authority.append(dns.rrset.from_text(owner, 60, "IN", "NSEC", f"\\000.{owner.to_text()} {' '.join(types)}"))

    if name.to_text() == "one.one.one.one.":
        if rtype == dns.rdatatype.A:
            response.answer.append(dns.rrset.from_text(name, 60, "IN", "A", "1.1.1.1", "1.0.0.1"))
    elif first.startswith(HIT_PREFIX.encode()):
        if rtype == dns.rdatatype.A:
            response.answer.append(dns.rrset.from_text(name, 60, "IN", "A", "192.0.2.1"))
        else:
            nsec(name, "A", "RRSIG", "NSEC")                    # exists, just not with this type
    elif first.startswith(b"txt-"):
        nsec(name, "TXT", "RRSIG", "NSEC")                      # exists without an address
    elif first.startswith(b"dangle-"):
        target = dns.name.from_text("gone.compact.test")
        response.answer.append(dns.rrset.from_text(name, 60, "IN", "CNAME", target.to_text()))
        nsec(target, "RRSIG", "NSEC", "NXNAME")                 # the end of the chain doesn't exist
    else:
        nsec(name, "RRSIG", "NSEC", "NXNAME")                   # doesn't exist, said the compact way
    return response.to_wire()


def build_forgery(query: bytes) -> bytes | None:
    # for a "forge-" name: a response with the query's ID but a different question, as an attacker guessing the ID would send.
    # It claims other.example.com has an IP: an engine that only checked the ID would accept it
    split = _split_query(query)
    if split is None or not split[2].startswith(b"forge-"):
        return None
    query_id, flags, _, question, query_type = split
    other = _name_bytes("other.example.com") + question[-4:]
    answer = b"\xc0\x0c" + struct.pack("!HHIH", TYPE_A, 1, 60, len(HIT_IP)) + HIT_IP
    return struct.pack("!HHHHHH", query_id, FLAGS_ANSWER | (flags & 0x0100), 1, 1, 0, 0) + other + answer


class _StubProtocol(asyncio.DatagramProtocol):
    def __init__(self, loss: float, delay: float, seed: int, behaviour: str = "honest", rate_limit: float | None = None):
        self.behaviour = behaviour
        self.loss = loss
        self.rate_limit = rate_limit
        self.window_start, self.in_window = 0.0, 0      # the current one-second window and how many queries came in it
        self.delay = delay
        self.random = random.Random(seed)
        self.counts = {"received": 0, "answered": 0, "dropped": 0, "tcp": 0}
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.counts["received"] += 1
        response = build_compact_response(data) if self.behaviour == "compact" else build_response(data, behaviour=self.behaviour)
        if response is None or self.random.random() < self.loss or self._over_the_limit():
            self.counts["dropped"] += 1
            return
        self.counts["answered"] += 1
        forgery = build_forgery(data)
        delay = self.delay
        if forgery is not None:
            self.transport.sendto(forgery, addr)
            delay += FORGE_GAP
        if delay > 0:
            asyncio.get_running_loop().call_later(delay, self.transport.sendto, response, addr)
        else:
            self.transport.sendto(response, addr)

    def _over_the_limit(self) -> bool:
        # with a rate_limit: more queries than that in the current one-second window are dropped
        if self.rate_limit is None:
            return False
        now = time.monotonic()
        if now - self.window_start >= 1.0:
            self.window_start, self.in_window = now, 0
        self.in_window += 1
        return self.in_window > self.rate_limit

    async def handle_tcp(self, reader, writer):
        # over TCP every message is preceded by its length in 2 bytes
        try:
            length = struct.unpack("!H", await reader.readexactly(2))[0]
            query = await reader.readexactly(length)
            self.counts["tcp"] += 1
            response = build_compact_response(query) if self.behaviour == "compact" else build_response(query, over_tcp=True, behaviour=self.behaviour)
            if response is not None:
                writer.write(struct.pack("!H", len(response)) + response)
                await writer.drain()
        except asyncio.IncompleteReadError:
            pass
        finally:
            writer.close()


def _serve(ready, stop, counts_out, loss: float, delay: float, seed: int, host: str, wanted_port: int, behaviour: str,
           rate_limit: float | None = None) -> None:
    # runs in its own process, so the stub never competes with the code being measured for the same CPU core
    async def main():
        loop = asyncio.get_running_loop()
        # a free port for UDP (or the one asked for), then TCP on the same port number (UDP and TCP ports are separate)
        for _ in range(20):
            transport, protocol = await loop.create_datagram_endpoint(lambda: _StubProtocol(loss, delay, seed, behaviour, rate_limit), local_addr=(host, wanted_port))
            port = transport.get_extra_info("sockname")[1]
            try:
                tcp_server = await asyncio.start_server(protocol.handle_tcp, host, port)
                break
            except OSError:
                transport.close()
        # a bigger receive buffer (8 MB), so a burst of queries isn't dropped by the operating system before the stub reads it
        transport.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
        ready.put(port)
        while not stop.is_set():
            await asyncio.sleep(0.05)
        await asyncio.sleep(delay + FORGE_GAP)      # let delayed answers go out
        counts_out.put(protocol.counts)
        transport.close()
        tcp_server.close()
    asyncio.run(main())


class StubServer:
    """A DNS server on 127.0.0.1 in its own process. Use it with `with StubServer() as stub:`; stub.port is where it listens,
    and after the with-block stub.counts says how many UDP queries it received, answered and dropped, and how many came over TCP."""

    def __init__(self, loss: float = 0.0, delay: float = 0.0, seed: int = 0, host: str = "127.0.0.1", port: int = 0,
                 behaviour: str = "honest", rate_limit: float | None = None):
        # host: any 127.x.x.x address (all of them are this machine); port 0 means a free one, chosen by the system.
        # behaviour: "honest", or a bad public resolver: "hijack" or "wrong_known" (see the top of this file)
        self.loss, self.delay, self.seed, self.behaviour = loss, delay, seed, behaviour
        self.rate_limit = rate_limit    # answer at most this many UDP queries per second, drop the rest (None: no limit)
        self.host, self.port = host, port
        self.counts = None

    def __enter__(self) -> "StubServer":
        context = multiprocessing.get_context("spawn")     # a fresh Python process, no state copied from this one
        self._ready, self._counts, self._stop = context.Queue(), context.Queue(), context.Event()
        self._process = context.Process(target=_serve, args=(self._ready, self._stop, self._counts, self.loss, self.delay, self.seed, self.host, self.port, self.behaviour,
                                                                    self.rate_limit), daemon=True)
        self._process.start()
        self.port = self._ready.get(timeout=30)
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        self.counts = self._counts.get(timeout=30)
        self._process.join(timeout=30)
        # close the queues here, instead of leaving them to the garbage collector (which made multiprocessing warn now and then)
        for queue in (self._ready, self._counts):
            queue.close()
            queue.join_thread()


# --- pointing resolvers at the stub ---

def point_at_stub(resolver: HuginnResolver, port: int) -> None:
    # gives the resolver an engine that only knows the stub, with the timeout from the resolver's config
    # the same rule as the test guard (conftest.py): this machine only, and not port 53, where a forwarder to the internet may listen
    if port == 53:
        raise RuntimeError("a benchmark resolver must only ask the stub on 127.0.0.1, on a port other than 53")
    resolver.engine = HuginnEngine(["127.0.0.1"], timeout=resolver.config.resolver_timeout, port=port)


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
                 retry_cooldown: float | None = None, **settings) -> BenchResult:
    # the whole resolver as a run uses it: probes, queue, workers, retries. The rate is set out of the way, so this
    # measures how fast the code can go; in a real run resolver_rate is the limit. settings are more HuginnConfig
    # settings, e.g. resolver_timeout=0.1
    settings = {"resolver_rate": 10_000_000, **settings}
    config = HuginnConfig(scope=["example.com"], silent=True, resolved_path=None, resolver_workers=workers, **settings)
    with StubServer(loss=loss, delay=delay) as stub:
        resolver = HuginnResolver(config)
        if retry_cooldown is not None:
            resolver.retry_cooldown = retry_cooldown    # the wait before a retry; None keeps the real one (RETRY_COOLDOWN)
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
        resolver.timeout = resolver.lifetime = timeout     # one try per lookup, like the engine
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

def peak_memory_mb() -> float:
    # the most memory this process has used so far (its peak resident size); Linux reports it in KB. Python can't reset it,
    # so it covers everything since the start, not one benchmark row
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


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
    print(f"peak memory of this benchmark: {peak_memory_mb():,.0f} MB (the whole process, every row; run one --names size at a "
          f"time for a clear number)")


if __name__ == "__main__":
    main()

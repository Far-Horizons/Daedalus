# The engine: sends DNS queries over Huginn's own sockets and matches the answers that come back.
# It replaces dnspython's resolver, which opened a new socket and built Python objects for every query.
#
# How a query goes:
#   1. pick the server (attempt 0: the first, a retry: the next), a socket, and a random ID that's free for that pair
#   2. note it in the table of queries in flight: (socket, server, ID) -> the question we asked and a future to wake us up
#   3. send the packet (HuginnWire builds it) and wait up to `timeout` for the future
#   4. every packet that arrives is checked: from a server we asked, a response, an ID in the table, and the very question
#      we asked echoed back. Anything else is ignored, so a stray or forged packet can't answer for someone else
#   5. a plain NXDOMAIN is recognised from the header alone; an answer with records is parsed; a truncated one is asked
#      again over TCP at the same server
# Sockets are opened on the first query of a run and closed by close(); a run (asyncio.run) gets fresh ones.
from dataclasses import dataclass
from enum import Enum
from Huginn.HuginnWire import encode_question, encode_query, read_header, matches_question, is_plain_nxdomain, parse, compact_denial, extended_error
from Huginn.HuginnWire import RCODE_NOERROR, RCODE_NXDOMAIN
import asyncio
import random
import socket
import struct
import dns.exception
import dns.message
import dns.resolver

SOCKETS_PER_FAMILY = 4      # several source ports: more IDs available per server, and harder to guess where an answer must go
DNS_PORT = 53


class Outcome(Enum):
    NOERROR = "noerror"     # the name exists; message holds what was answered (records, or none of the asked type)
    NXDOMAIN = "nxdomain"   # the name doesn't exist; message holds a CNAME chain if there was one (a dangling CNAME)
    FAILED = "failed"       # the server answered with an error (SERVFAIL, REFUSED, ...), or couldn't be reached
    TIMEOUT = "timeout"     # no answer within the timeout


@dataclass
class EngineResult:
    outcome: Outcome
    message: dns.message.Message | None     # the parsed answer, only when it holds records; never for a plain NXDOMAIN
    server: str                              # which server was asked
    recursive: bool = True                   # the answer's RA flag: False means the server doesn't resolve for others
    rcode: int | None = None                 # the answer's response code (REFUSED, SERVFAIL, ...); None without an answer
    ede: int | None = None                   # an error answer's Extended DNS Error code (RFC 8914), if it gave one


@dataclass
class _InFlight:
    question: bytes         # what we asked, to check the answer echoes it
    future: asyncio.Future  # done when the matching answer arrives


class _Receiver(asyncio.DatagramProtocol):
    # one per socket: hands every packet that arrives to the engine, with the socket's number
    def __init__(self, engine: "HuginnEngine", socket_index: int):
        self.engine = engine
        self.socket_index = socket_index

    def datagram_received(self, data: bytes, addr) -> None:
        self.engine._answer_arrived(self.socket_index, data, addr)


def _server_key(host: str, port: int) -> tuple[str, int]:
    # how a server is recognised in the table: its address without an IPv6 zone (fe80::1%eth0 -> fe80::1), and its port
    return host.split("%", 1)[0], port


class HuginnEngine:
    def __init__(self, servers: list[str], timeout: float, port: int = DNS_PORT):
        if not servers:
            raise ValueError("the engine needs at least one DNS server")
        self.servers = list(servers)
        self.timeout = timeout
        self.port = port
        self._random = random.SystemRandom()    # query IDs from the operating system's randomness: not predictable
        self._addresses: dict[str, tuple] = {}  # server -> (address family, socket address), looked up once
        self._sockets: dict[int, list] = {}     # address family -> its transports
        self._loop = None
        self._open_lock = None      # one opening at a time (made per event loop, in _open)
        self._in_flight: dict[tuple, _InFlight] = {}
        self.pool = None        # a ResolverPool, when there's a resolver list: it chooses the server and hears how it did

    @classmethod
    def from_system(cls, timeout: float) -> "HuginnEngine":
        # the DNS servers this machine uses (/etc/resolv.conf), in their order; dnspython only reads the file here
        return cls(dns.resolver.Resolver().nameservers, timeout)

    # --- asking ---

    async def query(self, name: str, rtype: int, attempt: int = 0, server: str | None = None) -> EngineResult:
        # server: ask this one (the pool's canaries do). Otherwise the pool chooses, or without a pool the servers take
        # turns by attempt: attempt 0 the first, a retry the next one
        if server is not None:
            return await self._ask(server, name, rtype)
        if self.pool is not None:
            server = await self.pool.pick()
            result = await self._ask(server, name, rtype)
            self.pool.record(result)
            return result
        return await self._ask(self.servers[attempt % len(self.servers)], name, rtype)

    async def _ask(self, server: str, name: str, rtype: int) -> EngineResult:
        question = encode_question(name, rtype)
        try:
            family, address = self._address_of(server)
            transports = await self._open(family)
        except OSError:
            return EngineResult(Outcome.FAILED, None, server)
        socket_index = self._random.randrange(len(transports))
        key_server = _server_key(address[0], address[1])
        query_id = self._free_id(family, socket_index, key_server)
        key = (family, socket_index, key_server, query_id)
        waiting = _InFlight(question=question, future=self._loop.create_future())
        self._in_flight[key] = waiting
        try:
            self._send_udp(transports[socket_index], encode_query(query_id, question), address)
            packet = await asyncio.wait_for(waiting.future, self.timeout)
        except asyncio.TimeoutError:
            return EngineResult(Outcome.TIMEOUT, None, server)
        except OSError:
            return EngineResult(Outcome.FAILED, None, server)
        finally:
            self._in_flight.pop(key, None)
        if read_header(packet).truncated:
            # the answer didn't fit in one UDP packet: ask the same server again over TCP, which has no such limit
            try:
                packet = await asyncio.wait_for(self._tcp_exchange(encode_query(query_id, question), address), self.timeout)
            except asyncio.TimeoutError:
                return EngineResult(Outcome.TIMEOUT, None, server)
            except (OSError, asyncio.IncompleteReadError):
                # refused or cut off: the server answered, just not with DNS. A failure, so a resolver at fault is
                # dropped at once instead of after two timeouts in a row
                return EngineResult(Outcome.FAILED, None, server)
            if not matches_question(packet, question) or read_header(packet).query_id != query_id:
                return EngineResult(Outcome.FAILED, None, server)
        return self._classify(packet, server, name, rtype)

    def _classify(self, packet: bytes, server: str, name: str = "", rtype: int = 0) -> EngineResult:
        # name and rtype: what was asked, to recognise compact denial (an NXDOMAIN that comes as NOERROR)
        header = read_header(packet)
        recursive, rcode = header.recursion_available, header.rcode
        if is_plain_nxdomain(header):
            return EngineResult(Outcome.NXDOMAIN, None, server, recursive, rcode)  # the common case: nothing to parse
        if rcode not in (RCODE_NOERROR, RCODE_NXDOMAIN):
            # SERVFAIL, REFUSED, ...: says nothing about the name. The reason the resolver gave, if any, is kept for the summary
            return EngineResult(Outcome.FAILED, None, server, recursive, rcode, extended_error(packet))
        try:
            message = parse(packet)
        except dns.exception.DNSException:
            return EngineResult(Outcome.FAILED, None, server, recursive, rcode)   # a malformed answer is as good as none
        if rcode == RCODE_NOERROR and name and compact_denial(message, name, rtype):
            # "doesn't exist", said the compact way: an NXDOMAIN like any other. With a CNAME chain in front the chain is
            # kept (a dangling CNAME); without one there's nothing to keep, like a plain NXDOMAIN
            return EngineResult(Outcome.NXDOMAIN, message if message.answer else None, server, recursive, rcode)
        outcome = Outcome.NOERROR if rcode == RCODE_NOERROR else Outcome.NXDOMAIN
        return EngineResult(outcome, message, server, recursive, rcode)

    def _free_id(self, family: int, socket_index: int, key_server: tuple) -> int:
        # a random 16-bit ID that isn't in flight for this socket and server yet (65,536 IDs per socket and server)
        while True:
            query_id = self._random.getrandbits(16)
            if (family, socket_index, key_server, query_id) not in self._in_flight:
                return query_id

    # --- receiving ---

    def _answer_arrived(self, socket_index: int, packet: bytes, addr) -> None:
        header = read_header(packet)
        if header is None or not header.is_response:
            return
        family = socket.AF_INET6 if len(addr) == 4 else socket.AF_INET
        waiting = self._in_flight.get((family, socket_index, _server_key(addr[0], addr[1]), header.query_id))
        # a packet from a server we didn't ask, with an ID nobody waits for, or echoing another question: ignored
        if waiting is None or waiting.future.done() or not matches_question(packet, waiting.question):
            return
        waiting.future.set_result(packet)

    # --- the network: every packet leaves through _send_udp or _tcp_exchange (the test guard watches these two) ---

    def _send_udp(self, transport, packet: bytes, address: tuple) -> None:
        transport.sendto(packet, address)

    async def _tcp_exchange(self, packet: bytes, address: tuple) -> bytes:
        # over TCP every DNS message is preceded by its length in 2 bytes
        reader, writer = await asyncio.open_connection(address[0], address[1])
        try:
            writer.write(struct.pack("!H", len(packet)) + packet)
            await writer.drain()
            length = struct.unpack("!H", await reader.readexactly(2))[0]
            return await reader.readexactly(length)
        finally:
            writer.close()

    def _address_of(self, server: str) -> tuple:
        if server not in self._addresses:
            # numeric addresses only (AI_NUMERICHOST): this never asks DNS to find a DNS server
            info = socket.getaddrinfo(server, self.port, type=socket.SOCK_DGRAM, flags=socket.AI_NUMERICHOST)[0]
            self._addresses[server] = (info[0], info[4])
        return self._addresses[server]

    async def _open(self, family: int) -> list:
        loop = asyncio.get_running_loop()
        if self._loop is not loop:          # a new run (asyncio.run) has a new event loop: the old sockets belong to the old one
            self._sockets = {}
            self._in_flight = {}
            self._loop = loop
            self._open_lock = asyncio.Lock()
        if family in self._sockets:
            return self._sockets[family]
        # creating a socket awaits, so without the lock, lookups arriving together (the canary checks start hundreds at
        # once) would each see no sockets yet and each open their own set, of which only the last is kept and closed
        async with self._open_lock:
            if family not in self._sockets:
                local = ("0.0.0.0", 0) if family == socket.AF_INET else ("::", 0)
                transports = []
                for index in range(SOCKETS_PER_FAMILY):
                    transport, _ = await loop.create_datagram_endpoint(lambda index=index: _Receiver(self, index), local_addr=local, family=family)
                    # a bigger receive buffer (4 MB): many answers can arrive at once
                    transport.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
                    transports.append(transport)
                self._sockets[family] = transports
        return self._sockets[family]

    async def close(self) -> None:
        for transports in self._sockets.values():
            for transport in transports:
                transport.close()
        self._sockets = {}
        self._in_flight = {}
        self._loop = None

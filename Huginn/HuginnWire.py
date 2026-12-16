# The DNS wire format: building queries and reading answers as bytes. No sockets here; sending is HuginnEngine's job.
#
# A DNS message:
#   header (12 bytes) | question | answer records | authority records | additional records
# The header, six 16-bit numbers:
#   ID | flags | QDCOUNT (questions) | ANCOUNT (answers) | NSCOUNT (authority) | ARCOUNT (additional)
# The flags, bit by bit from the left:
#   QR (0 = query, 1 = response) | opcode (4 bits, 0 = a normal query) | AA | TC (truncated) | RD (recursion desired)
#   | RA (recursion available) | Z (3 bits) | RCODE (4 bits: 0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN, ...)
# The question: the name as length-prefixed labels ending in a 0 byte (api.example.com -> 3api7example3com0),
#   then the record type (2 bytes) and class (2 bytes, 1 = IN, the internet).
from dataclasses import dataclass
import struct
import dns.edns
import dns.exception
import dns.message
import dns.name
import dns.rdatatype

HEADER = struct.Struct("!HHHHHH")   # six unsigned 16-bit numbers, big-endian ("network order")
HEADER_SIZE = HEADER.size           # 12

FLAG_QR = 0x8000
FLAG_TC = 0x0200
FLAG_RD = 0x0100
FLAG_RA = 0x0080            # "recursion available": the server looks names up for others (a resolver, not only a zone's server)
OPCODE_MASK = 0x7800
RCODE_MASK = 0x000F

RCODE_NOERROR = 0
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
RCODE_REFUSED = 5

CLASS_IN = 1
TYPE_OPT = 41
TYPE_NXNAME = 128           # compact denial (RFC 9824): in an NSEC's type list, "this name doesn't exist"

# EDNS: an extra record (OPT) at the end of every query. It says answers may be up to EDNS_PAYLOAD bytes over UDP (instead
# of 512), and its DO bit ("DNSSEC OK") asks for DNSSEC records, which is the only way to see compact denial (see below).
# 1,232 bytes is the DNS Flag Day 2020 value: big enough for those proofs, small enough to avoid fragmented UDP
EDNS_PAYLOAD = 1232
EDNS_DO = 0x8000
OPT_RECORD = b"\x00" + struct.pack("!HHIH", TYPE_OPT, EDNS_PAYLOAD, EDNS_DO, 0)   # root name, type, payload, flags (DO), no data
MAX_LABEL_LENGTH = 63       # a length byte above 63 would mean something else (a compression pointer starts with 0b11)
MAX_NAME_LENGTH = 255       # the whole name on the wire, length bytes and the final 0 included


def encode_question(name: str, rtype: int) -> bytes:
    # the question section for name and record type: what a query asks, and what its answer has to echo back
    labels = name.rstrip(".").split(".")
    encoded = bytearray()
    for label in labels:
        raw = label.encode("ascii")     # names reach Huginn in ASCII (punycode for international names); anything else raises
        if not 1 <= len(raw) <= MAX_LABEL_LENGTH:
            raise ValueError(f"label {label!r} in {name!r} must be 1 to {MAX_LABEL_LENGTH} characters long")
        encoded.append(len(raw))
        encoded += raw
    encoded.append(0)
    if len(encoded) > MAX_NAME_LENGTH:
        raise ValueError(f"{name!r} is longer than a DNS name can be ({MAX_NAME_LENGTH} bytes on the wire)")
    if not 0 <= rtype <= 0xFFFF:
        raise ValueError(f"record type {rtype} doesn't fit in 16 bits")
    return bytes(encoded) + struct.pack("!HH", rtype, CLASS_IN)


def encode_query(query_id: int, question: bytes) -> bytes:
    # a complete query: a header asking for recursion (RD), one question, and the EDNS record with DO set (one "additional"
    # record). The same bytes as dnspython's make_query(name, type, want_dnssec=True)
    if not 0 <= query_id <= 0xFFFF:
        raise ValueError(f"query ID {query_id} doesn't fit in 16 bits")
    return HEADER.pack(query_id, FLAG_RD, 1, 0, 0, 1) + question + OPT_RECORD


@dataclass(frozen=True)
class Header:
    query_id: int
    is_response: bool
    opcode: int
    truncated: bool         # TC: the answer didn't fit in the UDP packet; asking again over TCP gives the whole answer
    recursion_available: bool   # RA: off means a server that only answers for its own zones, not a resolver
    rcode: int
    question_count: int
    answer_count: int
    authority_count: int
    additional_count: int


def read_header(packet: bytes) -> Header | None:
    # the first 12 bytes, without parsing the rest: enough to match an answer to its query and to see NXDOMAIN. None if too short
    if len(packet) < HEADER_SIZE:
        return None
    query_id, flags, questions, answers, authority, additional = HEADER.unpack_from(packet)
    return Header(query_id=query_id, is_response=bool(flags & FLAG_QR), opcode=(flags & OPCODE_MASK) >> 11,
                  truncated=bool(flags & FLAG_TC), recursion_available=bool(flags & FLAG_RA), rcode=flags & RCODE_MASK, question_count=questions,
                  answer_count=answers, authority_count=authority, additional_count=additional)


def matches_question(packet: bytes, question: bytes) -> bool:
    # does this answer echo exactly the question we asked? Together with the ID, this is how an answer is matched to its
    # query, and it makes a forged answer harder: a guessed ID alone isn't enough. The name is compared without regard
    # to case, because some resolvers mix the case of the name (0x20 encoding) or echo it as they stored it
    header = read_header(packet)
    if header is None or header.question_count != 1:
        return False
    echoed = packet[HEADER_SIZE:HEADER_SIZE + len(question)]
    if len(echoed) != len(question):
        return False
    name_end = len(question) - 4        # the last 4 bytes are type and class, compared exactly
    # .lower() only changes the bytes A-Z (65-90); length bytes are at most 63, so they're never changed
    return echoed[:name_end].lower() == question[:name_end].lower() and echoed[name_end:] == question[name_end:]


def is_plain_nxdomain(header: Header) -> bool:
    # the common case in a scan: the name doesn't exist and there's nothing else in the answer, so no parsing is needed.
    # NXDOMAIN *with* answer records is a CNAME chain into a name that doesn't exist (a dangling CNAME): that one is parsed
    return header.rcode == RCODE_NXDOMAIN and header.answer_count == 0


def _nsec_types(rdata) -> set[int]:
    # the record types an NSEC lists: windows of 256 types, each a bitmap where bit n of byte b means type window*256 + b*8 + n
    types = set()
    for window, bitmap in rdata.windows:
        for index, byte in enumerate(bitmap):
            for bit in range(8):
                if byte & (0x80 >> bit):
                    types.add(window * 256 + index * 8 + bit)
    return types


def compact_denial(message: dns.message.Message, name: str, rtype: int) -> bool:
    # Compact denial of existence (RFC 9824), used by Cloudflare's nameservers and others: for a name that doesn't exist the
    # zone answers NOERROR (not NXDOMAIN) with an NSEC record for that name whose type list has NXNAME. Resolvers pass that
    # on as "NOERROR without records", so without this check a non-existent name looks like one that exists without an
    # address. True when the answer has no record of the asked type and there's such an NSEC for the name, or for the end
    # of its CNAME chain (then the chain points at nothing: a dangling CNAME)
    target = dns.name.from_text(name)
    aliases = {rrset.name: rrset[0].target for rrset in message.answer if rrset.rdtype == dns.rdatatype.CNAME and len(rrset)}
    seen = {target}
    while target in aliases and aliases[target] not in seen:
        target = aliases[target]
        seen.add(target)
    if any(rrset.name == target and rrset.rdtype == rtype for rrset in message.answer):
        return False
    return any(rrset.rdtype == dns.rdatatype.NSEC and rrset.name == target and TYPE_NXNAME in _nsec_types(rdata)
               for rrset in message.authority for rdata in rrset)


def extended_error(packet: bytes) -> int | None:
    # the Extended DNS Error code (RFC 8914) an answer carries: a reason a resolver may attach to an error, e.g. 15 Blocked
    # or 22 No Reachable Authority. None without one, or if the answer can't be read. Needs a full parse, so the engine
    # only reads it for error answers
    try:
        message = parse(packet)
    except dns.exception.DNSException:
        return None
    for option in message.options:
        if option.otype == dns.edns.OptionType.EDE:
            return int(option.code)
    return None


def extended_error_name(code: int) -> str:
    # for the summaries: 15 -> "blocked", 22 -> "no reachable authority"; a code dnspython doesn't know -> "code 99"
    name = dns.edns.EDECode(code).name      # dnspython names a code it doesn't know by its number
    return f"code {code}" if name.isdigit() else name.lower().replace("_", " ")


def parse(packet: bytes) -> dns.message.Message:
    # the whole answer, for the rare ones that hold records. Names in answers are often compressed (a pointer back to
    # an earlier copy of the name), which is why this is left to dnspython. Raises a dns.exception.DNSException if malformed
    return dns.message.from_wire(packet)

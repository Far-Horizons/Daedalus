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
import dns.message

HEADER = struct.Struct("!HHHHHH")   # six unsigned 16-bit numbers, big-endian ("network order")
HEADER_SIZE = HEADER.size           # 12

FLAG_QR = 0x8000
FLAG_TC = 0x0200
FLAG_RD = 0x0100
OPCODE_MASK = 0x7800
RCODE_MASK = 0x000F

RCODE_NOERROR = 0
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3

CLASS_IN = 1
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
    # a complete query: a header asking for recursion (RD), with one question. The same bytes dnspython's resolver sends
    if not 0 <= query_id <= 0xFFFF:
        raise ValueError(f"query ID {query_id} doesn't fit in 16 bits")
    return HEADER.pack(query_id, FLAG_RD, 1, 0, 0, 0) + question


@dataclass(frozen=True)
class Header:
    query_id: int
    is_response: bool
    opcode: int
    truncated: bool         # TC: the answer didn't fit in the UDP packet; asking again over TCP gives the whole answer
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
                  truncated=bool(flags & FLAG_TC), rcode=flags & RCODE_MASK, question_count=questions,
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


def parse(packet: bytes) -> dns.message.Message:
    # the whole answer, for the rare ones that hold records. Names in answers are often compressed (a pointer back to
    # an earlier copy of the name), which is why this is left to dnspython. Raises a dns.exception.DNSException if malformed
    return dns.message.from_wire(packet)

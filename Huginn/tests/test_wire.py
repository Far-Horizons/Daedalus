import random
import string
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest
from Huginn.HuginnWire import (encode_question, encode_query, read_header, matches_question, is_plain_nxdomain, parse,
                               Header, HEADER_SIZE, RCODE_NXDOMAIN, RCODE_NOERROR, RCODE_SERVFAIL, RCODE_REFUSED,
                               extended_error, extended_error_name)
import dns.edns

# Everything here is checked against dnspython, in both directions: dnspython reads what HuginnWire builds,
# and HuginnWire reads what dnspython builds. No sockets.

A, AAAA, MX, CNAME = dns.rdatatype.A, dns.rdatatype.AAAA, dns.rdatatype.MX, dns.rdatatype.CNAME


def dnspython_query(name, rtype, query_id):
    # with DNSSEC records requested (DO), which means EDNS (1,232 bytes, dnspython's default too)
    query = dns.message.make_query(name, rtype, want_dnssec=True)
    query.id = query_id
    return query.to_wire()


def query_bytes(name, rtype=A, query_id=4242):
    return encode_query(query_id, encode_question(name, rtype))


def response_to(name, rtype=A, query_id=4242, rcode=dns.rcode.NOERROR, records=(), truncated=False):
    # a response built by dnspython; records are (owner, type, value) tuples for the answer section
    query = dns.message.make_query(name, rtype)
    query.id = query_id
    response = dns.message.make_response(query)
    response.set_rcode(rcode)
    if truncated:
        response.flags |= dns.flags.TC
    for owner, record_type, value in records:
        rrset = dns.rrset.from_text(owner, 60, "IN", record_type, value)
        response.find_rrset(response.answer, rrset.name, rrset.rdclass, rrset.rdtype, create=True).update(rrset)
    return response.to_wire()


# --- encode: what HuginnWire builds, read by dnspython ---

@pytest.mark.parametrize("name, rtype", [("api.example.com", A), ("x.example.co.uk", AAAA), ("mail.example.com", MX), ("example.com", A)])
def test_a_query_is_byte_for_byte_what_dnspython_sends(name, rtype):
    # RD set, one question, and an EDNS record with DO set: dnspython's make_query(..., want_dnssec=True), byte for byte
    assert query_bytes(name, rtype, query_id=4242) == dnspython_query(name, rtype, 4242)


def test_dnspython_reads_the_query_back():
    message = dns.message.from_wire(query_bytes("api.example.com", AAAA, query_id=7))
    assert message.id == 7
    assert message.flags & dns.flags.RD and not message.flags & dns.flags.QR
    assert (message.edns, message.payload, bool(message.ednsflags & dns.flags.DO)) == (0, 1232, True)
    assert [question.to_text() for question in message.question] == ["api.example.com. IN AAAA"]


def test_random_names_survive_the_round_trip():
    rng = random.Random(1)
    chars = string.ascii_lowercase + string.digits + "-"
    for _ in range(300):
        labels = ["".join(rng.choice(chars) for _ in range(rng.randint(1, 63))) for _ in range(rng.randint(1, 3))]
        name = ".".join(labels) + ".com"
        query_id = rng.randint(0, 0xFFFF)
        assert query_bytes(name, A, query_id) == dnspython_query(name, A, query_id)


def test_a_trailing_dot_makes_no_difference():
    assert encode_question("api.example.com.", A) == encode_question("api.example.com", A)


def test_the_longest_possible_name_is_accepted():
    # 4 labels of 63 characters, minus enough to land on exactly 255 bytes on the wire: 1 + 63 per label, the final 0
    name = ".".join(["a" * 63] * 3 + ["a" * 61])
    assert len(encode_question(name, A)) == 255 + 4
    assert encode_question(name, A)[:-4] == dns.name.from_text(name).to_wire()


@pytest.mark.parametrize("name", ["a" * 64 + ".example.com", "api..example.com", "", ".", ".".join(["a" * 63] * 4)])
def test_impossible_names_raise(name):
    with pytest.raises(ValueError):
        encode_question(name, A)


def test_non_ascii_names_raise():
    # international names reach Huginn as punycode (xn--...); a raw ü means something went wrong upstream
    with pytest.raises(ValueError):
        encode_question("müller.example.com", A)


@pytest.mark.parametrize("query_id", [-1, 0x10000])
def test_an_id_outside_16_bits_raises(query_id):
    with pytest.raises(ValueError, match="query ID"):
        encode_query(query_id, encode_question("api.example.com", A))


@pytest.mark.parametrize("rtype", [-1, 0x10000])
def test_a_record_type_outside_16_bits_raises(rtype):
    with pytest.raises(ValueError, match="record type"):
        encode_question("api.example.com", rtype)


# --- read_header: what dnspython builds, read by HuginnWire ---

def test_read_header_of_an_answer():
    packet = response_to("api.example.com", query_id=999, records=[("api.example.com.", "A", "192.0.2.1"), ("api.example.com.", "A", "192.0.2.2")])
    # one record set holding two records: the header counts records, so 2
    # dnspython's make_response leaves RA off unless asked
    assert read_header(packet) == Header(query_id=999, is_response=True, opcode=0, truncated=False, recursion_available=False,
                                         rcode=RCODE_NOERROR, question_count=1, answer_count=2, authority_count=0, additional_count=0)


def test_answer_count_counts_records():
    packet = response_to("api.example.com", records=[("api.example.com.", "A", "192.0.2.1"), ("api.example.com.", "A", "192.0.2.2")])
    assert read_header(packet).answer_count == len(dns.message.from_wire(packet).answer[0]) == 2


@pytest.mark.parametrize("rcode, value", [(dns.rcode.NOERROR, RCODE_NOERROR), (dns.rcode.SERVFAIL, RCODE_SERVFAIL), (dns.rcode.NXDOMAIN, RCODE_NXDOMAIN)])
def test_read_header_rcode(rcode, value):
    assert read_header(response_to("api.example.com", rcode=rcode)).rcode == value


def test_read_header_truncated_flag():
    assert read_header(response_to("api.example.com", truncated=True)).truncated is True
    assert read_header(response_to("api.example.com")).truncated is False


def test_a_query_is_not_a_response():
    header = read_header(query_bytes("api.example.com"))
    assert (header.is_response, header.opcode, header.question_count) == (False, dns.opcode.QUERY, 1)


@pytest.mark.parametrize("packet", [b"", b"\x00" * 11])
def test_read_header_of_a_short_packet_is_none(packet):
    assert read_header(packet) is None


# --- matches_question ---

def test_an_answer_matches_its_own_question():
    assert matches_question(response_to("api.example.com", AAAA), encode_question("api.example.com", AAAA))


def test_mixed_case_in_the_echo_still_matches():
    # some resolvers mix the case of names (0x20 encoding) or echo them as they stored them
    assert matches_question(response_to("Api.EXAMPLE.com", A), encode_question("api.example.com", A))


@pytest.mark.parametrize("name, rtype", [("www.example.com", A), ("api.example.com", AAAA), ("api.example.co", A), ("pi.example.com", A)])
def test_an_answer_to_another_question_does_not_match(name, rtype):
    assert not matches_question(response_to(name, rtype), encode_question("api.example.com", A))


def test_a_record_type_that_happens_to_be_a_capital_letter_is_compared_exactly():
    # type 65 (HTTPS) is the byte 0x41, an "A": lowering it would turn it into type 97. Only the name is case-insensitive
    question = encode_question("api.example.com", 65)
    assert matches_question(response_to("api.example.com", "HTTPS"), question)
    assert not matches_question(response_to("api.example.com", "HTTPS"), encode_question("api.example.com", 97))


def test_a_cut_off_answer_does_not_match():
    packet = response_to("api.example.com")
    assert not matches_question(packet[:HEADER_SIZE + 5], encode_question("api.example.com", A))


def test_an_answer_without_a_question_does_not_match():
    packet = bytearray(response_to("api.example.com"))
    packet[4:6] = b"\x00\x00"       # QDCOUNT 0
    assert not matches_question(bytes(packet), encode_question("api.example.com", A))


# --- is_plain_nxdomain: the fast path ---

def test_a_bare_nxdomain_is_plain():
    assert is_plain_nxdomain(read_header(response_to("nope.example.com", rcode=dns.rcode.NXDOMAIN)))


def test_nxdomain_with_a_cname_chain_is_not_plain():
    # a dangling CNAME: NXDOMAIN, but the answer holds the chain, so it has to be parsed
    packet = response_to("shop.example.com", rcode=dns.rcode.NXDOMAIN, records=[("shop.example.com.", "CNAME", "gone.provider.test.")])
    assert not is_plain_nxdomain(read_header(packet))


def test_an_answer_is_not_plain_nxdomain():
    assert not is_plain_nxdomain(read_header(response_to("api.example.com", records=[("api.example.com.", "A", "192.0.2.1")])))


# --- parse ---

def test_parse_gives_dnspythons_message_with_the_chain():
    records = [("www.example.com.", "CNAME", "edge.example.net."), ("edge.example.net.", "A", "192.0.2.7")]
    message = parse(response_to("www.example.com", records=records))
    assert [(rrset.name.to_text(), rrset.rdtype, [r.to_text() for r in rrset]) for rrset in message.answer] == \
        [("www.example.com.", CNAME, ["edge.example.net."]), ("edge.example.net.", A, ["192.0.2.7"])]


def test_parse_of_a_malformed_packet_raises_a_dns_exception():
    with pytest.raises(dns.exception.DNSException):
        parse(response_to("api.example.com")[:20])


def test_read_header_recursion_available():
    query = dns.message.make_query("api.example.com", "A")
    assert read_header(dns.message.make_response(query, recursion_available=True).to_wire()).recursion_available is True
    assert read_header(dns.message.make_response(query, recursion_available=False).to_wire()).recursion_available is False



# --- compact denial of existence (RFC 9824): NOERROR + an NSEC listing NXNAME means "doesn't exist" ---

from Huginn.HuginnWire import compact_denial


def compact_response(name, rtype="A", answer=(), nsec_owner=None, nsec_types="RRSIG NSEC NXNAME"):
    query = dns.message.make_query(name, rtype, want_dnssec=True)
    response = dns.message.make_response(query)
    for owner, record_type, value in answer:
        response.answer.append(dns.rrset.from_text(owner, 60, "IN", record_type, value))
    if nsec_owner:
        response.authority.append(dns.rrset.from_text(nsec_owner, 60, "IN", "NSEC", f"\\000.{nsec_owner} {nsec_types}"))
    return response


def test_an_nsec_listing_nxname_for_the_name_means_it_does_not_exist():
    assert compact_denial(compact_response("nope.example.com", nsec_owner="nope.example.com."), "nope.example.com", A)


def test_an_nsec_without_nxname_means_it_exists_without_that_type():
    response = compact_response("txt.example.com", nsec_owner="txt.example.com.", nsec_types="TXT RRSIG NSEC")
    assert not compact_denial(response, "txt.example.com", A)


def test_no_nsec_at_all_says_nothing():
    # what a resolver passes on when DNSSEC records weren't asked for: no proof either way
    assert not compact_denial(compact_response("nope.example.com"), "nope.example.com", A)


def test_an_nsec_for_another_name_says_nothing_about_this_one():
    assert not compact_denial(compact_response("nope.example.com", nsec_owner="other.example.com."), "nope.example.com", A)


def test_the_owner_is_compared_without_regard_to_case():
    assert compact_denial(compact_response("Nope.Example.com", nsec_owner="nope.example.com."), "nope.example.com", A)


def test_a_cname_chain_into_a_name_that_does_not_exist_is_denied_at_its_end():
    # shop -> gone.provider.test, and gone.provider.test doesn't exist: a dangling CNAME
    response = compact_response("shop.example.com", answer=[("shop.example.com.", "CNAME", "gone.provider.test.")], nsec_owner="gone.provider.test.")
    assert compact_denial(response, "shop.example.com", A)


def test_an_answer_with_the_asked_type_is_never_a_denial():
    response = compact_response("api.example.com", answer=[("api.example.com.", "A", "192.0.2.1")], nsec_owner="api.example.com.")
    assert not compact_denial(response, "api.example.com", A)


def test_a_high_type_number_in_another_window_is_read_too():
    # types above 255 live in their own window of the bitmap; NXNAME (128) is in window 0, a type like 65280 in window 255
    response = compact_response("nope.example.com", nsec_owner="nope.example.com.", nsec_types="RRSIG NSEC NXNAME TYPE65280")
    assert compact_denial(response, "nope.example.com", A)
    response = compact_response("nope.example.com", nsec_owner="nope.example.com.", nsec_types="RRSIG NSEC TYPE65280")
    assert not compact_denial(response, "nope.example.com", A)
    # type 384 sits in window 1 at the spot NXNAME (128) has in window 0: read without its window, it would look like NXNAME
    response = compact_response("nope.example.com", nsec_owner="nope.example.com.", nsec_types="RRSIG NSEC TYPE384")
    assert not compact_denial(response, "nope.example.com", A)


# --- Extended DNS Errors ---

def error_answer(rcode, *ede_codes, edns=True):
    query = dns.message.make_query("x.example.com", "A", want_dnssec=True)
    response = dns.message.make_response(query)
    response.set_rcode(rcode)
    if edns:
        response.use_edns(0, 0, 1232, options=[dns.edns.EDEOption(code, "") for code in ede_codes])
    else:
        response.use_edns(False)
    return response.to_wire()


def test_the_refused_code_is_dnspythons():
    assert RCODE_REFUSED == dns.rcode.REFUSED


def test_the_reason_an_error_answer_gives_is_read():
    assert extended_error(error_answer(dns.rcode.REFUSED, dns.edns.EDECode.BLOCKED)) == 15
    assert extended_error(error_answer(dns.rcode.SERVFAIL, dns.edns.EDECode.NO_REACHABLE_AUTHORITY)) == 22


def test_the_first_reason_counts_when_there_are_several():
    assert extended_error(error_answer(dns.rcode.SERVFAIL, dns.edns.EDECode.NETWORK_ERROR, dns.edns.EDECode.NO_REACHABLE_AUTHORITY)) == 23


@pytest.mark.parametrize("packet", [
    error_answer(dns.rcode.REFUSED),                    # EDNS, but no reason
    error_answer(dns.rcode.REFUSED, edns=False),        # no EDNS at all
    b"\x00\x01\x81",                                    # not a DNS message
])
def test_no_reason_is_none(packet):
    assert extended_error(packet) is None


@pytest.mark.parametrize("code, name", [(15, "blocked"), (22, "no reachable authority"), (6, "dnssec bogus"), (999, "code 999")])
def test_reasons_have_readable_names(code, name):
    assert extended_error_name(code) == name

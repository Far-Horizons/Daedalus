import asyncio
import dns.asyncresolver
import dns.resolver
import pytest
from Huginn.HuginnBench import StubServer

# The guard in conftest.py: no test may send a DNS query that could leave this machine. A query to a stub on 127.0.0.1,
# on a port other than 53, is allowed. These check the guard itself (refusals raise before anything is sent).

REFUSED = "a test tried to send a real DNS query"


def async_resolver(nameservers, port):
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = nameservers
    resolver.port = port
    return resolver


# The "servers off this machine" here are documentation addresses (192.0.2.0/24, 2001:db8::/32), reserved so that they
# reach no real server: even if the guard broke, these tests couldn't send a real query. Never use real public
# servers (8.8.8.8, ...) here; a broken guard would then really ask them.
@pytest.mark.parametrize("nameservers, port", [
    (["192.0.2.53"], 53),
    (["192.0.2.53"], 5300),                 # a server off this machine on another port is still off this machine
    (["2001:db8::53"], 5300),
    (["127.0.0.53"], 53),                   # systemd-resolved's forwarder: on this machine, but it asks the internet
    (["127.0.0.1"], 53),
    (["127.0.0.1", "192.0.2.53"], 5300),    # one server off the machine is enough to refuse
    (["https://dns.example/dns-query"], 5300),
])
def test_queries_that_could_leave_the_machine_are_refused(nameservers, port):
    with pytest.raises(AssertionError, match=REFUSED):
        asyncio.run(async_resolver(nameservers, port).resolve("guard-check.invalid", "A"))


def test_the_system_resolver_is_refused():
    # whatever /etc/resolv.conf says, its servers listen on port 53. The name is under .invalid, a top-level domain
    # reserved to never exist, so even with a broken guard the question would be about nothing real
    with pytest.raises(AssertionError, match=REFUSED):
        asyncio.run(dns.asyncresolver.Resolver().resolve("guard-check.invalid", "A"))
    with pytest.raises(AssertionError, match=REFUSED):
        dns.resolver.Resolver().resolve("guard-check.invalid", "A")


def test_a_stub_on_this_machine_is_allowed():
    # it really gets asked: the stub answers NXDOMAIN, which only a real round trip can produce
    with StubServer() as stub:
        with pytest.raises(dns.resolver.NXDOMAIN):
            asyncio.run(async_resolver(["127.0.0.1"], stub.port).resolve("nope.example.com", "A"))
    assert stub.counts["received"] == 1

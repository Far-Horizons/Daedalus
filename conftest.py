import ipaddress
import urllib.request
import dns.asyncresolver
import httpx
import dns.resolver
import pytest
from Huginn.HuginnEngine import HuginnEngine

# pytest loads this file before every test, in every module.


def is_local_stub(host: str, port: int) -> bool:
    # on this machine (127.x.x.x or ::1) AND not on port 53, where a forwarder to the internet may listen (see below)
    if port == 53:
        return False
    try:
        return ipaddress.ip_address(host.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def only_a_local_stub(resolver) -> bool:
    # every DNS server the resolver would ask is on this machine (127.x.x.x or ::1) AND not on port 53.
    # Loopback alone isn't enough: many machines run a forwarder on 127.0.0.53:53 (systemd-resolved, dnsmasq) that
    # passes queries on to the internet. A test stub listens on a random high port, a real DNS server on 53
    if resolver.port == 53:
        return False
    try:
        return all(ipaddress.ip_address(str(server)).is_loopback for server in resolver.nameservers)
    except ValueError:
        return False        # not an IP address (a DoH URL, for example): not on this machine as far as we know


@pytest.fixture(autouse=True)
def no_real_dns(monkeypatch):
    # runs before every test: a DNS query that could leave this machine fails loudly instead of sending traffic.
    # Queries to a stub server on 127.0.0.1, on a port other than 53 (Huginn/tests/test_bench.py), are allowed: they never leave the machine.
    # Most tests that resolve replace the engine (test_resolver.py) or HuginnResolver._lookup (test_proteus.py, test_huginn.py).
    real_async_resolve = dns.asyncresolver.Resolver.resolve
    real_resolve = dns.resolver.Resolver.resolve

    def refuse():
        raise AssertionError("a test tried to send a real DNS query")

    async def guarded_async_resolve(self, *args, **kwargs):
        if not only_a_local_stub(self):
            refuse()
        return await real_async_resolve(self, *args, **kwargs)

    def guarded_resolve(self, *args, **kwargs):
        if not only_a_local_stub(self):
            refuse()
        return real_resolve(self, *args, **kwargs)

    monkeypatch.setattr(dns.asyncresolver.Resolver, "resolve", guarded_async_resolve)
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", guarded_resolve)

    # Huginn's engine has its own sockets; every packet it sends goes through one of these two, so they're guarded too
    real_send_udp = HuginnEngine._send_udp
    real_tcp_exchange = HuginnEngine._tcp_exchange

    def guarded_send_udp(self, transport, packet, address):
        if not is_local_stub(address[0], address[1]):
            refuse()
        return real_send_udp(self, transport, packet, address)

    async def guarded_tcp_exchange(self, packet, address):
        if not is_local_stub(address[0], address[1]):
            refuse()
        return await real_tcp_exchange(self, packet, address)

    monkeypatch.setattr(HuginnEngine, "_send_udp", guarded_send_udp)
    monkeypatch.setattr(HuginnEngine, "_tcp_exchange", guarded_tcp_exchange)


def is_this_machine(host: str) -> bool:
    # an HTTP request may only go to this machine: a loopback address or "localhost"
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


@pytest.fixture(autouse=True)
def no_real_http(monkeypatch):
    # runs before every test: an HTTP request that could leave this machine fails loudly instead of being sent.
    # Charon's HTTP checks and RDAP go through httpx; tests either hand them a stand-in (httpx.MockTransport, which
    # sends nothing and isn't touched here) or a stub server on 127.0.0.1. Charon's updater uses urllib, refused outright
    real_async = httpx.AsyncHTTPTransport.handle_async_request
    real_sync = httpx.HTTPTransport.handle_request

    def refuse():
        raise AssertionError("a test tried to send a real HTTP request")

    async def guarded_async(self, request):
        if not is_this_machine(request.url.host):
            refuse()
        return await real_async(self, request)

    def guarded_sync(self, request):
        if not is_this_machine(request.url.host):
            refuse()
        return real_sync(self, request)

    def guarded_urlopen(*args, **kwargs):
        refuse()

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", guarded_async)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", guarded_sync)
    monkeypatch.setattr(urllib.request, "urlopen", guarded_urlopen)

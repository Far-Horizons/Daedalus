import ipaddress
import dns.asyncresolver
import dns.resolver
import pytest

# pytest loads this file before every test, in every module.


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
    # Most tests that resolve replace the resolver (test_resolver.py) or HuginnResolver._lookup (test_proteus.py, test_huginn.py).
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

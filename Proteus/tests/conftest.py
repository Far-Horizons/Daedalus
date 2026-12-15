import dns.asyncresolver
import dns.resolver
import pytest

# pytest loads this file before every test file in this folder.


@pytest.fixture(autouse=True)
def no_real_dns(monkeypatch):
    # runs before every test: a real DNS query from any test fails loudly instead of sending traffic.
    # Tests that resolve on purpose replace the resolver (test_resolver.py) or ProteusResolver._lookup (test_proteus.py).
    def refuse(*args, **kwargs):
        raise AssertionError("a test tried to send a real DNS query")

    async def refuse_async(*args, **kwargs):
        refuse()

    monkeypatch.setattr(dns.asyncresolver.Resolver, "resolve", refuse_async)
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", refuse)

import asyncio
import urllib.request
import httpx
import pytest

# The guard in conftest.py: no test may send an HTTP request that could leave this machine. Requests to 127.0.0.1 (a
# stub server) and httpx.MockTransport (sends nothing) are allowed. The names here are under .invalid and the addresses
# are documentation addresses, so even with a broken guard nothing real would be asked.

REFUSED = "a test tried to send a real HTTP request"


@pytest.mark.parametrize("url", ["https://guard-check.invalid/", "http://192.0.2.80/", "http://[2001:db8::80]/"])
def test_async_requests_off_this_machine_are_refused(url):
    async def go():
        async with httpx.AsyncClient() as client:
            await client.get(url)
    with pytest.raises(AssertionError, match=REFUSED):
        asyncio.run(go())


def test_sync_requests_off_this_machine_are_refused():
    with pytest.raises(AssertionError, match=REFUSED):
        httpx.get("https://guard-check.invalid/")


def test_urllib_is_refused():
    with pytest.raises(AssertionError, match=REFUSED):
        urllib.request.urlopen("https://guard-check.invalid/")


def test_a_mock_transport_is_allowed():
    client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, text="ok")))
    assert client.get("https://guard-check.invalid/").text == "ok"

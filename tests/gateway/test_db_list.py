"""The SSRF guard for the 'list databases from a URL' feature.

The gateway makes an outbound request to a user-supplied Odoo URL, so the URL
must be restricted to public http(s) hosts: never a loopback, private,
link-local or cloud-metadata address.
"""

import pytest

from tcb_mcp_gateway.onboarding import _outbound_url_ok


@pytest.mark.parametrize("url", [
    "https://odoostaging.novaservicehub.com",
    "https://mycompany.odoo.com",
    "http://example.com:8069",
])
def test_public_urls_allowed(url):
    ok, _ = _outbound_url_ok(url)
    assert ok is True


@pytest.mark.parametrize("url", [
    "http://localhost:8069",
    "http://127.0.0.1",
    "http://169.254.169.254/latest/meta-data",   # cloud metadata
    "http://10.0.0.5",
    "http://192.168.1.10",
    "http://172.16.0.9",
    "http://[::1]",                               # ipv6 loopback
])
def test_internal_addresses_blocked(url):
    ok, why = _outbound_url_ok(url)
    assert ok is False
    assert why


@pytest.mark.parametrize("url", ["ftp://host/x", "file:///etc/passwd", "gopher://x", "notaurl"])
def test_non_http_schemes_blocked(url):
    ok, why = _outbound_url_ok(url)
    assert ok is False
    assert why


def test_unresolvable_host_blocked():
    ok, why = _outbound_url_ok("https://no-such-host.invalid")
    assert ok is False

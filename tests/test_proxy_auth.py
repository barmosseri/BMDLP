import base64
import logging

import pytest
from unittest.mock import patch
from mitmproxy.test import tflow

from src.proxy_core import (
    AUTH_REALM,
    PROXY_AUTH_HEADER,
    DLPAddon,
    credential_matches,
    is_loopback_host,
)

TOKEN = "s3cret-token"


@pytest.fixture
def addon():
    """A DLPAddon with the heavy engine mocked out."""
    with patch("src.proxy_core.DLPEngine") as MockEngine:
        engine = MockEngine.return_value

        async def redact(text, request_id="unknown", use_ml=True):
            return text, {}

        engine.redact = redact
        # The health probe now consults real subsystem state.
        engine.health_report = lambda: (True, {"terms_loaded": True})
        yield DLPAddon()


def _flow(header=None, path="/v1/chat", method="POST", content=b"hello"):
    flow = tflow.tflow()
    flow.request.method = method
    flow.request.path = path
    flow.request.headers["Content-Type"] = "text/plain"
    flow.request.content = content
    if header is not None:
        flow.request.headers[PROXY_AUTH_HEADER] = header
    return flow


def _basic(user, password):
    raw = f"{user}:{password}".encode()
    return "Basic " + base64.b64encode(raw).decode()


# --- pure helpers ---------------------------------------------------------


@pytest.mark.parametrize(
    "host,expected",
    [
        ("127.0.0.1", True),
        ("::1", True),
        ("localhost", True),
        ("127.0.0.53", True),
        ("0.0.0.0", False),
        ("", False),  # mitmproxy's "every interface"
        ("192.168.1.10", False),
        ("proxy.internal", False),  # unresolvable name: assume routable
    ],
)
def test_is_loopback_host(host, expected):
    assert is_loopback_host(host) is expected


@pytest.mark.parametrize(
    "header,expected",
    [
        (f"Bearer {TOKEN}", True),
        (f"bearer {TOKEN}", True),
        (_basic("anyone", TOKEN), True),
        (f"Bearer {TOKEN}x", False),
        (_basic("anyone", "wrong"), False),
        ("Bearer", False),
        ("", False),
        ("Basic !!!not-base64!!!", False),
        ("Basic " + base64.b64encode(b"nocolon").decode(), False),
        (f"Digest {TOKEN}", False),
    ],
)
def test_credential_matches(header, expected):
    assert credential_matches(header, TOKEN) is expected


def test_credential_never_matches_without_a_token():
    assert credential_matches("Bearer ", "") is False
    assert credential_matches(_basic("u", ""), "") is False


# --- bind policy ----------------------------------------------------------


def test_loopback_without_token_is_allowed_but_warns(addon, caplog):
    addon.auth_token = None
    with caplog.at_level(logging.WARNING, logger="dlp_proxy"):
        addon.apply_bind_policy("127.0.0.1")

    assert addon.auth_required is False
    assert addon.deny_all is False
    assert "No proxy.auth_token is set" in caplog.text


def test_routable_bind_without_token_refuses_to_relay(addon, caplog):
    """An unauthenticated listener on a routable interface is an open relay."""
    addon.auth_token = None
    with caplog.at_level(logging.CRITICAL, logger="dlp_proxy"):
        addon.apply_bind_policy("0.0.0.0")

    assert addon.deny_all is True
    assert "Refusing to relay" in caplog.text


def test_token_lifts_the_routable_bind_refusal(addon):
    addon.auth_token = TOKEN
    addon.apply_bind_policy("0.0.0.0")

    assert addon.auth_required is True
    assert addon.deny_all is False


# --- trusted networks (automatic PAC/WPAD setup, no password) ------------


def _from(flow, ip):
    flow.client_conn.peername = (ip, 50000)
    return flow


@pytest.mark.asyncio
async def test_trusted_networks_without_token(addon):
    import ipaddress

    addon.auth_token = None
    addon.trusted_networks = [ipaddress.ip_network("192.168.1.0/24")]
    addon.apply_bind_policy("0.0.0.0")
    assert addon.deny_all is False and addon.auth_required is True

    ok = _from(_flow(), "192.168.1.25")
    await addon.request(ok)
    assert ok.response is None
    mapped = _from(_flow(), "::ffff:192.168.1.26")
    await addon.request(mapped)
    assert mapped.response is None

    local = _from(_flow(), "127.0.0.1")
    await addon.request(local)
    assert local.response is None

    outsider = _from(_flow(), "10.0.0.5")
    await addon.request(outsider)
    assert outsider.response.status_code == 403
    assert b"proxy_client_not_allowed" in outsider.response.content


@pytest.mark.asyncio
async def test_trusted_networks_with_token_prompt_others(addon):
    import ipaddress

    addon.auth_token = TOKEN
    addon.trusted_networks = [ipaddress.ip_network("192.168.1.0/24")]
    addon.apply_bind_policy("0.0.0.0")
    ok = _from(_flow(), "192.168.1.25")
    await addon.request(ok)
    assert ok.response is None
    other = _from(_flow(), "10.0.0.5")
    await addon.request(other)
    assert other.response.status_code == 407
    authed = _from(_flow(f"Bearer {TOKEN}"), "10.0.0.5")
    await addon.request(authed)
    assert authed.response is None


def test_trusted_networks_reject_everything_cidr():
    from pydantic import ValidationError
    from src.config import ProxyConfig

    assert ProxyConfig(trusted_networks=["192.168.1.7/24"]).trusted_networks == ["192.168.1.0/24"]
    with pytest.raises(ValidationError):
        ProxyConfig(trusted_networks=["0.0.0.0/0"])


# --- enforcement on the data path ----------------------------------------


@pytest.mark.asyncio
async def test_open_relay_is_refused_with_403(addon):
    """Fallback path: mitmproxy normally exits on the CRITICAL log first.

    This covers the case where the addon runs anyway -- nothing may be
    relayed for a caller we cannot identify.
    """
    addon.auth_token = None
    addon.apply_bind_policy("0.0.0.0")

    flow = _flow()
    await addon.request(flow)

    assert flow.response is not None
    assert flow.response.status_code == 403
    assert b"proxy_misconfigured" in flow.response.content


@pytest.mark.asyncio
async def test_missing_credentials_get_407(addon):
    addon.auth_token = TOKEN
    addon.apply_bind_policy("0.0.0.0")

    flow = _flow()
    await addon.request(flow)

    assert flow.response.status_code == 407
    assert flow.response.headers["Proxy-Authenticate"] == AUTH_REALM


@pytest.mark.asyncio
async def test_wrong_credentials_get_407(addon):
    addon.auth_token = TOKEN
    addon.apply_bind_policy("0.0.0.0")

    flow = _flow(header=f"Bearer {TOKEN}-nope")
    await addon.request(flow)

    assert flow.response.status_code == 407


@pytest.mark.asyncio
@pytest.mark.parametrize("header", [f"Bearer {TOKEN}", _basic("anyone", TOKEN)])
async def test_valid_credentials_are_forwarded_and_stripped(addon, header):
    """The proxy's own credential must never reach the upstream."""
    addon.auth_token = TOKEN
    addon.apply_bind_policy("0.0.0.0")

    flow = _flow(header=header)
    await addon.request(flow)

    assert flow.response is None  # not answered by us; goes upstream
    assert PROXY_AUTH_HEADER not in flow.request.headers


@pytest.mark.asyncio
async def test_health_probe_stays_reachable_without_credentials(addon):
    """Container health checks run without credentials and reveal nothing."""
    addon.auth_token = TOKEN
    addon.apply_bind_policy("0.0.0.0")

    flow = _flow(path="/_health", method="GET", content=b"")
    flow.request.host = "localhost"
    await addon.request(flow)

    assert flow.response.status_code in (200, 503)
    # Internal state is for callers that could use the proxy anyway.
    assert b"details" not in flow.response.content
    assert b"version" not in flow.response.content


@pytest.mark.asyncio
async def test_connect_is_authorised_before_the_tunnel_exists(addon):
    """Checking only in request() would let the tunnel open first."""
    addon.auth_token = TOKEN
    addon.apply_bind_policy("0.0.0.0")

    flow = _flow(method="CONNECT")
    await addon.http_connect(flow)

    assert flow.response.status_code == 407


@pytest.mark.asyncio
async def test_connect_passes_with_valid_credentials(addon):
    addon.auth_token = TOKEN
    addon.apply_bind_policy("0.0.0.0")

    flow = _flow(method="CONNECT", header=f"Bearer {TOKEN}")
    await addon.http_connect(flow)

    assert flow.response is None


@pytest.mark.asyncio
async def test_requests_inside_an_authorised_tunnel_are_allowed(addon):
    """Requests inside a CONNECT tunnel carry no Proxy-Authorization, so
    HTTPS through an authenticated proxy was answered 407."""
    addon.auth_token = TOKEN
    addon.apply_bind_policy("0.0.0.0")

    connect = _flow(method="CONNECT", header=f"Bearer {TOKEN}")
    await addon.http_connect(connect)
    inner = _flow()
    inner.client_conn = connect.client_conn
    await addon.request(inner)
    assert inner.response is None

    addon.client_disconnected(connect.client_conn)
    after = _flow()
    after.client_conn = connect.client_conn
    await addon.request(after)
    assert after.response.status_code == 407


@pytest.mark.asyncio
async def test_other_connections_do_not_inherit_tunnel_auth(addon):
    addon.auth_token = TOKEN
    addon.apply_bind_policy("0.0.0.0")

    await addon.http_connect(_flow(method="CONNECT", header=f"Bearer {TOKEN}"))
    stranger = _flow()  # fresh client connection
    await addon.request(stranger)

    assert stranger.response.status_code == 407


@pytest.mark.asyncio
@pytest.mark.parametrize("header", ["Bearer s3cret-töken", "Bearer \u2603"])
async def test_non_ascii_token_on_connect_is_refused_not_tunnelled(addon, header):
    """compare_digest raised TypeError on non-ASCII str; escaping the hook
    made mitmproxy open the tunnel unauthenticated."""
    addon.auth_token = TOKEN
    addon.apply_bind_policy("0.0.0.0")

    flow = _flow(method="CONNECT", header=header)
    await addon.http_connect(flow)

    assert flow.response.status_code == 407
    assert credential_matches(header, TOKEN) is False


@pytest.mark.asyncio
async def test_connect_to_host_outside_the_allow_list_is_refused(addon):
    addon.allowed_upstreams = ["api.openai.com", "*.anthropic.com"]

    allowed = _flow(method="CONNECT")
    allowed.request.host = "api.anthropic.com"
    await addon.http_connect(allowed)
    assert allowed.response is None

    denied = _flow(method="CONNECT")
    denied.request.host = "evil.example"
    await addon.http_connect(denied)
    assert denied.response.status_code == 403
    assert b"upstream_not_allowed" in denied.response.content


@pytest.mark.asyncio
async def test_sensitive_term_in_host_name_is_refused(addon):
    """The host name leaves the proxy in DNS, SNI and Host."""

    async def redact(text, request_id="unknown", use_ml=True):
        return text.replace("titan", "[REDACTED]"), {}

    addon.dlp_engine.redact = redact
    flow = _flow(method="CONNECT")
    flow.request.host = "project-titan.attacker.example"
    await addon.http_connect(flow)

    assert flow.response.status_code == 403
    assert b"sensitive_hostname" in flow.response.content


class _Server:
    def __init__(self, address):
        self.id = "srv-1"
        self.address = address
        self.error = None


class _ConnectData:
    def __init__(self, address):
        self.server = _Server(address)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "address",
    [
        ("127.0.0.1", 9090),
        ("169.254.169.254", 80),
        ("10.0.0.5", 443),
        ("::ffff:127.0.0.1", 80),
        ("localhost", 9090),
    ],
)
async def test_internal_upstreams_are_refused(addon, address):
    data = _ConnectData(address)
    await addon.server_connect(data)
    assert data.server.error


@pytest.mark.asyncio
async def test_internal_upstreams_can_be_permitted(addon):
    data = _ConnectData(("127.0.0.1", 9090))
    addon.allow_internal_upstreams = True
    await addon.server_connect(data)
    assert data.server.error is None

    addon.allow_internal_upstreams = False
    addon.allowed_upstreams = ["127.0.0.1"]
    await addon.server_connect(data)
    assert data.server.error is None


@pytest.mark.asyncio
async def test_public_upstreams_are_allowed(addon):
    data = _ConnectData(("93.184.216.34", 443))
    await addon.server_connect(data)
    assert data.server.error is None


# --- metrics listener -----------------------------------------------------


def test_metrics_server_binds_its_configured_host():
    """The Prometheus endpoint is unauthenticated; it must not default wide.

    Starting it moved out of DLPAddon.__init__ into the composition root, so
    building the addon no longer has network side effects.
    """
    from src.proxy_core import build_addon

    with patch("src.proxy_core.DLPEngine"), patch(
        "src.proxy_core.start_http_server"
    ) as start:
        build_addon()

    _, kwargs = start.call_args
    assert kwargs["addr"] == "127.0.0.1"


@pytest.mark.asyncio
async def test_resolved_upstream_is_pinned_against_dns_rebinding(addon):
    """The connection must go to the address that was vetted, not to a
    fresh lookup that a short-TTL record could point inside."""
    data = _ConnectData(("api.example.com", 443))

    async def resolve(host, port, **kwargs):
        return [(2, 1, 6, "", ("93.184.216.34", port))]

    with patch("asyncio.BaseEventLoop.getaddrinfo", side_effect=resolve):
        await addon.server_connect(data)

    assert data.server.error is None
    assert data.server.address == ("93.184.216.34", 443)
    addon.server_connected(data)
    assert data.server.address == ("api.example.com", 443)


@pytest.mark.asyncio
async def test_pinned_name_is_restored_on_a_real_open_connection(addon):
    """mitmproxy forbids changing Server.address once the connection is open,
    which is exactly when server_connected runs."""
    from mitmproxy.connection import ConnectionState, Server

    server = Server(address=("api.example.com", 443))
    data = type("D", (), {"server": server})()

    async def resolve(host, port, **kwargs):
        return [(2, 1, 6, "", ("93.184.216.34", port))]

    with patch("asyncio.BaseEventLoop.getaddrinfo", side_effect=resolve):
        await addon.server_connect(data)
    assert server.address == ("93.184.216.34", 443)

    server.state = ConnectionState.OPEN
    server.peername = ("93.184.216.34", 443)
    addon.server_connected(data)
    assert server.address == ("api.example.com", 443)
    assert server.peername == ("93.184.216.34", 443)


@pytest.mark.asyncio
async def test_name_resolving_to_any_internal_address_is_refused(addon):
    data = _ConnectData(("rebind.example", 80))

    async def resolve(host, port, **kwargs):
        return [(2, 1, 6, "", ("93.184.216.34", port)), (2, 1, 6, "", ("127.0.0.1", port))]

    with patch("asyncio.BaseEventLoop.getaddrinfo", side_effect=resolve):
        await addon.server_connect(data)

    assert data.server.error
    assert data.server.address == ("rebind.example", 80)

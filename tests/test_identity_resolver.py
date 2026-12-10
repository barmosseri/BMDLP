"""User Identity & Context Resolver: verified identities from proxy auth,
portal sign-in (local, LDAP) and SSO (OIDC); client identity headers ignored."""

import asyncio
import base64
import hashlib
import json
import re
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from mitmproxy.test import tflow

from src.config import DualConfig, IdentityConfig
from src.dlp_engine import DLPEngine
from src.dual.addon import DualDLPAddon
from src.dual.identity import (
    IdentityResolver,
    LdapDirectory,
    TokenError,
    b64url,
    cn_of,
    hash_password,
    verify_id_token,
    verify_password,
)
from src.dual.pac import PacServer
from src.dual.runtime import DualRuntime
from src.dual.store import SettingsStore

PASSWORD = "Correct-Horse-9"
HASH = hash_password(PASSWORD)
JDOE = {"username": "jdoe", "password_hash": HASH, "user_id": "u-1001", "email": "jdoe@corp.example",
        "display_name": "Jane Doe", "domain": "CORP", "department": "Finance", "title": "Analyst",
        "groups": ["Finance", "VPN Users"]}


@pytest.fixture(scope="module")
def engine():
    e = DLPEngine()
    yield e
    e.shutdown()


def identity_cfg(**kw):
    base = {"local_users": [JDOE], "max_failures": 3}
    base.update(kw)
    return IdentityConfig(**base)


def make(engine, tmp_path, **kw):
    engine.task_queue = asyncio.Queue(maxsize=engine.config.ml_queue_maxsize)
    engine.start_workers()
    config = DualConfig(mode="rules", data_dir=str(tmp_path), use_presidio=False, identity=identity_cfg(**kw))
    config.gemma.enabled = False
    addon = DualDLPAddon(engine, DualRuntime(config, engine, SettingsStore(tmp_path)))
    addon.runtime.pac_base = "http://10.0.0.1:8082"
    return addon


def basic(login, password=PASSWORD):
    return "Basic " + base64.b64encode(f"{login}:{password}".encode()).decode()


def flow(ip="10.1.2.3", headers=None, body=b'{"prompt": "hello"}'):
    f = tflow.tflow()
    f.client_conn.peername = (ip, 50000)
    f.request.method, f.request.host, f.request.path = "POST", "address", "/v1/chat"
    f.request.headers["Content-Type"] = "application/json"
    for k, v in (headers or {}).items():
        f.request.headers[k] = v
    f.request.content = body
    return f


def last(addon):
    return addon.runtime.events.recent(1)[0]


# ------------------------------------------------------------ passwords

def test_password_hash_verifies_and_rejects():
    assert HASH.startswith("pbkdf2_sha256$310000$")
    assert verify_password(PASSWORD, HASH)
    assert not verify_password("wrong", HASH)
    assert not verify_password(PASSWORD, "pbkdf2_sha256$1000$AAAA$AAAA")  # too few iterations
    assert not verify_password(PASSWORD, "garbage")
    assert hash_password(PASSWORD) != HASH  # salted


# ------------------------------------------------------------ proxy auth

async def test_local_proxy_auth_attaches_verified_identity(engine, tmp_path):
    addon = make(engine, tmp_path, proxy_auth="local")
    addon.runtime.identities.report("10.1.2.3", "PC-042", "CORP\\someone", "4c4c4544-0042")
    f = flow(headers={"Proxy-Authorization": basic("CORP\\jdoe")})
    await addon.request(f)
    assert f.response is None
    assert "Proxy-Authorization" not in f.request.headers  # never forwarded upstream
    ev = last(addon)
    ident = ev["identity"]
    assert ev["identity_verified"] is True and ev["user_key"] == "u:u-1001"
    assert ev["user"] == "CORP\\jdoe" and ev["identity_source"] == "proxy_basic_local"
    assert ident["whoami"] == "CORP\\jdoe" and ident["email"] == "jdoe@corp.example"
    assert ident["department"] == "Finance" and ident["groups"] == ["Finance", "VPN Users"]
    assert ident["source_ip"] == "10.1.2.3" and ident["hostname"] == "PC-042"
    assert ident["device_id"] == "4c4c4544-0042" and ident["session_id"]
    stats = addon.runtime.identity_resolver.stats()
    assert stats["requests_verified"] == 1 and stats["auth_success"] == 1
    sessions = addon.runtime.identity_resolver.active_sessions()
    assert sessions[0]["kind"] == "proxy" and sessions[0]["user_key"] == "u:u-1001"


async def test_upn_and_plain_logins_work(engine, tmp_path):
    addon = make(engine, tmp_path, proxy_auth="local")
    for login in ("jdoe@corp.example", "jdoe"):
        f = flow(headers={"Proxy-Authorization": basic(login)})
        await addon.request(f)
        assert f.response is None and last(addon)["identity"]["whoami"] == "CORP\\jdoe"


async def test_bad_password_challenges_then_locks_out(engine, tmp_path):
    addon = make(engine, tmp_path, proxy_auth="local")
    for _ in range(3):
        f = flow(headers={"Proxy-Authorization": basic("CORP\\jdoe", "nope")})
        await addon.request(f)
        assert f.response.status_code == 407
        assert f.response.headers["Proxy-Authenticate"] == 'Basic realm="IAI ITC DLP"'
    f = flow(headers={"Proxy-Authorization": basic("CORP\\jdoe")})
    await addon.request(f)
    assert f.response.status_code == 403 and b"proxy_auth_locked" in f.response.content
    res = addon.runtime.identity_resolver
    assert res.stats()["lockouts"] >= 1 and res.stats()["auth_failures"] == 3
    actions = [a["action"] for a in res.audit_log()]
    assert "proxy_auth_lockout" in actions
    assert PASSWORD not in json.dumps(res.audit_log()) and "nope" not in json.dumps(res.audit_log())


async def test_connect_credentials_cover_the_tunnel(engine, tmp_path):
    addon = make(engine, tmp_path, proxy_auth="local")
    connect = flow(headers={"Proxy-Authorization": basic("CORP\\jdoe")})
    connect.request.method = "CONNECT"
    await addon.http_connect(connect)
    assert connect.response is None
    inner = flow()
    inner.client_conn = connect.client_conn
    await addon.request(inner)
    assert inner.response is None and last(addon)["identity"]["whoami"] == "CORP\\jdoe"
    addon.client_disconnected(connect.client_conn)
    again = flow()
    again.client_conn = connect.client_conn
    await addon.request(again)
    assert again.response.status_code == 407


async def test_new_credentials_on_a_connection_rebind(engine, tmp_path):
    other = dict(JDOE, username="asmith", user_id="u-2002", email="asmith@corp.example")
    addon = make(engine, tmp_path, proxy_auth="local", local_users=[JDOE, other])
    first = flow(headers={"Proxy-Authorization": basic("CORP\\jdoe")})
    await addon.request(first)
    second = flow(headers={"Proxy-Authorization": basic("CORP\\asmith")})
    second.client_conn = first.client_conn
    await addon.request(second)
    assert last(addon)["user_key"] == "u:u-2002"
    assert "identity_change" in [a["action"] for a in addon.runtime.identity_resolver.audit_log()]
    bad = flow(headers={"Proxy-Authorization": basic("CORP\\asmith", "wrong")})
    bad.client_conn = first.client_conn
    await addon.request(bad)
    assert bad.response.status_code == 407
    assert addon.runtime.identity_resolver.resolve(first.client_conn.id, "10.1.2.3")["verified"] is False


async def test_shared_token_still_works(engine, tmp_path):
    addon = make(engine, tmp_path, proxy_auth="local")
    addon.auth_token = "s3cret-token"
    f = flow(headers={"Proxy-Authorization": basic("dlp", "s3cret-token")})
    await addon.request(f)
    assert f.response is None and last(addon)["identity_verified"] is False


def test_identity_auth_replaces_deny_all_on_a_lan_listener(engine, tmp_path):
    addon = make(engine, tmp_path, proxy_auth="local")
    addon.auth_token = ""
    addon.apply_bind_policy("0.0.0.0")
    assert addon.deny_all is False and addon.auth_required is True


# ------------------------------------------------------ anti-impersonation

async def test_client_identity_headers_are_ignored_and_stripped(engine, tmp_path):
    addon = make(engine, tmp_path, proxy_auth="local")
    f = flow(headers={"Proxy-Authorization": basic("CORP\\jdoe"), "X-Forwarded-User": "CORP\\ceo",
                      "x-whoami": "admin"})
    await addon.request(f)
    ev = last(addon)
    assert ev["user"] == "CORP\\jdoe" and ev["user_key"] == "u:u-1001"
    assert sorted(h.lower() for h in ev["identity_headers_ignored"]) == ["x-forwarded-user", "x-whoami"]
    assert ev["identity_reasons"] == ["IDENTITY_HEADER_IGNORED"]
    assert "X-Forwarded-User" not in f.request.headers and "X-WHOAMI" not in f.request.headers
    assert addon.runtime.identity_resolver.stats()["identity_headers_ignored"] == 1


async def test_identity_headers_never_identify_an_anonymous_caller(engine, tmp_path):
    addon = make(engine, tmp_path, strip_client_identity_headers=False)
    f = flow(headers={"X-Remote-User": "CORP\\ceo"})
    await addon.request(f)
    ev = last(addon)
    assert ev["identity_verified"] is False and ev["user_key"] == "ip:10.1.2.3"
    assert "ceo" not in ev["user"] and f.request.headers["X-Remote-User"] == "CORP\\ceo"


async def test_agent_reported_whoami_is_never_verified(engine, tmp_path):
    addon = make(engine, tmp_path)
    addon.runtime.identities.report("10.1.2.3", "PC-042", "CORP\\boss")
    await addon.request(flow())
    ev = last(addon)
    assert ev["identity_verified"] is False and ev["user_key"].startswith("ip:")
    assert ev["user"] == "CORP\\boss" and ev["identity_source"] == "agent"


async def test_require_identity(engine, tmp_path):
    addon = make(engine, tmp_path, proxy_auth="local", require_identity=True)
    f = flow()
    await addon.request(f)
    assert f.response.status_code == 407 and "Proxy-Authenticate" in f.response.headers

    addon = make(engine, tmp_path / "portal", portal_login=["local"], require_identity=True)
    f = flow()
    await addon.request(f)
    body = json.loads(f.response.content)
    assert f.response.status_code == 403 and body["error"]["signin_url"] == "http://10.0.0.1:8082/signin"
    addon.runtime.identity_resolver.portal_signin("CORP\\jdoe", PASSWORD, "local", "10.1.2.3")
    f = flow()
    await addon.request(f)
    assert f.response is None and last(addon)["identity_verified"] is True


# ------------------------------------------------------------ portal

def pac_call(addon, method, path, ip="10.1.2.3", form=None):
    pac = PacServer("127.0.0.1", 0, 8080, "", runtime=addon.runtime)
    handler = SimpleNamespace(path=path, client_address=(ip, 5000))
    if method == "GET":
        return pac.respond(handler)
    return pac.portal(handler, parse_qs(form or ""))


def csrf_of(page: bytes) -> str:
    return re.search(rb"name='csrf' value='([^']+)'", page).group(1).decode()


async def test_portal_signin_whoami_and_signout(engine, tmp_path):
    addon = make(engine, tmp_path, portal_login=["local"])
    status, _, page, headers = pac_call(addon, "GET", "/signin")
    assert status == 200 and b"isn't encrypted" in page and headers["X-Frame-Options"] == "DENY"
    status, _, page, _ = pac_call(addon, "POST", "/signin", form="username=CORP%5Cjdoe&password=x&csrf=forged")
    assert status == 400 and addon.runtime.identity_resolver.session_for("10.1.2.3") is None

    token = csrf_of(pac_call(addon, "GET", "/signin")[2])
    status, _, page, _ = pac_call(addon, "POST", "/signin", form=f"username=CORP%5Cjdoe&password={PASSWORD}&csrf={token}")
    assert status == 200 and b"Signed in as <b>CORP\\jdoe</b>" in page

    who = json.loads(pac_call(addon, "GET", "/whoami")[2])
    assert who["verified"] is True and who["identity"]["whoami"] == "CORP\\jdoe"
    other = json.loads(pac_call(addon, "GET", "/whoami", ip="10.9.9.9")[2])
    assert other["verified"] is False and "identity" not in other  # never someone else's

    await addon.request(flow())
    ev = last(addon)
    assert ev["identity_verified"] is True and ev["identity_source"] == "portal_local"

    token = csrf_of(pac_call(addon, "GET", "/signin")[2])
    assert pac_call(addon, "POST", "/signout", form=f"csrf={token}")[0] == 200
    assert json.loads(pac_call(addon, "GET", "/whoami")[2])["verified"] is False
    actions = [a["action"] for a in addon.runtime.identity_resolver.audit_log()]
    assert "identity_signin" in actions and "identity_signout" in actions


def test_portal_signin_failures_are_rate_limited(engine, tmp_path):
    addon = make(engine, tmp_path, portal_login=["local"])
    for _ in range(3):
        token = csrf_of(pac_call(addon, "GET", "/signin")[2])
        status = pac_call(addon, "POST", "/signin", form=f"username=jdoe&password=bad&csrf={token}")[0]
    assert status == 401
    token = csrf_of(pac_call(addon, "GET", "/signin")[2])
    assert pac_call(addon, "POST", "/signin", form=f"username=jdoe&password={PASSWORD}&csrf={token}")[0] == 429


def test_signin_disabled_by_default(engine, tmp_path):
    addon = make(engine, tmp_path)
    assert pac_call(addon, "GET", "/signin")[0] == 404


def test_session_expiry_and_identity_change(tmp_path):
    now = [1000.0]
    other = dict(JDOE, username="asmith", user_id="u-2002")
    res = IdentityResolver(identity_cfg(portal_login=["local"], session_ttl_minutes=30, local_users=[JDOE, other]),
                           settings=SettingsStore(tmp_path), clock=lambda: now[0])
    res.portal_signin("jdoe", PASSWORD, "local", "10.1.2.3")
    res.portal_signin("asmith", PASSWORD, "local", "10.1.2.3")
    assert res.resolve(None, "10.1.2.3")["user_id"] == "u-2002"
    assert "identity_change" in [a["action"] for a in res.audit_log()]
    # Sessions survive a restart (encrypted on disk).
    reloaded = IdentityResolver(res.cfg, settings=SettingsStore(tmp_path), clock=lambda: now[0])
    assert reloaded.session_for("10.1.2.3")["user_id"] == "u-2002"
    now[0] += 31 * 60
    assert res.resolve(None, "10.1.2.3")["verified"] is False
    assert "identity_session_expired" in [a["action"] for a in res.audit_log()]


# ------------------------------------------------------------ LDAP

class FakeLdap:
    def __init__(self, users, log):
        self.users, self.log = users, log
        self.response = []

    def __call__(self, user, password):
        conn = FakeLdap(self.users, self.log)
        conn.user, conn.password = user, password
        self.log.append(("connect", user))
        return conn

    def bind(self):
        return self.users.get(self.user) == self.password

    def search(self, base, flt, search_scope=None, attributes=None, size_limit=0):
        self.log.append(("search", base, flt))
        guid = bytes(range(16))
        self.response = [{"type": "searchResEntry", "dn": "CN=Jane Doe,OU=Staff,DC=corp,DC=example",
                          "attributes": {"sAMAccountName": "jdoe", "mail": "jdoe@corp.example",
                                         "displayName": "Jane Doe", "department": "Finance", "title": "Analyst",
                                         "userPrincipalName": "jdoe@corp.example",
                                         "memberOf": ["CN=Finance,OU=Groups,DC=corp,DC=example",
                                                      "CN=Sales\\, EMEA,OU=Groups,DC=corp,DC=example"]},
                          "raw_attributes": {"objectGUID": [guid]}}]
        return True

    def unbind(self):
        pass


def ldap_cfg(**kw):
    base = {"url": "ldaps://dc01.corp.example", "domain": "CORP", "base_dn": "DC=corp,DC=example"}
    base.update(kw)
    return identity_cfg(proxy_auth="ldap", ldap=base).ldap


def test_ldap_maps_attributes_and_escapes_the_filter():
    log = []
    directory = LdapDirectory(ldap_cfg(), connect=FakeLdap({"CORP\\jdoe": "pw", "CORP\\j*d(o)e": "pw"}, log))
    entry = directory.authenticate("jdoe", "CORP", "", "pw")
    assert entry["user_id"] == "03020100-0504-0706-0809-0a0b0c0d0e0f"
    assert entry["groups"] == ["Finance", "Sales, EMEA"] and entry["domain"] == "CORP"
    assert entry["email"] == "jdoe@corp.example" and entry["department"] == "Finance"
    assert log[0] == ("connect", "CORP\\jdoe")
    directory.authenticate("j*d(o)e", "CORP", "", "pw")
    flt = [x for x in log if x[0] == "search"][-1][2]
    assert "j\\2ad\\28o\\29e" in flt and "*" not in flt.replace("objectClass=user", "")
    assert directory.authenticate("jdoe", "CORP", "", "wrong") is None
    assert directory.authenticate("jdoe", "CORP", "", "") is None  # no unauthenticated binds
    assert cn_of("CN=Sales\\, EMEA,OU=x") == "Sales, EMEA"


def test_ldap_service_account_and_transport_rules():
    log = []
    fake = FakeLdap({"jdoe@corp.example": "pw", "CN=svc,DC=corp": "svcpw"}, log)
    directory = LdapDirectory(ldap_cfg(domain="", upn_suffix="corp.example", bind_dn="CN=svc,DC=corp",
                                       bind_password="svcpw"), connect=fake)
    assert directory.authenticate("jdoe", "", "", "pw")["domain"] == "corp.example"
    assert [x[1] for x in log if x[0] == "connect"] == ["jdoe@corp.example", "CN=svc,DC=corp"]
    assert not LdapDirectory(ldap_cfg(url="ldap://dc01.corp.example", start_tls=False)).transport_ok()
    assert LdapDirectory(ldap_cfg(url="ldap://127.0.0.1", start_tls=False)).transport_ok()


async def test_ldap_proxy_auth_end_to_end(engine, tmp_path):
    addon = make(engine, tmp_path, proxy_auth="ldap",
                 ldap={"url": "ldaps://dc01.corp.example", "domain": "CORP", "base_dn": "DC=corp,DC=example"})
    log = []
    addon.runtime.identity_resolver.ldap = LdapDirectory(addon.runtime.cfg.identity.ldap,
                                                         connect=FakeLdap({"CORP\\jdoe": "pw"}, log))
    f = flow(headers={"Proxy-Authorization": basic("CORP\\jdoe", "pw")})
    await addon.request(f)
    ev = last(addon)
    assert ev["identity_source"] == "proxy_basic_ldap" and ev["identity"]["groups"] == ["Finance", "Sales, EMEA"]
    assert ev["user_key"] == "u:03020100-0504-0706-0809-0a0b0c0d0e0f"


# ------------------------------------------------------------ OIDC

ISSUER = "https://login.example.com/tenant/v2.0"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def jwks_of(key, kid="k1"):
    nums = key.public_key().public_numbers()
    return {"keys": [{"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
                      "n": b64url(nums.n.to_bytes(256, "big")), "e": b64url(nums.e.to_bytes(3, "big"))}]}


def sign(claims, key=KEY, kid="k1"):
    header = b64url(json.dumps({"alg": "RS256", "typ": "JWT", "kid": kid}).encode())
    body = b64url(json.dumps(claims).encode())
    sig = key.sign(f"{header}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{header}.{body}.{b64url(sig)}"


def claims(**kw):
    now = time.time()
    base = {"iss": ISSUER, "aud": "client-1", "sub": "sub-1", "oid": "11111111-2222-3333-4444-555555555555",
            "iat": now, "exp": now + 3600, "nonce": "n-1", "tid": "tenant", "preferred_username": "jdoe@corp.example",
            "name": "Jane Doe", "email": "jdoe@corp.example", "groups": ["g1"]}
    base.update(kw)
    return base


def check(token, **kw):
    args = dict(issuer=ISSUER, audience="client-1", nonce="n-1", tenant="tenant")
    args.update(kw)
    return verify_id_token(token, jwks_of(KEY), **args)


def test_id_token_validation():
    assert check(sign(claims()))["oid"].startswith("1111")
    bad = [
        (sign(claims(aud="other")), "wrong_audience"),
        (sign(claims(exp=time.time() - 3600, iat=time.time() - 7200)), "expired"),
        (sign(claims(nonce="replayed")), "wrong_nonce"),
        (sign(claims(iss="https://evil.example")), "wrong_issuer"),
        (sign(claims(tid="other-tenant")), "wrong_tenant"),
        (sign(claims(), key=rsa.generate_private_key(public_exponent=65537, key_size=2048)), "bad_signature"),
        (sign(claims(), kid="unknown"), "unknown_key"),
    ]
    for token, code in bad:
        with pytest.raises(TokenError) as e:
            check(token)
        assert e.value.code == code
    header, body, sig = sign(claims()).split(".")
    tampered = b64url(json.dumps(claims(preferred_username="ceo@corp.example")).encode())
    with pytest.raises(TokenError):
        check(f"{header}.{tampered}.{sig}")
    none_alg = b64url(json.dumps({"alg": "none"}).encode())
    with pytest.raises(TokenError):
        check(f"{none_alg}.{body}.")


def oidc_idp(state):
    def handler(request: httpx.Request):
        url = str(request.url)
        if url.endswith("/.well-known/openid-configuration"):
            return httpx.Response(200, json={"issuer": ISSUER, "authorization_endpoint": ISSUER + "/authorize",
                                             "token_endpoint": ISSUER + "/token", "jwks_uri": ISSUER + "/keys"})
        if url.endswith("/keys"):
            return httpx.Response(200, json=jwks_of(KEY))
        if url.endswith("/token"):
            form = parse_qs(request.content.decode())
            verifier = form["code_verifier"][0]
            challenge = b64url(hashlib.sha256(verifier.encode()).digest())
            if form["code"][0] != "good-code" or challenge != state["challenge"]:
                return httpx.Response(400, json={"error": "invalid_grant"})
            return httpx.Response(200, json={"id_token": sign(claims(nonce=state["nonce"], **state.get("extra", {})))})
        return httpx.Response(404)
    return httpx.MockTransport(handler)


async def test_oidc_sign_in_flow(engine, tmp_path):
    addon = make(engine, tmp_path, portal_login=["oidc"],
                 oidc={"issuer": ISSUER, "client_id": "client-1", "tenant_id": "tenant", "domain": "CORP"})
    idp = {}
    res = addon.runtime.identity_resolver
    res.oidc.transport = oidc_idp(idp)
    status, _, _, headers = pac_call(addon, "GET", "/signin/oidc")
    query = parse_qs(urlsplit(headers["Location"]).query)
    assert status == 302 and query["code_challenge_method"] == ["S256"]
    assert query["redirect_uri"] == ["http://10.0.0.1:8082/signin/callback"]
    idp.update(nonce=query["nonce"][0], challenge=query["code_challenge"][0])
    state = query["state"][0]

    # Another computer can't finish this sign-in.
    assert pac_call(addon, "GET", f"/signin/callback?state={state}&code=good-code", ip="10.6.6.6")[0] == 401
    status, _, _, headers = pac_call(addon, "GET", "/signin/oidc")
    query = parse_qs(urlsplit(headers["Location"]).query)
    idp.update(nonce=query["nonce"][0], challenge=query["code_challenge"][0])
    status, _, page, _ = pac_call(addon, "GET", f"/signin/callback?state={query['state'][0]}&code=good-code")
    assert status == 200 and b"CORP\\jdoe" in page
    # A state is single use.
    assert pac_call(addon, "GET", f"/signin/callback?state={query['state'][0]}&code=good-code")[0] == 401

    await addon.request(flow())
    ev = last(addon)
    assert ev["identity_source"] == "sso_oidc" and ev["user_key"] == "u:11111111-2222-3333-4444-555555555555"
    assert ev["identity"]["email"] == "jdoe@corp.example"


async def test_oidc_rejects_a_token_for_another_nonce(engine, tmp_path):
    addon = make(engine, tmp_path, portal_login=["oidc"], oidc={"issuer": ISSUER, "client_id": "client-1"})
    idp = {}
    addon.runtime.identity_resolver.oidc.transport = oidc_idp(idp)
    headers = pac_call(addon, "GET", "/signin/oidc")[3]
    query = parse_qs(urlsplit(headers["Location"]).query)
    idp.update(nonce="someone-elses-nonce", challenge=query["code_challenge"][0])
    assert pac_call(addon, "GET", f"/signin/callback?state={query['state'][0]}&code=good-code")[0] == 401
    assert addon.runtime.identity_resolver.session_for("10.1.2.3") is None

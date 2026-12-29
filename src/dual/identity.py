"""Who is behind a client IP: host name and signed-in user.

The proxy only sees source IPs. Identity comes from:

* agent  - the tray agent (installed by setup.ps1) runs as the signed-in user
           and reports its computer name and `whoami` with every poll.
           Self-reported: the source IP is authoritative, the names are
           as trustworthy as the computer reporting them.
* dns    - otherwise a reverse DNS (PTR) lookup of the IP, done in the
           background so it never delays traffic.

The registry is persisted encrypted; it holds names and timestamps only.

None of that is a verified identity. Verified identities come from the
`IdentityResolver` below:

* proxy authentication - Proxy-Authorization: Basic checked against the
                         local directory (config.yaml) or AD/LDAP; bound to
                         the client connection (a CONNECT tunnel included).
* portal sign-in       - the client portal's /signin page (local, LDAP or
                         OpenID Connect SSO such as Microsoft Entra ID); binds
                         the computer's source IP to the user for
                         session_ttl_minutes.

Host name and device ID (the agent-reported Windows MachineGuid) are device
context attached to an identity, never used to decide who the user is.
Client-supplied identity headers (X-Forwarded-User and the like) are never
trusted: they're detected, counted and removed.

Hash a password for identity.local_users with:

    python -m src.dual.identity hash-password
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import threading
import time
import uuid
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode, urlsplit

logger = logging.getLogger("dlp_proxy")

DNS_TTL = 3600.0
AGENT_TTL = 7 * 24 * 3600.0
USER_CHANGE_WINDOW = 24 * 3600.0
MAX_ENTRIES = 20000
SAVE_EVERY = 30.0
_HOST_RE = re.compile(r"[^A-Za-z0-9.\-_]")
_USER_RE = re.compile(r"[^\w.\-\\@ $]")
_DEVICE_RE = re.compile(r"[A-Za-z0-9-]{1,64}")


def clean_host(value: str) -> str:
    return _HOST_RE.sub("", str(value or ""))[:253]


def clean_user(value: str) -> str:
    return _USER_RE.sub("", str(value or "")).strip()[:128]


def clean_device(value: str) -> str:
    """A device ID (Windows MachineGuid) or "" if it isn't a plain ID."""
    v = str(value or "").strip().strip("{}")
    return v if _DEVICE_RE.fullmatch(v) else ""


class IdentityRegistry:
    def __init__(self, file=None, resolve=None, clock=time.time):
        self.file = file
        self.clock = clock
        self._resolve = resolve or self._reverse_dns
        self._lock = threading.Lock()
        self._entries: dict[str, dict] = {}
        self._pending: set[str] = set()
        self._pool: ThreadPoolExecutor | None = None
        self._dirty = False
        self._saved = 0.0
        if file is not None:
            self._entries = {ip: dict(e) for ip, e in (file.load().get("identities") or {}).items()}

    @staticmethod
    def _reverse_dns(ip: str) -> str:
        if ipaddress.ip_address(ip).is_loopback:
            return socket.gethostname()
        return socket.gethostbyaddr(ip)[0]

    def report(self, ip: str, host: str = "", user: str = "", device: str = "") -> None:
        """Called for the tray agent's poll. `device` is the computer's
        MachineGuid: device context only, never proof of who the user is."""
        host, user, device = clean_host(host), clean_user(user), clean_device(device)
        if not ip or not (host or user):
            return
        now = self.clock()
        with self._lock:
            e = self._entries.setdefault(ip, {})
            changed = e.get("host") != host or e.get("user") != user or e.get("source") != "agent"
            changed = changed or bool(device and e.get("device") != device)
            if e.get("source") == "agent" and e.get("user") and user != e.get("user"):
                # A different user on the same IP: a shared PC, DHCP reuse, or
                # someone reporting a name that is not theirs. Keep it visible.
                e["prev_user"], e["user_changed"] = e["user"], now
            e.update({"host": host or e.get("host", ""), "user": user, "source": "agent", "seen": now})
            if device:
                e["device"] = device
            if changed or now - e.get("_written", 0) > 600:
                e["_written"] = now
                self._dirty = True
            self._trim()
        self.maybe_save()

    def lookup(self, ip: str) -> dict:
        """Known identity for an IP (never blocks; starts a DNS lookup if needed)."""
        if not ip:
            return {"host": "", "user": "", "source": ""}
        now = self.clock()
        with self._lock:
            e = dict(self._entries.get(ip) or {})
        fresh_agent = e.get("source") == "agent" and now - e.get("seen", 0) <= AGENT_TTL
        if not fresh_agent and now - e.get("dns_ts", 0) > DNS_TTL:
            self._start_dns(ip)
        user = e.get("user", "") if fresh_agent else ""
        host = e.get("host", "") if fresh_agent else (e.get("dns_host") or e.get("host", ""))
        out = {"host": host, "user": user, "source": e.get("source", "") if fresh_agent else ("dns" if host else ""),
               "seen": e.get("seen")}
        if fresh_agent and now - e.get("user_changed", -USER_CHANGE_WINDOW) <= USER_CHANGE_WINDOW:
            out["prev_user"] = e.get("prev_user", "")
        return out

    def device(self, ip: str) -> str:
        """The agent-reported device ID for an IP (device context, unverified)."""
        if not ip:
            return ""
        with self._lock:
            e = dict(self._entries.get(ip) or {})
        if e.get("source") != "agent" or self.clock() - e.get("seen", 0) > AGENT_TTL:
            return ""
        return e.get("device", "")

    def _start_dns(self, ip: str) -> None:
        with self._lock:
            if ip in self._pending:
                return
            self._pending.add(ip)
            if self._pool is None:
                self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="bmdlp-dns")
        self._pool.submit(self._dns_job, ip)

    def _dns_job(self, ip: str) -> None:
        try:
            host = clean_host(self._resolve(ip))
        except Exception:
            host = ""
        with self._lock:
            self._pending.discard(ip)
            e = self._entries.setdefault(ip, {})
            e["dns_host"], e["dns_ts"] = host, self.clock()
            self._dirty = True
            self._trim()
        self.maybe_save()

    def wait(self, timeout: float = 5.0) -> None:
        """Wait for pending DNS lookups (tests)."""
        end = time.time() + timeout
        while self._pending and time.time() < end:
            time.sleep(0.02)

    def all(self) -> list[dict]:
        with self._lock:
            ips = list(self._entries)
        rows = [{"ip": ip, **self.lookup(ip)} for ip in ips]
        rows.sort(key=lambda r: r.get("seen") or 0, reverse=True)
        return rows

    def _trim(self) -> None:
        while len(self._entries) > MAX_ENTRIES:
            oldest = min(self._entries, key=lambda k: self._entries[k].get("seen") or self._entries[k].get("dns_ts", 0))
            self._entries.pop(oldest)

    def maybe_save(self, force: bool = False) -> None:
        if self.file is None:
            return
        now = time.monotonic()
        with self._lock:
            if not self._dirty or (not force and now - self._saved < SAVE_EVERY):
                return
            data = {"identities": {ip: dict(e) for ip, e in self._entries.items()}}
            self._dirty, self._saved = False, now
        self.file.save(data)


# ===================================================================
# Verified identities: password hashing
# ===================================================================

PBKDF2_ITERATIONS = 310_000
MIN_PBKDF2_ITERATIONS = 200_000
_MAX_PBKDF2_ITERATIONS = 5_000_000
_DUMMY_HASH: str | None = None


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def hash_password(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    """PBKDF2-SHA256 hash: pbkdf2_sha256$<iterations>$<salt b64>$<hash b64>."""
    if not password:
        raise ValueError("empty password")
    if iterations < MIN_PBKDF2_ITERATIONS:
        raise ValueError(f"use at least {MIN_PBKDF2_ITERATIONS} iterations")
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, encoded: str) -> bool:
    """Constant-time check of a password against a hash_password() value."""
    try:
        algo, iters, salt, expected = str(encoded or "").split("$")
        iterations = int(iters)
        salt_b, expected_b = base64.b64decode(salt, validate=True), base64.b64decode(expected, validate=True)
    except (ValueError, TypeError):
        return False
    if algo != "pbkdf2_sha256" or not MIN_PBKDF2_ITERATIONS <= iterations <= _MAX_PBKDF2_ITERATIONS:
        return False
    if not password or not salt_b or len(expected_b) < 16:
        return False
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_b, iterations)
    return hmac.compare_digest(digest, expected_b)


def _dummy_hash() -> str:
    """Checked when the user doesn't exist, so timing doesn't reveal it."""
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password(secrets.token_urlsafe(16))
    return _DUMMY_HASH


# ===================================================================
# Credentials
# ===================================================================

AUTH_METHODS = ("proxy_basic_ldap", "proxy_basic_local", "portal_ldap", "portal_local", "sso_oidc")
IDENTITY_KEYS = ("whoami", "username", "user_id", "email", "display_name", "domain", "department", "title",
                 "groups", "source_ip", "hostname", "device_id", "session_id", "auth_method", "provider",
                 "verified", "verified_at", "expires")
_BASE_KEYS = ("whoami", "username", "user_id", "email", "display_name", "domain", "department", "title")
_LOGIN_RE = re.compile(r"[\w.\-$' ]{1,104}")
_DOMAIN_RE = re.compile(r"[\w.\-]{1,255}")


class AuthError(Exception):
    """A directory or IdP problem (not a wrong password)."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def parse_basic(header: str) -> tuple[str, str] | None:
    """(login, password) from `Basic base64(login:password)`, else None."""
    scheme, _, payload = str(header or "").strip().partition(" ")
    if scheme.lower() != "basic" or not payload.strip():
        return None
    try:
        decoded = base64.b64decode(payload.strip(), validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    login, sep, password = decoded.partition(":")
    if not sep or not login.strip() or not password:
        return None
    return login.strip(), password


def split_login(login: str) -> tuple[str, str, str] | None:
    """(username, domain, upn_suffix) from DOMAIN\\user, user@upn or user."""
    login = str(login or "").strip()
    domain = suffix = ""
    if "\\" in login:
        domain, _, user = login.partition("\\")
    elif "@" in login:
        user, _, suffix = login.rpartition("@")
    else:
        user = login
    if not _LOGIN_RE.fullmatch(user) or user.strip() != user:
        return None
    if (domain and not _DOMAIN_RE.fullmatch(domain)) or (suffix and not _DOMAIN_RE.fullmatch(suffix)):
        return None
    return user, domain, suffix


def principal(identity: dict | None) -> str:
    i = identity or {}
    return str(i.get("user_id") or i.get("whoami") or i.get("username") or i.get("email") or "").strip().lower()


def _whoami(domain: str, username: str, fallback: str = "") -> str:
    if domain and username:
        return f"{domain}\\{username}"
    return username or fallback


def _canon(ip: str) -> str:
    c = str(ip or "").strip()
    if c.lower().startswith("::ffff:"):
        c = c[7:]
    try:
        if ipaddress.ip_address(c.split("%", 1)[0]).is_loopback:
            return "127.0.0.1"
    except ValueError:
        pass
    return c


def _is_loopback(host: str) -> bool:
    host = (host or "").strip("[]").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


# ===================================================================
# Directories
# ===================================================================

class LocalDirectory:
    """Users listed in config.yaml (identity.local_users) with PBKDF2 hashes."""

    name = "local"

    def __init__(self, users=None):
        self.users = list(users or [])

    def authenticate(self, username: str, domain: str, suffix: str, password: str) -> dict | None:
        match = next((u for u in self.users if u.username.lower() == username.lower()), None)
        if match is not None and domain and match.domain and domain.lower() != match.domain.lower():
            match = None
        stored = match.password_hash if match is not None and match.password_hash else _dummy_hash()
        ok = verify_password(password, stored)
        if match is None or not match.password_hash or not ok:
            return None
        return {
            "username": match.username, "user_id": match.user_id or match.username, "email": match.email,
            "display_name": match.display_name, "domain": match.domain, "department": match.department,
            "title": match.title, "groups": list(match.groups),
        }


_CN_RE = re.compile(r"\s*CN=((?:\\.|[^,\\])*)", re.I)
_DN_ESCAPE = re.compile(r"\\([0-9A-Fa-f]{2}|.)")


def cn_of(dn: str) -> str:
    """The first CN of a DN (memberOf value), unescaped: "CN=Sales\\, EMEA,OU=..." -> "Sales, EMEA"."""
    dn = str(dn or "")
    m = _CN_RE.match(dn)
    if not m:
        return dn[:128]

    def unescape(x):
        v = x.group(1)
        return chr(int(v, 16)) if len(v) == 2 else v

    return _DN_ESCAPE.sub(unescape, m.group(1)).strip()[:128]


def _first(value):
    if isinstance(value, (list, tuple)):
        return value[0] if value else ""
    return value if value is not None else ""


def _guid(value) -> str:
    value = _first(value)
    if isinstance(value, (bytes, bytearray)):
        if len(value) == 16:
            return str(uuid.UUID(bytes_le=bytes(value)))
        return value.hex()
    return str(value or "").strip().strip("{}").lower()


class LdapDirectory:
    """Active Directory / LDAP: a simple bind as the user (over LDAPS or
    StartTLS) checks the password, then the user's attributes are read with
    the service account (bind_dn) or the user's own bind.

    `connect(user, password)` returns an ldap3-style connection that's open
    (TLS negotiated) but not bound; tests inject a fake."""

    name = "ldap"

    def __init__(self, cfg, connect=None):
        self.cfg = cfg
        self._connect = connect or self._ldap3_connect

    def transport_ok(self) -> bool:
        u = urlsplit(self.cfg.url or "")
        if u.scheme == "ldaps":
            return True
        return u.scheme == "ldap" and (self.cfg.start_tls or _is_loopback(u.hostname or ""))

    def _ldap3_connect(self, user: str, password: str):
        import ssl

        import ldap3

        cfg = self.cfg
        u = urlsplit(cfg.url)
        use_ssl = u.scheme == "ldaps"
        tls = ldap3.Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=cfg.ca_file or None)
        server = ldap3.Server(u.hostname, port=u.port or (636 if use_ssl else 389), use_ssl=use_ssl, tls=tls,
                              get_info=ldap3.NONE, connect_timeout=cfg.timeout)
        conn = ldap3.Connection(server, user=user, password=password, authentication=ldap3.SIMPLE,
                                auto_bind=ldap3.AUTO_BIND_NONE, receive_timeout=cfg.timeout, read_only=True,
                                raise_exceptions=False)
        conn.open()
        if not use_ssl and cfg.start_tls and not conn.start_tls():
            raise AuthError("ldap_start_tls_failed")
        return conn

    def _bind_name(self, username: str, domain: str, suffix: str) -> str | None:
        cfg = self.cfg
        if cfg.domain and domain and domain.lower() != cfg.domain.lower():
            return None
        if cfg.upn_suffix and suffix and suffix.lower() != cfg.upn_suffix.lower():
            return None
        if suffix and not cfg.upn_suffix:
            return f"{username}@{suffix}"
        if cfg.upn_suffix:
            return f"{username}@{cfg.upn_suffix}"
        if cfg.domain:
            return f"{cfg.domain}\\{username}"
        return username

    def authenticate(self, username: str, domain: str, suffix: str, password: str) -> dict | None:
        if not self.cfg.url:
            raise AuthError("ldap_not_configured")
        if not self.transport_ok():
            raise AuthError("ldap_insecure_transport")
        bind_name = self._bind_name(username, domain, suffix)
        # An empty password is an "unauthenticated bind" that many servers accept.
        if not password or bind_name is None:
            return None
        conns = []
        try:
            conn = self._connect(bind_name, password)
            conns.append(conn)
            if not conn.bind():
                return None
            reader = conn
            if self.cfg.bind_dn:
                reader = self._connect(self.cfg.bind_dn, self.cfg.bind_password)
                conns.append(reader)
                if not reader.bind():
                    raise AuthError("ldap_service_bind_failed")
            entry = self._lookup(reader, username)
        finally:
            for c in conns:
                try:
                    c.unbind()
                except Exception:
                    logger.debug("LDAP unbind failed", exc_info=True)
        return self._map(entry, username, suffix)

    def _lookup(self, conn, username: str) -> dict:
        from ldap3.utils.conv import escape_filter_chars

        cfg = self.cfg
        flt = cfg.user_filter.replace("{username}", escape_filter_chars(username))
        wanted = sorted({v for v in cfg.attributes.values() if v})
        conn.search(cfg.base_dn, flt, search_scope="SUBTREE", attributes=wanted, size_limit=2)
        entries = [e for e in (conn.response or []) if e.get("type") == "searchResEntry"]
        if len(entries) > 1:
            raise AuthError("ldap_ambiguous_user")
        return entries[0] if entries else {}

    def _map(self, entry: dict, username: str, suffix: str) -> dict:
        cfg = self.cfg
        attrs = {k.lower(): v for k, v in (entry.get("attributes") or {}).items()}
        raw = {k.lower(): v for k, v in (entry.get("raw_attributes") or {}).items()}

        def get(field):
            name = (cfg.attributes.get(field) or "").lower()
            return attrs.get(name) if name else None

        groups_val = get("groups") or []
        groups_val = groups_val if isinstance(groups_val, (list, tuple)) else [groups_val]
        uid_name = (cfg.attributes.get("user_id") or "").lower()
        user_id = _guid(raw.get(uid_name) or attrs.get(uid_name)) if uid_name else ""
        upn = str(_first(get("upn")) or "")
        domain = cfg.domain or (upn.rpartition("@")[2] if "@" in upn else suffix or cfg.upn_suffix)
        return {
            "username": str(_first(get("username")) or username), "user_id": user_id,
            "email": str(_first(get("email")) or ""), "display_name": str(_first(get("display_name")) or ""),
            "domain": domain, "department": str(_first(get("department")) or ""),
            "title": str(_first(get("title")) or ""),
            "groups": [g for g in (cn_of(x.decode("utf-8", "replace") if isinstance(x, bytes) else x)
                                   for x in groups_val) if g],
        }


# ===================================================================
# OpenID Connect (Microsoft Entra ID, Okta, ADFS, Keycloak...)
# ===================================================================

class TokenError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _b64u(data: str) -> bytes:
    data = str(data or "")
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


_JWT_ALGS = {"RS256": ("RSA", "SHA256"), "RS384": ("RSA", "SHA384"), "RS512": ("RSA", "SHA512"),
             "PS256": ("PSS", "SHA256"), "ES256": ("EC", "SHA256"), "ES384": ("EC", "SHA384")}
_EC_CURVES = {"ES256": ("P-256", 32), "ES384": ("P-384", 48)}


def _jwk_key(jwks: dict, kid, alg: str):
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    family = _JWT_ALGS[alg][0]
    kty = "EC" if family == "EC" else "RSA"
    keys = [k for k in (jwks or {}).get("keys") or [] if isinstance(k, dict) and k.get("kty") == kty
            and k.get("use", "sig") == "sig" and k.get("alg", alg) == alg]
    if kid is not None:
        keys = [k for k in keys if k.get("kid") == kid]
    if len(keys) != 1:
        raise TokenError("unknown_key")
    k = keys[0]
    try:
        if kty == "RSA":
            n, e = int.from_bytes(_b64u(k["n"]), "big"), int.from_bytes(_b64u(k["e"]), "big")
            if n.bit_length() < 2048:
                raise TokenError("weak_key")
            return rsa.RSAPublicNumbers(e, n).public_key()
        crv, _ = _EC_CURVES[alg]
        if k.get("crv") != crv:
            raise TokenError("unknown_key")
        curve = ec.SECP256R1() if crv == "P-256" else ec.SECP384R1()
        x, y = int.from_bytes(_b64u(k["x"]), "big"), int.from_bytes(_b64u(k["y"]), "big")
        return ec.EllipticCurvePublicNumbers(x, y, curve).public_key()
    except (KeyError, ValueError, TypeError) as exc:
        raise TokenError("bad_key") from exc


def _verify_signature(key, alg: str, signed: bytes, sig: bytes) -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    family, hname = _JWT_ALGS[alg]
    h = getattr(hashes, hname)()
    try:
        if family == "RSA":
            key.verify(sig, signed, padding.PKCS1v15(), h)
        elif family == "PSS":
            key.verify(sig, signed, padding.PSS(padding.MGF1(h), h.digest_size), h)
        else:
            size = _EC_CURVES[alg][1]
            if len(sig) != 2 * size:
                raise TokenError("bad_signature")
            r, s = int.from_bytes(sig[:size], "big"), int.from_bytes(sig[size:], "big")
            key.verify(encode_dss_signature(r, s), signed, ec.ECDSA(h))
    except InvalidSignature as exc:
        raise TokenError("bad_signature") from exc


def _check_claims(claims: dict, *, issuer: str, audience: str, nonce: str, now: float, leeway: float,
                  tenant: str = "") -> None:
    if str(claims.get("iss", "")).rstrip("/") != issuer.rstrip("/"):
        raise TokenError("wrong_issuer")
    aud = claims.get("aud")
    auds = aud if isinstance(aud, list) else [aud]
    if audience not in auds or (len(auds) > 1 and claims.get("azp") != audience):
        raise TokenError("wrong_audience")
    for name in ("exp", "iat"):
        if not isinstance(claims.get(name), (int, float)):
            raise TokenError(f"missing_{name}")
    if claims["exp"] < now - leeway:
        raise TokenError("expired")
    if claims["iat"] > now + leeway or (isinstance(claims.get("nbf"), (int, float)) and claims["nbf"] > now + leeway):
        raise TokenError("not_yet_valid")
    if not nonce or not hmac.compare_digest(str(claims.get("nonce", "")).encode(), nonce.encode()):
        raise TokenError("wrong_nonce")
    if tenant and str(claims.get("tid", "")).lower() != tenant.lower():
        raise TokenError("wrong_tenant")
    if not claims.get("sub"):
        raise TokenError("missing_sub")


def verify_id_token(token: str, jwks: dict, *, issuer: str, audience: str, nonce: str, now: float | None = None,
                    leeway: float = 120.0, tenant: str = "") -> dict:
    """Verify an OpenID Connect ID token (signature from the JWKS, then iss,
    aud/azp, exp/nbf/iat, nonce and optionally Entra's tid). Returns claims."""
    parts = str(token or "").split(".")
    if len(parts) != 3:
        raise TokenError("malformed")
    try:
        header, claims, sig = json.loads(_b64u(parts[0])), json.loads(_b64u(parts[1])), _b64u(parts[2])
    except (ValueError, UnicodeDecodeError) as exc:
        raise TokenError("malformed") from exc
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise TokenError("malformed")
    alg = header.get("alg")
    if alg not in _JWT_ALGS:
        raise TokenError("unsupported_alg")
    key = _jwk_key(jwks, header.get("kid"), alg)
    _verify_signature(key, alg, f"{parts[0]}.{parts[1]}".encode("ascii"), sig)
    _check_claims(claims, issuer=issuer, audience=audience, nonce=nonce,
                  now=time.time() if now is None else now, leeway=leeway, tenant=tenant)
    return claims


GRAPH = "https://graph.microsoft.com/v1.0"


class OidcClient:
    """Authorization code flow with PKCE; ID tokens verified locally."""

    name = "oidc"
    CACHE_SECONDS = 3600.0

    def __init__(self, cfg, transport=None, clock=time.time):
        self.cfg = cfg
        self.transport = transport
        self.clock = clock
        self._metadata: tuple[float, dict] | None = None
        self._jwks: tuple[float, dict] | None = None
        self._lock = threading.Lock()

    @property
    def configured(self) -> bool:
        return bool(self.cfg.issuer and self.cfg.client_id)

    def _http(self):
        import httpx

        return httpx.Client(transport=self.transport, timeout=10.0, follow_redirects=False)

    @staticmethod
    def _secure_url(url: str) -> bool:
        u = urlsplit(str(url or ""))
        return u.scheme == "https" or (u.scheme == "http" and _is_loopback(u.hostname or ""))

    def metadata(self) -> dict:
        with self._lock:
            if self._metadata and self.clock() - self._metadata[0] < self.CACHE_SECONDS:
                return self._metadata[1]
        issuer = self.cfg.issuer.rstrip("/")
        with self._http() as c:
            r = c.get(issuer + "/.well-known/openid-configuration")
        if r.status_code != 200:
            raise TokenError("discovery_failed")
        md = r.json()
        if str(md.get("issuer", "")).rstrip("/") != issuer:
            raise TokenError("issuer_mismatch")
        for k in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            if not self._secure_url(md.get(k)):
                raise TokenError("insecure_endpoint")
        with self._lock:
            self._metadata = (self.clock(), md)
        return md

    def jwks(self, refresh: bool = False) -> dict:
        with self._lock:
            cached = self._jwks
        if cached and not refresh and self.clock() - cached[0] < self.CACHE_SECONDS:
            return cached[1]
        if cached and refresh and self.clock() - cached[0] < 60:
            return cached[1]  # don't let bad tokens hammer the IdP
        with self._http() as c:
            r = c.get(self.metadata()["jwks_uri"])
        if r.status_code != 200:
            raise TokenError("jwks_failed")
        keys = r.json()
        with self._lock:
            self._jwks = (self.clock(), keys)
        return keys

    def authorization_url(self, redirect_uri: str, state: str, nonce: str, challenge: str) -> str:
        endpoint = self.metadata()["authorization_endpoint"]
        query = urlencode({
            "response_type": "code", "client_id": self.cfg.client_id, "redirect_uri": redirect_uri,
            "scope": " ".join(self.cfg.scopes or ["openid"]), "state": state, "nonce": nonce,
            "code_challenge": challenge, "code_challenge_method": "S256", "response_mode": "query",
        })
        return endpoint + ("&" if "?" in endpoint else "?") + query

    def exchange(self, code: str, redirect_uri: str, verifier: str) -> dict:
        data = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri,
                "client_id": self.cfg.client_id, "code_verifier": verifier}
        if self.cfg.client_secret:
            data["client_secret"] = self.cfg.client_secret
        with self._http() as c:
            r = c.post(self.metadata()["token_endpoint"], data=data, headers={"Accept": "application/json"})
        if r.status_code != 200:
            raise TokenError("token_exchange_failed")
        tokens = r.json()
        if not isinstance(tokens, dict) or not tokens.get("id_token"):
            raise TokenError("no_id_token")
        return tokens

    def validate(self, id_token: str, nonce: str) -> dict:
        kwargs = dict(issuer=self.cfg.issuer, audience=self.cfg.client_id, nonce=nonce, now=self.clock(),
                      tenant=self.cfg.tenant_id)
        try:
            return verify_id_token(id_token, self.jwks(), **kwargs)
        except TokenError as e:
            if e.code != "unknown_key":
                raise
        return verify_id_token(id_token, self.jwks(refresh=True), **kwargs)  # keys rotated

    def identity(self, claims: dict) -> dict:
        m = self.cfg.claims

        def claim(field):
            name = m.get(field) or ""
            return claims.get(name) if name else None

        username = str(claim("username") or claims.get("upn") or claims.get("email") or claims.get("sub") or "")
        email = str(claim("email") or claims.get("upn") or (username if "@" in username else ""))
        groups = claim("groups") or []
        local = username.partition("@")[0] if "@" in username else username
        domain = self.cfg.domain or str(claim("domain") or "")
        return {
            "username": username, "user_id": str(claim("user_id") or claims.get("oid") or claims.get("sub") or ""),
            "email": email, "display_name": str(claim("display_name") or ""), "domain": domain,
            "department": str(claim("department") or ""), "title": str(claim("title") or ""),
            "groups": [str(g) for g in (groups if isinstance(groups, list) else [groups])][:500],
            "whoami": _whoami(self.cfg.domain, local) if self.cfg.domain else username,
        }

    def enrich(self, identity: dict) -> dict:
        """Microsoft Graph: department, job title, mail and group names."""
        oid = identity.get("user_id")
        if not oid or not re.fullmatch(r"[0-9a-fA-F-]{36}", oid):
            return identity
        with self._http() as c:
            r = c.post(self.metadata()["token_endpoint"], data={
                "grant_type": "client_credentials", "client_id": self.cfg.client_id,
                "client_secret": self.cfg.client_secret, "scope": "https://graph.microsoft.com/.default"})
            if r.status_code != 200:
                raise TokenError("graph_token_failed")
            auth = {"Authorization": "Bearer " + r.json().get("access_token", "")}
            u = c.get(f"{GRAPH}/users/{oid}", params={"$select": "department,jobTitle,mail"}, headers=auth)
            g = c.get(f"{GRAPH}/users/{oid}/memberOf", params={"$select": "displayName", "$top": "100"}, headers=auth)
        out = dict(identity)
        if u.status_code == 200:
            info = u.json()
            out["department"] = info.get("department") or out.get("department", "")
            out["title"] = info.get("jobTitle") or out.get("title", "")
            out["email"] = info.get("mail") or out.get("email", "")
        if g.status_code == 200:
            names = [x.get("displayName") for x in g.json().get("value", []) if x.get("displayName")]
            if names:
                out["groups"] = names
        return out


# ===================================================================
# The resolver
# ===================================================================

SESSIONS_FILE = "identity_sessions.enc"
_MAX_CACHE = 10000
_MAX_PENDING = 2000
_PENDING_TTL = 600.0
_CSRF_TTL = 900.0


class IdentityResolver:
    """Who is behind each request, verified by the proxy itself.

    Resolution order for a flow: (1) the identity bound to the client
    connection by proxy authentication; (2) a portal or SSO session bound to
    the source IP; (3) nothing: unverified, with device context only.
    """

    def __init__(self, cfg, settings=None, registry: IdentityRegistry | None = None, audit=None,
                 clock=time.time, ldap_connect=None, oidc_transport=None):
        self.cfg = cfg
        self.registry = registry
        self._audit_cb = audit
        self.clock = clock
        self.file = settings.file(SESSIONS_FILE) if settings is not None else None
        self._lock = threading.RLock()
        self._salt = os.urandom(16)
        self._conns: dict = {}
        self._conn_creds: dict = {}
        self._sessions: dict[str, dict] = {}
        self._cache: dict[str, tuple[dict, float]] = {}
        self._failures: dict[str, deque] = {}
        self._locked: dict[str, float] = {}
        self._csrf: dict[str, tuple[str, float]] = {}
        self._pending: dict[str, dict] = {}
        self._audit_log: deque = deque(maxlen=1000)
        self.counters: Counter = Counter()
        self.local = LocalDirectory(cfg.local_users)
        self.ldap = LdapDirectory(cfg.ldap, connect=ldap_connect)
        self.oidc = OidcClient(cfg.oidc, transport=oidc_transport, clock=clock)
        self._load()

    # ------------------------------------------------------------ settings

    @property
    def enabled(self) -> bool:
        return bool(self.cfg.enabled)

    @property
    def proxy_auth_enabled(self) -> bool:
        return self.enabled and self.cfg.proxy_auth != "off"

    @property
    def require_identity(self) -> bool:
        return self.enabled and bool(self.cfg.require_identity)

    @property
    def portal_methods(self) -> list[str]:
        if not self.enabled:
            return []
        return [m for m in dict.fromkeys(self.cfg.portal_login) if m != "oidc" or self.oidc.configured]

    @property
    def ttl(self) -> float:
        return self.cfg.session_ttl_minutes * 60.0

    # --------------------------------------------------------------- audit

    def audit(self, action: str, user: str = "", src: str = "", outcome: str = "success", **fields) -> None:
        rec = {"ts": self.clock(), "action": action, "user": user, "src": src, "outcome": outcome,
               **{k: v for k, v in fields.items() if v not in (None, "")}}
        self._audit_log.appendleft(rec)
        logger.info("identity_audit", extra={"identity_audit": rec})
        if self._audit_cb is not None:
            try:
                self._audit_cb(action, user=user, src=src, outcome=outcome, **fields)
            except Exception as e:
                logger.warning("identity audit forwarding failed", extra={"error": type(e).__name__})

    def audit_log(self, limit: int = 200) -> list[dict]:
        return [dict(r) for r in list(self._audit_log)[:limit]]

    # ------------------------------------------------------------- context

    def _host(self, ip: str) -> str:
        if self.registry is None or not ip:
            return ""
        try:
            return self.registry.lookup(ip).get("host", "")
        except Exception:
            return ""

    def _device(self, ip: str) -> str:
        if self.registry is None or not ip:
            return ""
        try:
            return self.registry.device(ip)
        except Exception:
            return ""

    # ----------------------------------------------------- rate limiting

    def _keys(self, ip: str, username: str) -> list[str]:
        keys = [f"ip:{ip}"] if ip else []
        if username:
            keys.append(f"user:{username.lower()}")
        return keys

    def is_locked(self, ip: str, username: str = "") -> bool:
        now = self.clock()
        with self._lock:
            for key in self._keys(ip, username):
                until = self._locked.get(key)
                if until and until > now:
                    return True
                if until:
                    self._locked.pop(key, None)
        return False

    def _fail(self, ip: str, username: str, channel: str, reason: str) -> None:
        now = self.clock()
        window = self.cfg.lockout_seconds
        locked = []
        with self._lock:
            self.counters["auth_failures"] += 1
            for key in self._keys(ip, username):
                q = self._failures.setdefault(key, deque())
                while q and q[0] < now - window:
                    q.popleft()
                q.append(now)
                if len(q) >= self.cfg.max_failures and self._locked.get(key, 0) <= now:
                    self._locked[key] = now + window
                    q.clear()
                    locked.append(key)
            if len(self._failures) > _MAX_CACHE:
                for key in [k for k, q in self._failures.items() if not q or q[-1] < now - window]:
                    self._failures.pop(key, None)
        self.audit(channel, user=username[:100], src=ip, outcome="failure", reason=reason)
        for key in locked:
            self.counters["lockouts"] += 1
            self.audit(f"{channel}_lockout", user=username[:100], src=ip, outcome="failure",
                       locked=key.partition(":")[0], seconds=window)

    def _succeeded(self, ip: str, username: str) -> None:
        with self._lock:
            for key in self._keys(ip, username):
                self._failures.pop(key, None)

    # --------------------------------------------------------- credentials

    def _digest(self, login: str, password: str) -> str:
        return hashlib.sha256(self._salt + login.lower().encode("utf-8") + b"\0" + password.encode("utf-8")).hexdigest()

    def _directory(self, provider: str):
        return self.ldap if provider == "ldap" else self.local

    def verify_credentials(self, login: str, password: str, ip: str, provider: str,
                           channel: str = "proxy_auth") -> tuple[dict | None, str]:
        """Check a login/password against `provider` (local|ldap). Returns
        (directory attributes, "ok") or (None, bad_credentials|locked|error)."""
        ip = _canon(ip)
        parts = split_login(login)
        username = parts[0] if parts else ""
        if self.is_locked(ip, username):
            self.counters["locked_attempts"] += 1
            return None, "locked"
        if parts is None:
            self._fail(ip, "", channel, "invalid_login")
            return None, "bad_credentials"
        digest = self._digest(f"{provider}:{login}", password)
        now = self.clock()
        with self._lock:
            cached = self._cache.get(digest)
        if cached and cached[1] > now:
            return dict(cached[0]), "ok"
        try:
            base = self._directory(provider).authenticate(username, parts[1], parts[2], password)
        except AuthError as e:
            self.counters["directory_errors"] += 1
            self.audit(channel, user=username[:100], src=ip, outcome="failure", reason=e.code)
            return None, "error"
        except Exception as e:
            self.counters["directory_errors"] += 1
            logger.warning("identity directory check failed", extra={"error": type(e).__name__})
            self.audit(channel, user=username[:100], src=ip, outcome="failure", reason="directory_error")
            return None, "error"
        if base is None:
            self._fail(ip, username, channel, "bad_credentials")
            return None, "bad_credentials"
        base = dict(base, provider=provider)
        self._succeeded(ip, username)
        if self.cfg.credential_cache_seconds:
            with self._lock:
                if len(self._cache) >= _MAX_CACHE:
                    self._cache = {k: v for k, v in self._cache.items() if v[1] > now}
                    if len(self._cache) >= _MAX_CACHE:
                        self._cache.clear()
                self._cache[digest] = (dict(base), now + self.cfg.credential_cache_seconds)
        return base, "ok"

    def _make_identity(self, base: dict, ip: str, method: str, ttl: float | None = None) -> dict:
        now = self.clock()
        ident = {k: str(base.get(k) or "") for k in _BASE_KEYS if base.get(k)}
        ident["whoami"] = base.get("whoami") or _whoami(base.get("domain", ""), base.get("username", ""),
                                                        base.get("email", ""))
        ident.update(
            groups=[str(g) for g in (base.get("groups") or [])][:500], source_ip=ip, hostname=self._host(ip),
            device_id=self._device(ip), session_id=secrets.token_urlsafe(18), auth_method=method,
            provider=base.get("provider") or method.rpartition("_")[2], verified=method in AUTH_METHODS,
            verified_at=now, expires=now + (self.ttl if ttl is None else ttl),
        )
        return ident

    # ------------------------------------------------------ proxy auth

    def authenticate_proxy(self, header: str, conn_id, ip: str) -> tuple[dict | None, str]:
        """Verify a Proxy-Authorization header and bind the identity to the
        client connection. Returns (identity, "ok") or (None, reason)."""
        ip = _canon(ip)
        creds = parse_basic(header)
        if creds is None:
            self._fail(ip, "", "proxy_auth", "unsupported_scheme")
            return None, "unsupported"
        login, password = creds
        digest = self._digest("conn:" + login, password)
        now = self.clock()
        with self._lock:
            current = self._conns.get(conn_id) if conn_id is not None else None
            same = current is not None and self._conn_creds.get(conn_id) == digest
        if same and now < current["verified_at"] + max(self.cfg.credential_cache_seconds, 60):
            return dict(current), "ok"
        base, status = self.verify_credentials(login, password, ip, self.cfg.proxy_auth)
        if base is None:
            if current is not None:
                # Never keep the old identity on a connection whose credentials now fail.
                self.release_connection(conn_id, reason="credentials_failed")
            return None, status
        identity = self._make_identity(base, ip, f"proxy_basic_{self.cfg.proxy_auth}")
        if same:
            identity["session_id"] = current["session_id"]
        if conn_id is None:
            return identity, "ok"
        with self._lock:
            old = self._conns.get(conn_id)
            self._conns[conn_id], self._conn_creds[conn_id] = identity, digest
        if old is not None and principal(old) != principal(identity):
            self.counters["identity_changes"] += 1
            self.audit("identity_change", user=identity["whoami"], src=ip, previous=old.get("whoami"),
                       method=identity["auth_method"], channel="proxy_connection")
        elif old is None:
            self.counters["auth_success"] += 1
            self.audit("proxy_auth", user=identity["whoami"], src=ip, method=identity["auth_method"],
                       sessionId=identity["session_id"])
        return dict(identity), "ok"

    def release_connection(self, conn_id, reason: str = "disconnected") -> None:
        with self._lock:
            old = self._conns.pop(conn_id, None)
            self._conn_creds.pop(conn_id, None)
        if old is not None and reason != "disconnected":
            self.audit("identity_unbound", user=old.get("whoami", ""), src=old.get("source_ip", ""), reason=reason)

    # ----------------------------------------------------- portal sessions

    def _load(self) -> None:
        if self.file is None:
            return
        try:
            data = self.file.load().get("sessions") or {}
        except Exception:
            data = {}
        now = self.clock()
        self._sessions = {ip: dict(s) for ip, s in data.items() if isinstance(s, dict) and s.get("expires", 0) > now}

    def _save(self) -> None:
        if self.file is None:
            return
        with self._lock:
            data = {"sessions": {ip: dict(s) for ip, s in self._sessions.items()}}
        try:
            self.file.save(data)
        except Exception as e:
            logger.warning("identity sessions not saved", extra={"error": type(e).__name__})

    def session_for(self, ip: str) -> dict | None:
        """The active portal/SSO session of this source IP, if any."""
        ip = _canon(ip)
        now = self.clock()
        with self._lock:
            s = self._sessions.get(ip)
            if s is None:
                return None
            if s.get("expires", 0) > now:
                return dict(s)
            self._sessions.pop(ip, None)
        self.counters["sessions_expired"] += 1
        self.audit("identity_session_expired", user=s.get("whoami", ""), src=ip, sessionId=s.get("session_id"))
        self._save()
        return None

    def bind_session(self, ip: str, base: dict, method: str) -> dict:
        ip = _canon(ip)
        identity = self._make_identity(base, ip, method)
        with self._lock:
            old = self._sessions.get(ip)
            self._sessions[ip] = identity
        self.counters["signins"] += 1
        if old is not None and old.get("expires", 0) > self.clock() and principal(old) != principal(identity):
            self.counters["identity_changes"] += 1
            self.audit("identity_change", user=identity["whoami"], src=ip, previous=old.get("whoami"),
                       method=method, channel="portal_session")
        self.audit("identity_signin", user=identity["whoami"], src=ip, method=method,
                   sessionId=identity["session_id"])
        self._save()
        return dict(identity)

    def portal_signin(self, login: str, password: str, method: str, ip: str) -> tuple[dict | None, str]:
        """Password sign-in on the portal (local or ldap)."""
        ip = _canon(ip)
        if method not in ("local", "ldap") or method not in self.portal_methods:
            return None, "method_disabled"
        base, status = self.verify_credentials(login, password, ip, method, channel="identity_signin")
        if base is None:
            self.counters["signin_failures"] += 1
            return None, status
        return self.bind_session(ip, base, f"portal_{method}"), "ok"

    def signout(self, ip: str, actor: str = "", reason: str = "user") -> bool:
        ip = _canon(ip)
        with self._lock:
            old = self._sessions.pop(ip, None)
        if old is None:
            return False
        self.counters["signouts"] += 1
        self.audit("identity_signout", user=old.get("whoami", ""), src=ip, by=actor, reason=reason,
                   sessionId=old.get("session_id"))
        self._save()
        return True

    # ------------------------------------------------------------- OIDC

    def begin_oidc(self, ip: str, redirect_uri: str) -> str:
        """The IdP authorize URL for this computer (state, nonce, PKCE S256)."""
        if "oidc" not in self.portal_methods:
            raise TokenError("method_disabled")
        state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
        challenge = b64url(hashlib.sha256(verifier.encode("ascii")).digest())
        now = self.clock()
        with self._lock:
            if len(self._pending) >= _MAX_PENDING:
                self._pending = {k: v for k, v in self._pending.items() if v["expires"] > now}
                if len(self._pending) >= _MAX_PENDING:
                    self._pending.pop(next(iter(self._pending)))
            self._pending[state] = {"ip": _canon(ip), "nonce": nonce, "verifier": verifier,
                                    "redirect_uri": redirect_uri, "expires": now + _PENDING_TTL}
        return self.oidc.authorization_url(redirect_uri, state, nonce, challenge)

    def finish_oidc(self, ip: str, state: str, code: str, error: str = "") -> tuple[dict | None, str]:
        ip = _canon(ip)
        with self._lock:
            pending = self._pending.pop(state or "", None)
        if pending is None or pending["expires"] < self.clock():
            return self._sso_failed(ip, "invalid_state")
        if pending["ip"] != ip:
            return self._sso_failed(ip, "ip_mismatch")
        if error or not code:
            return self._sso_failed(ip, "idp_error")
        try:
            tokens = self.oidc.exchange(code, pending["redirect_uri"], pending["verifier"])
            claims = self.oidc.validate(tokens["id_token"], pending["nonce"])
        except TokenError as e:
            return self._sso_failed(ip, e.code)
        except Exception as e:
            logger.warning("SSO sign-in failed", extra={"error": type(e).__name__})
            return self._sso_failed(ip, "idp_unreachable")
        base = dict(self.oidc.identity(claims), provider="oidc")
        if self.cfg.oidc.graph_enrichment:
            try:
                base = self.oidc.enrich(base)
            except Exception as e:
                logger.warning("Microsoft Graph enrichment failed", extra={"error": type(e).__name__})
        return self.bind_session(ip, base, "sso_oidc"), "ok"

    def _sso_failed(self, ip: str, reason: str) -> tuple[None, str]:
        self.counters["signin_failures"] += 1
        self._fail(ip, "", "identity_signin", reason)
        return None, reason

    # ------------------------------------------------------------- CSRF

    def issue_csrf(self, ip: str) -> str:
        token = secrets.token_urlsafe(24)
        now = self.clock()
        with self._lock:
            if len(self._csrf) >= _MAX_PENDING:
                self._csrf = {k: v for k, v in self._csrf.items() if v[1] > now}
                if len(self._csrf) >= _MAX_PENDING:
                    self._csrf.pop(next(iter(self._csrf)))
            self._csrf[token] = (_canon(ip), now + _CSRF_TTL)
        return token

    def check_csrf(self, ip: str, token: str) -> bool:
        """Single use, and only from the computer the form was served to."""
        with self._lock:
            entry = self._csrf.pop(str(token or ""), None)
        return entry is not None and entry[0] == _canon(ip) and entry[1] > self.clock()

    # ------------------------------------------------------- per request

    def resolve(self, conn_id, ip: str) -> dict:
        """The identity for a request: connection-bound, else the IP's portal
        session, else an unverified record with device context only."""
        ip = _canon(ip)
        with self._lock:
            ident = self._conns.get(conn_id) if conn_id is not None else None
            ident = dict(ident) if ident is not None else None
        if ident is None:
            ident = self.session_for(ip)
        host, device = self._host(ip), self._device(ip)
        if ident is None:
            return {"source_ip": ip, "hostname": host, "device_id": device, "verified": False}
        ident["groups"] = list(ident.get("groups") or [])
        ident.update(source_ip=ip, hostname=host or ident.get("hostname", ""),
                     device_id=device or ident.get("device_id", ""))
        return ident

    def ignored_headers(self, headers) -> list[str]:
        """Client identity headers present on a request (never trusted)."""
        wanted = {h.lower() for h in self.cfg.client_identity_headers}
        seen: dict[str, str] = {}
        for name in headers.keys():
            if name.lower() in wanted:
                seen.setdefault(name.lower(), name)
        return sorted(seen.values(), key=str.lower)

    def note_request(self, identity: dict | None, ignored: list[str] | None = None) -> None:
        with self._lock:
            self.counters["requests_verified" if identity and identity.get("verified") else "requests_unverified"] += 1
            if ignored:
                self.counters["identity_headers_ignored"] += 1
                self.counters["identity_header_values_ignored"] += len(ignored)

    # ------------------------------------------------------ dashboard API

    @staticmethod
    def _public(identity: dict, kind: str, ip: str) -> dict:
        out = {k: identity.get(k) for k in IDENTITY_KEYS if k in identity}
        p = principal(identity)
        out.update(kind=kind, ip=ip, user_key=("u:" + p) if p else "")
        return out

    def active_sessions(self) -> list[dict]:
        """Portal/SSO sessions and proxy-authenticated users (one row per
        user and source IP, with the number of open connections)."""
        now = self.clock()
        with self._lock:
            sessions = [(ip, dict(s)) for ip, s in self._sessions.items() if s.get("expires", 0) > now]
            conns = [dict(c) for c in self._conns.values()]
        rows = [self._public(s, "portal", ip) for ip, s in sessions]
        grouped: dict[tuple, dict] = {}
        for c in conns:
            key = (principal(c), c.get("source_ip", ""))
            row = grouped.get(key)
            if row is None:
                grouped[key] = row = self._public(c, "proxy", c.get("source_ip", ""))
                row["connections"] = 0
            row["connections"] += 1
            row["verified_at"] = max(row.get("verified_at") or 0, c.get("verified_at") or 0)
        rows += list(grouped.values())
        rows.sort(key=lambda r: r.get("verified_at") or 0, reverse=True)
        return rows

    def lookup_user(self, key: str) -> dict | None:
        """The most recent active identity for a user_key ("u:...")."""
        key = str(key or "").strip().lower()
        for row in self.active_sessions():
            if row.get("user_key") == key:
                return row
        return None

    def stats(self) -> dict:
        now = self.clock()
        with self._lock:
            out = dict(self.counters)
            out["active_sessions"] = sum(1 for s in self._sessions.values() if s.get("expires", 0) > now)
            out["bound_connections"] = len(self._conns)
            out["locked"] = sum(1 for until in self._locked.values() if until > now)
        for k in ("requests_verified", "requests_unverified", "auth_success", "auth_failures", "lockouts",
                  "identity_headers_ignored", "signins", "signin_failures", "signouts", "identity_changes"):
            out.setdefault(k, 0)
        out.update(proxy_auth=self.cfg.proxy_auth if self.enabled else "off", portal_login=self.portal_methods,
                   require_identity=self.require_identity)
        return out


def _cli(argv: list[str] | None = None) -> int:
    import argparse
    import getpass

    parser = argparse.ArgumentParser(prog="python -m src.dual.identity")
    parser.add_argument("command", choices=["hash-password"])
    parser.parse_args(argv)
    first = getpass.getpass("Password: ")
    if not first or first != getpass.getpass("Repeat password: "):
        print("Passwords are empty or don't match.")
        return 1
    print(hash_password(first))
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())

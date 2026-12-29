"""Built-in SMTP relay: outgoing mail is inspected before it leaves.

Mail clients and servers send to this relay (dual.smtp, default
127.0.0.1:2525). Each message goes through the same pipeline as a web
request: subject, text and HTML bodies and every attachment become a
synthetic request (DualRuntime.inspect_content), so documents, archives and
the other content handlers apply to mail too. Then, by decision:

* allowed           -> relayed unchanged
* sensitive         -> per dual.smtp.on_sensitive: encrypted (body and
                       attachments in an AES-256 ZIP; the password goes to the
                       sender only, in a separate message), masked, rejected
                       with 550 5.7.1, or only alerted
* policy block      -> rejected with 550 5.7.1 (respect_block)
* review            -> held in an encrypted quarantine until an
                       administrator releases or discards it

Delivery uses a smarthost or direct MX delivery, through a small persistent
(encrypted) queue with retries, and bounces to the sender on permanent
failure.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import html
import io
import ipaddress
import logging
import os
import re
import secrets
import smtplib
import socket
import ssl
import threading
import time
import uuid
from dataclasses import dataclass, field
from email import policy as email_policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import collapse_rfc2231_value, formatdate, getaddresses, make_msgid, parseaddr
from html.parser import HTMLParser

from src.dual.models import Action

logger = logging.getLogger("dual_dlp")

PASSWORD_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"  # nosec B105 - not a credential
ZIP_NAME = "protected-message.zip"


class RelayConfigError(ValueError):
    """The relay configuration is unsafe or incomplete."""


class QueueFull(RuntimeError):
    pass


# ---------------------------------------------------------------- parsing


class _TextExtractor(HTMLParser):
    _SKIP = {"script", "style", "head", "title"}
    _BREAK = {"br", "p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "table", "blockquote"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in self._SKIP:
            self._skip += 1
        elif tag in self._BREAK:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in self._SKIP and self._skip:
            self._skip -= 1
        elif tag in self._BREAK:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)


def html_to_text(markup: str) -> str:
    parser = _TextExtractor()
    try:
        parser.feed(markup)
        parser.close()
    except Exception:
        return re.sub(r"<[^>]+>", " ", markup)
    text = "".join(parser.parts)
    return re.sub(r"\n{3,}", "\n\n", re.sub(r"[ \t]+", " ", text)).strip()


@dataclass
class ParsedMail:
    message: EmailMessage
    subject: str
    sender: str
    # (kind, text, part): kind is "plain" or "html"; for html, text is the readable text
    bodies: list[tuple[str, str, EmailMessage]] = field(default_factory=list)
    attachments: list[tuple[str, bytes]] = field(default_factory=list)
    subject_segment: str | None = None


def _part_text(part: EmailMessage) -> str:
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content
    except Exception:
        logger.debug("Falling back to raw payload decoding for a MIME part", exc_info=True)
    payload = part.get_payload(decode=True) or b""
    return payload.decode(part.get_content_charset() or "utf-8", "replace") if isinstance(payload, bytes) else ""


def _attachment_name(part: EmailMessage, index: int) -> str:
    try:
        name = part.get_filename()
    except Exception:
        name = None
    if name:
        return name
    ext = {"text/html": ".html", "text/plain": ".txt", "message/rfc822": ".eml"}.get(part.get_content_type(), ".bin")
    return f"attachment{index}{ext}"


def parse_mail(raw: bytes) -> ParsedMail:
    msg = BytesParser(policy=email_policy.default).parsebytes(raw)
    parsed = ParsedMail(msg, str(msg.get("Subject", "") or ""), parseaddr(str(msg.get("From", "") or ""))[1])
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        is_file = part.get_content_disposition() == "attachment" or bool(part.get_filename())
        if not is_file and ctype == "text/plain":
            parsed.bodies.append(("plain", _part_text(part), part))
        elif not is_file and ctype == "text/html":
            parsed.bodies.append(("html", html_to_text(_part_text(part)), part))
        else:
            data = part.get_payload(decode=True)
            if data is None:
                data = part.as_bytes()
            parsed.attachments.append((_attachment_name(part, len(parsed.attachments) + 1), data))
    return parsed


# Machine-added routing and structure headers; long base64 signatures in them
# would only produce false positives.
_UNSCANNED_HEADERS = frozenset({
    "subject", "received", "received-spf", "dkim-signature", "authentication-results", "return-path",
    "mime-version", "content-transfer-encoding", "date", "message-id", "in-reply-to", "references",
})
_ADDRESS_HEADERS = frozenset({"from", "to", "cc", "bcc", "reply-to", "sender", "resent-from", "resent-to"})


def header_texts(message: EmailMessage) -> list[tuple[str, str]]:
    """Header text a sender controls, from the message and each MIME part:
    display names of address headers and the value of every other header.
    The addresses themselves are routing data, not content."""
    lines: list[str] = []
    for part in message.walk():
        for name, value in part.items():
            key = name.lower()
            if key in _UNSCANNED_HEADERS or key.startswith("arc-"):
                continue
            try:
                text = str(value)
            except Exception:
                text = ""
            if key in _ADDRESS_HEADERS:
                text = " ".join(n for n, _ in getaddresses([text]) if n)
            elif key in ("content-type", "content-disposition"):
                # Only the sender-chosen names; the boundary is random digits.
                params = part.get_params(header=name) or []
                text = " ".join(collapse_rfc2231_value(v) for k, v in params[1:] if k.lower() in ("name", "filename"))
            if text.strip():
                lines.append(f"{name}: {text}")
    return [("headers", "\n".join(lines))] if lines else []


def domain_of(address: str) -> str:
    return address.rpartition("@")[2].strip().strip(">").lower()


def _is_internal(address: str, internal: set[str]) -> bool:
    domain = domain_of(address)
    return any(domain == d or domain.endswith("." + d) for d in internal)


def _safe_filename(name: str, used: set[str]) -> str:
    base = re.sub(r'[\x00-\x1f<>:"/\\|?*]', "_", os.path.basename(name.replace("\\", "/"))).strip(" .") or "file"
    candidate, n = base, 1
    while candidate.lower() in used:
        stem, dot, ext = base.rpartition(".")
        candidate = f"{stem or base}-{n}{dot}{ext}" if stem else f"{base}-{n}"
        n += 1
    used.add(candidate.lower())
    return candidate


def new_password(length: int = 16) -> str:
    return "".join(secrets.choice(PASSWORD_ALPHABET) for _ in range(length))


def encrypted_zip(parsed: ParsedMail, password: str) -> bytes:
    """AES-256 (WinZip AE-2) ZIP with the message text and attachments."""
    import pyzipper

    out = io.BytesIO()
    used: set[str] = set()
    with pyzipper.AESZipFile(out, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(password.encode("utf-8"))
        zf.setencryption(pyzipper.WZ_AES, nbits=256)
        header = f"Subject: {parsed.subject}\nFrom: {parsed.message.get('From', '')}\n" \
                 f"To: {parsed.message.get('To', '')}\n"
        if parsed.message.get("Cc"):
            header += f"Cc: {parsed.message.get('Cc')}\n"
        plain = [text for kind, text, _ in parsed.bodies if kind == "plain"]
        markup = [_part_text(part) for kind, _, part in parsed.bodies if kind == "html"]
        body = "\n\n".join(plain) or "\n\n".join(text for kind, text, _ in parsed.bodies if kind == "html")
        zf.writestr(_safe_filename("message.txt", used), (header + "\n" + body).encode("utf-8"))
        for i, page in enumerate(markup):
            zf.writestr(_safe_filename("message.html" if i == 0 else f"message{i + 1}.html", used),
                        page.encode("utf-8"))
        for name, data in parsed.attachments:
            zf.writestr(_safe_filename(name, used), data)
    return out.getvalue()


# ------------------------------------------------------------ composition


def _base_message(sender: str, to: str, subject: str, text: str) -> EmailMessage:
    msg = EmailMessage(policy=email_policy.SMTP)
    msg["From"] = sender
    msg["To"] = to
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=domain_of(sender) or None)
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content(text)
    return msg


def build_encrypted(parsed: ParsedMail, password: str, subject_clean: bool) -> bytes:
    sender = str(parsed.message.get("From", "") or parsed.sender)
    subject = f"[Encrypted] {parsed.subject}" if subject_clean and parsed.subject else "[Encrypted] Protected message"
    text = (
        f"This message from {parsed.sender or 'the sender'} contained sensitive information, so it was "
        "encrypted before it left the organization.\n\n"
        f"The message and its attachments are in the attached file {ZIP_NAME}, which is protected with "
        "AES-256 encryption. The sender will give you the password separately.\n\n"
        "To open it, use 7-Zip, WinZip, or another program that supports AES encrypted ZIP files, "
        "and enter the password when asked.\n"
    )
    msg = EmailMessage(policy=email_policy.SMTP)
    msg["From"] = sender
    for header in ("To", "Cc", "Reply-To", "In-Reply-To", "References"):
        if parsed.message.get(header):
            msg[header] = str(parsed.message.get(header))
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=domain_of(parsed.sender) or None)
    msg["X-BMDLP"] = "encrypted"
    msg.set_content(text)
    msg.add_attachment(encrypted_zip(parsed, password), maintype="application", subtype="zip", filename=ZIP_NAME)
    return msg.as_bytes()


def build_password_notice(notice_from: str, sender: str, recipients: list[str], subject: str,
                          password: str, reference: str) -> bytes:
    text = (
        "Your message contained sensitive information, so it was encrypted before it was sent.\n\n"
        f"Subject: {subject or '(no subject)'}\n"
        f"Recipients: {', '.join(recipients)}\n"
        f"Password: {password}\n\n"
        f"The recipients received the message as an encrypted attachment named {ZIP_NAME}. "
        "Give them this password by another channel, such as a phone call or a text message. "
        "Do not send it by email.\n\n"
        f"Reference: {reference}\n"
    )
    return _base_message(notice_from, sender, "Password for your encrypted message", text).as_bytes()


def build_notice(notice_from: str, sender: str, subject: str, text: str) -> bytes:
    return _base_message(notice_from, sender, subject, text).as_bytes()


def apply_masks(parsed: ParsedMail, masked: dict[int, str], subject_masked: str | None) -> bytes:
    """Rewrite text bodies (index into parsed.bodies) with masked text. A
    masked HTML body is replaced by its masked readable text."""
    for index, text in masked.items():
        kind, _, part = parsed.bodies[index]
        if kind == "plain":
            part.set_content(text)
        else:
            part.set_content(f"<html><body><pre>{html.escape(text)}</pre></body></html>", subtype="html")
    if subject_masked is not None:
        del parsed.message["Subject"]
        parsed.message["Subject"] = subject_masked
    parsed.message["X-BMDLP"] = "masked"
    return parsed.message.as_bytes(policy=email_policy.SMTP)


# ---------------------------------------------------------------- delivery


@dataclass
class DeliveryResult:
    delivered: list[str] = field(default_factory=list)
    temporary: dict[str, str] = field(default_factory=dict)
    permanent: dict[str, str] = field(default_factory=dict)


def _client_tls(insecure: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # nosec B501 - opportunistic or explicitly insecure
    return ctx


def _record_failure(result: DeliveryResult, rcpts, code: int, text: str) -> None:
    target = result.permanent if 500 <= code < 600 else result.temporary
    for r in rcpts:
        target[r] = f"{code} {text}"[:300]


def _send(host: str, port: int, mail_from: str, rcpts: list[str], raw: bytes, *, starttls: str,
          tls_insecure: bool, username: str | None, password: str | None, timeout: float,
          helo: str) -> DeliveryResult:
    """One SMTP transaction. starttls: "required", "opportunistic" or "off"."""
    result = DeliveryResult()
    try:
        with smtplib.SMTP(host, port, timeout=timeout, local_hostname=helo or None) as client:
            client.ehlo()
            if starttls != "off" and client.has_extn("starttls"):
                client.starttls(context=_client_tls(tls_insecure))
                client.ehlo()
            elif starttls == "required" or (username and port != 465 and not _loopback(host)):
                _record_failure(result, rcpts, 454, "next hop does not offer STARTTLS")
                return result
            if username:
                client.login(username, password or "")
            refused = client.sendmail(mail_from, rcpts, raw)
            for r, (code, text) in refused.items():
                _record_failure(result, [r], code, text.decode("utf-8", "replace") if isinstance(text, bytes) else text)
            result.delivered = [r for r in rcpts if r not in refused]
    except smtplib.SMTPRecipientsRefused as e:
        for r, (code, text) in e.recipients.items():
            _record_failure(result, [r], code, text.decode("utf-8", "replace") if isinstance(text, bytes) else str(text))
    except smtplib.SMTPResponseException as e:
        msg = e.smtp_error.decode("utf-8", "replace") if isinstance(e.smtp_error, bytes) else str(e.smtp_error)
        _record_failure(result, rcpts, e.smtp_code, msg)
    except (OSError, smtplib.SMTPException) as e:
        _record_failure(result, rcpts, 451, f"{type(e).__name__}: {e}")
    return result


def _loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host.lower() == "localhost"


def mx_hosts(domain: str) -> list[str]:
    """MX hosts by preference; the domain itself when it has none. Raises
    LookupError when the domain does not exist."""
    import dns.exception
    import dns.resolver

    try:
        answers = dns.resolver.resolve(domain, "MX", lifetime=20)
        hosts = [str(r.exchange).rstrip(".") for r in sorted(answers, key=lambda r: r.preference)]
        if hosts == [""]:  # null MX (RFC 7505): the domain accepts no mail
            raise LookupError(f"{domain} does not accept mail")
        return hosts
    except dns.resolver.NXDOMAIN as exc:
        raise LookupError(f"domain {domain} does not exist") from exc
    except dns.resolver.NoAnswer:
        return [domain]
    except dns.exception.DNSException as e:
        raise TimeoutError(f"DNS lookup for {domain} failed: {type(e).__name__}") from e


class NextHop:
    def __init__(self, cfg):
        self.cfg = cfg

    def deliver(self, mail_from: str, rcpts: list[str], raw: bytes) -> DeliveryResult:
        if self.cfg.mode == "smarthost":
            if not self.cfg.host:
                result = DeliveryResult()
                _record_failure(result, rcpts, 451, "no smarthost configured (dual.smtp.next_hop.host)")
                return result
            return self._send(self.cfg.host, self.cfg.port, mail_from, rcpts, raw,
                              "required" if self.cfg.starttls else "off", self.cfg.tls_insecure)
        return self._direct(mail_from, rcpts, raw)

    def _send(self, host, port, mail_from, rcpts, raw, starttls, insecure, login=True) -> DeliveryResult:
        return _send(host, port, mail_from, rcpts, raw, starttls=starttls, tls_insecure=insecure,
                     username=self.cfg.username if login else None,
                     password=self.cfg.password if login else None,
                     timeout=self.cfg.timeout, helo=self.cfg.helo_name or socket.getfqdn())

    def _direct(self, mail_from: str, rcpts: list[str], raw: bytes) -> DeliveryResult:
        total = DeliveryResult()
        by_domain: dict[str, list[str]] = {}
        for r in rcpts:
            by_domain.setdefault(domain_of(r), []).append(r)
        for domain, group in by_domain.items():
            try:
                hosts = mx_hosts(domain)
            except LookupError as e:
                _record_failure(total, group, 550, str(e))
                continue
            except TimeoutError as e:
                _record_failure(total, group, 451, str(e))
                continue
            for host in hosts[:5]:
                # Opportunistic STARTTLS, as between mail servers.
                res = self._send(host, self.cfg.port, mail_from, group, raw, "opportunistic", True, login=False)
                if not res.temporary or res.permanent or res.delivered:
                    break
            total.delivered += res.delivered
            total.temporary.update(res.temporary)
            total.permanent.update(res.permanent)
        return total


class DeliveryQueue:
    """Outgoing messages waiting for delivery: one encrypted file each, so a
    restart loses nothing and nothing sits on disk in clear."""

    def __init__(self, settings, cfg, hop: NextHop, notice_from: str):
        self.settings, self.cfg, self.hop, self.notice_from = settings, cfg, hop, notice_from
        self.dir = settings.dir / "mail_queue"
        self.dir.mkdir(parents=True, exist_ok=True)
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self.counters = {"delivered": 0, "deferred": 0, "bounced": 0}

    def _file(self, item_id: str):
        return self.settings.file(f"mail_queue/{item_id}.enc")

    def size(self) -> int:
        return sum(1 for _ in self.dir.glob("*.enc"))

    def enqueue(self, mail_from: str, rcpts: list[str], raw: bytes, kind: str = "mail") -> str:
        with self._lock:
            if self.size() >= self.cfg.queue_max:
                raise QueueFull("delivery queue is full")
            item_id = f"{int(time.time() * 1000)}-{uuid.uuid4().hex[:8]}"
            self._file(item_id).save({
                "id": item_id, "kind": kind, "mail_from": mail_from, "rcpts": list(rcpts),
                "raw": base64.b64encode(raw).decode("ascii"), "attempts": 0,
                "created": time.time(), "next_try": 0, "errors": {},
            })
        self._wake.set()
        return item_id

    def pending(self) -> list[dict]:
        out = []
        for path in sorted(self.dir.glob("*.enc")):
            item = self._file(path.stem).load()
            if item:
                out.append({k: v for k, v in item.items() if k != "raw"})
        return out

    def start(self) -> None:
        if self._thread is None or not self._thread.is_alive():
            self._stop.clear()
            self._thread = threading.Thread(target=self._loop, name="bmdlp-mail-delivery", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread:
            self._thread.join(timeout=10)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.process_due()
            except Exception:
                logger.exception("mail delivery loop failed")
            self._wake.wait(5)
            self._wake.clear()

    def process_due(self) -> int:
        """Try every item that is due; returns how many were attempted."""
        attempted = 0
        for path in sorted(self.dir.glob("*.enc")):
            if self._stop.is_set():
                break
            item = self._file(path.stem).load()
            if not item or item.get("next_try", 0) > time.time():
                continue
            attempted += 1
            self._attempt(item)
        return attempted

    def _attempt(self, item: dict) -> None:
        raw = base64.b64decode(item["raw"])
        res = self.hop.deliver(item["mail_from"], item["rcpts"], raw)
        self.counters["delivered"] += len(res.delivered)
        item["attempts"] += 1
        failed = dict(res.permanent)
        expired = time.time() - item["created"] > self.cfg.max_queue_hours * 3600
        if expired:
            failed.update({r: f"gave up after {self.cfg.max_queue_hours:g} hours: {e}" for r, e in res.temporary.items()})
        if failed:
            self.counters["bounced"] += len(failed)
            logger.warning("mail delivery failed permanently for %d recipient(s)", len(failed))
            self._bounce(item, raw, failed)
        if res.temporary and not expired:
            delays = self.cfg.retry_minutes or [5]
            delay = delays[min(item["attempts"] - 1, len(delays) - 1)] * 60
            item.update(rcpts=list(res.temporary), next_try=time.time() + delay, errors=res.temporary)
            self.counters["deferred"] += 1
            self._file(item["id"]).save(item)
        else:
            try:
                self._file(item["id"]).path.unlink()
            except FileNotFoundError:
                pass

    def _bounce(self, item: dict, raw: bytes, failed: dict[str, str]) -> None:
        # No bounce for bounces or for our own notices: that is how mail loops start.
        if item.get("kind") != "mail" or not item["mail_from"]:
            return
        subject = str(BytesParser(policy=email_policy.default).parsebytes(raw, headersonly=True).get("Subject", ""))
        lines = "\n".join(f"  {r}: {why}" for r, why in failed.items())
        text = (f"Your message could not be delivered to these recipients:\n\n{lines}\n\n"
                f"Subject: {subject or '(no subject)'}\n")
        try:
            self.enqueue("", [item["mail_from"]],
                         build_notice(self.notice_from, item["mail_from"], "Undeliverable: " + subject[:150], text),
                         kind="bounce")
        except QueueFull:
            logger.error("could not queue a bounce: delivery queue is full")


# --------------------------------------------------------------------- relay


def check_config(cfg) -> None:
    """Refuse configurations that would make an open relay or send
    passwords in clear text."""
    auth = bool(cfg.auth_username and cfg.auth_password)
    if bool(cfg.auth_username) != bool(cfg.auth_password):
        raise RelayConfigError("dual.smtp.auth_username and auth_password must be set together")
    if bool(cfg.tls_cert) != bool(cfg.tls_key):
        raise RelayConfigError("dual.smtp.tls_cert and tls_key must be set together")
    networks = []
    for net in cfg.allowed_networks:
        try:
            networks.append(ipaddress.ip_network(net, strict=False))
        except ValueError as exc:
            raise RelayConfigError(f"dual.smtp.allowed_networks: {net!r} is not an address or network") from exc
    if any(n.prefixlen == 0 for n in networks) and not auth:
        raise RelayConfigError(
            "dual.smtp.allowed_networks allows every address and no login is required: this would be an open relay")
    if _loopback(cfg.host):
        return
    if not auth and not any(not n.is_loopback for n in networks):
        raise RelayConfigError(
            f"The mail relay would listen on {cfg.host} with no login and no allowed client networks. "
            "Set dual.smtp.auth_username and auth_password, or dual.smtp.allowed_networks.")
    if auth and not cfg.tls_cert:
        raise RelayConfigError(
            f"The mail relay listens on {cfg.host} with a login but without TLS, so passwords would cross the "
            "network in clear text. Set dual.smtp.tls_cert and tls_key.")


class _Handler:
    def __init__(self, relay: "MailRelay"):
        self.relay = relay

    def _allowed(self, session) -> bool:
        return bool(getattr(session, "authenticated", False)) or self.relay.peer_allowed(session.peer)

    async def handle_MAIL(self, server, session, envelope, address, mail_options):
        if not self._allowed(session):
            return "530 5.7.0 Authentication required"
        if address and not self.relay.sender_allowed(address):
            return "553 5.7.1 Sender address is not in one of this organization's mail domains"
        envelope.mail_from = address
        envelope.mail_options.extend(mail_options)
        return "250 OK"

    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):
        if not self._allowed(session):
            return "530 5.7.0 Authentication required"
        if len(envelope.rcpt_tos) >= self.relay.cfg.max_recipients:
            return "452 4.5.3 Too many recipients"
        if "@" not in address or not domain_of(address):
            return "553 5.1.3 Recipient address is not valid"
        envelope.rcpt_tos.append(address)
        envelope.rcpt_options.extend(rcpt_options)
        return "250 OK"

    async def handle_DATA(self, server, session, envelope):
        raw = envelope.original_content or envelope.content
        if isinstance(raw, str):
            raw = raw.encode("utf-8", "surrogateescape")
        peer = session.peer[0] if isinstance(session.peer, tuple) else str(session.peer or "")
        try:
            return await self.relay.process(envelope.mail_from or "", list(envelope.rcpt_tos), raw, peer)
        except QueueFull:
            return "452 4.3.1 The relay's delivery queue is full. Please try again later."
        except Exception:
            logger.exception("mail inspection failed")
            return "451 4.3.0 The message could not be inspected. Please try again later."


class MailRelay:
    def __init__(self, runtime, cfg=None, hop: NextHop | None = None):
        self.runtime = runtime
        self.cfg = cfg or runtime.cfg.smtp
        check_config(self.cfg)
        self._networks = [ipaddress.ip_network(n, strict=False) for n in self.cfg.allowed_networks]
        self.queue = DeliveryQueue(runtime.settings, self.cfg, hop or NextHop(self.cfg.next_hop), self.cfg.notice_from)
        self.quarantine_dir = runtime.settings.dir / "mail_quarantine"
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.controller = None
        self.counters = {"received": 0, "relayed": 0, "encrypted": 0, "masked": 0, "blocked": 0, "held": 0}

    # ------------------------------------------------------------ lifecycle

    def _tls_context(self) -> ssl.SSLContext | None:
        if not self.cfg.tls_cert:
            return None
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(self.cfg.tls_cert, self.cfg.tls_key)
        return ctx

    def _authenticate(self, server, session, envelope, mechanism, auth_data):
        from aiosmtpd.smtp import AuthResult, LoginPassword

        ok = False
        if isinstance(auth_data, LoginPassword) and self.cfg.auth_username:
            ok = hmac.compare_digest(auth_data.login, self.cfg.auth_username.encode("utf-8")) and \
                hmac.compare_digest(auth_data.password, (self.cfg.auth_password or "").encode("utf-8"))
        return AuthResult(success=ok, handled=False)

    def start(self) -> None:
        from aiosmtpd.controller import Controller

        tls = self._tls_context()
        # aiosmtpd binds every interface for an empty hostname.
        hostname = "" if self.cfg.host in ("0.0.0.0", "::") else self.cfg.host  # nosec B104
        self.controller = Controller(
            _Handler(self), hostname=hostname, port=self.cfg.port,
            server_hostname=socket.getfqdn(), ready_timeout=10,
            tls_context=tls, require_starttls=False,
            authenticator=self._authenticate if self.cfg.auth_username else None,
            auth_required=False, auth_require_tls=bool(tls),
            data_size_limit=self.cfg.max_message_size, decode_data=False,
            ident="BMDLP mail relay",
        )
        self.controller.start()
        self.queue.start()
        logger.info("mail relay listening on %s:%s", self.cfg.host, self.cfg.port)

    def stop(self) -> None:
        if self.controller is not None:
            try:
                self.controller.stop()
            except Exception:
                logger.debug("SMTP controller stop failed", exc_info=True)
            self.controller = None
        self.queue.stop()

    def peer_allowed(self, peer) -> bool:
        host = peer[0] if isinstance(peer, tuple) else str(peer or "")
        try:
            addr = ipaddress.ip_address(host.split("%", 1)[0])
        except ValueError:
            return False
        if getattr(addr, "ipv4_mapped", None):
            addr = addr.ipv4_mapped
        return any(addr in n for n in self._networks if n.version == addr.version)

    def sender_allowed(self, address: str) -> bool:
        domains = self._internal_domains()
        if not self.cfg.internal_senders_only or not domains:
            return True
        return _is_internal(address, domains)

    def _internal_domains(self) -> set[str]:
        return {d.lower().lstrip("@.") for d in self.cfg.internal_domains}

    def status(self) -> dict:
        return {"enabled": True, "listening": self.controller is not None, "host": self.cfg.host,
                "port": self.cfg.port, "next_hop": self.cfg.next_hop.mode, "queued": self.queue.size(),
                "held": len(self.held()), **self.counters, **{f"delivery_{k}": v for k, v in self.queue.counters.items()}}

    # ------------------------------------------------------------ inspection

    async def process(self, mail_from: str, rcpts: list[str], raw: bytes, client: str = "") -> str:
        """Inspect one message and act on it; returns the SMTP reply."""
        self.counters["received"] += 1
        internal_domains = self._internal_domains()
        internal = [r for r in rcpts if _is_internal(r, internal_domains)]
        external = [r for r in rcpts if r not in internal]
        if not external and not self.cfg.inspect_internal:
            self.queue.enqueue(mail_from, rcpts, raw)
            self.counters["relayed"] += 1
            return "250 2.0.0 Message accepted for delivery"

        parsed = await asyncio.to_thread(parse_mail, raw)
        if parsed.sender and not self.sender_allowed(parsed.sender):
            self.counters["blocked"] += 1
            return "550 5.7.1 The From address is not in one of this organization's mail domains"
        headers = header_texts(parsed.message)
        texts = [("subject", parsed.subject)] + [(f"body{i}", text) for i, (_, text, _) in enumerate(parsed.bodies)]
        texts += headers
        extra = self._extra(mail_from or parsed.sender, rcpts, parsed, raw, bool(external))
        destination = ",".join(sorted({domain_of(r) for r in (external or internal)}))
        result, norm, text_ids = await self.runtime.inspect_content(
            texts, parsed.attachments, "smtp-" + uuid.uuid4().hex[:12], destination, client, extra=extra)
        parsed.subject_segment = text_ids[0] if text_ids else None
        header_locs = {f"multipart[{i}]" for i in range(len(texts) - len(headers), len(texts))}
        where = {s.id: s.location.partition("#")[0] for s in norm.segments}
        header_hit = any(where.get(c.segment_id) in header_locs for c in result.decision.findings)

        outcomes = {}
        if external:
            outcomes["external"] = self._outcome(result, self.cfg.on_sensitive, mail_from)
        if internal:
            outcomes["internal"] = self._outcome(result, self.cfg.internal_on_sensitive, mail_from)
        if header_hit:
            # Headers travel unchanged through masking and partly onto the encrypted copy.
            outcomes = {k: "block" if v in ("mask", "encrypt") else v for k, v in outcomes.items()}
        if "block" in outcomes.values():
            reply = self._block(result, mail_from, parsed)
        elif "hold" in outcomes.values():
            reply = self._hold(result, mail_from, rcpts, raw, parsed)
        else:
            reply = self._deliver(result, mail_from, {"external": external, "internal": internal},
                                  outcomes, raw, parsed, text_ids)
        result.event.setdefault("mail", {})["outcome"] = "+".join(sorted(set(outcomes.values())))
        self.runtime.finalize(result)
        return reply

    def _extra(self, sender: str, rcpts: list[str], parsed: ParsedMail, raw: bytes, external: bool) -> dict:
        files = [{"name": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                 for name, data in parsed.attachments]
        return {
            "channel": "smtp", "activity": "send_message",
            "app": "External Email" if external else "Internal Email", "app_category": "email",
            "bytes_out": len(raw), "files": files,
            "mail": {"from": sender, "to": list(rcpts),
                     "subject_hash": hashlib.sha256(parsed.subject.encode("utf-8")).hexdigest()[:16],
                     "attachments": len(files)},
        }

    def _outcome(self, result, mode: str, mail_from: str) -> str:
        """relay | mask | encrypt | block | hold."""
        action = result.decision.action
        if not result.event.get("enforced", True) or action in (Action.ALLOW, Action.ALERT, Action.WARN):
            return "relay"
        if mode == "alert":
            return "relay"
        if action == Action.REVIEW:
            return "hold"
        reasons = result.decision.reason_codes
        if action == Action.BLOCK and not any(r.startswith("MASKING_FAILED") for r in reasons):
            if self.cfg.respect_block or mode == "block":
                return "block"
        elif mode == "block":
            return "block"
        elif mode == "mask" and action == Action.MASK and result.replacements:
            return "mask"
        # The password goes to the sender: without one there is nobody to give it to.
        return "encrypt" if mail_from else "block"

    def _deliver(self, result, mail_from, groups, outcomes, raw, parsed, text_ids) -> str:
        ref = result.event.get("id", "")
        done = []
        for name, rcpts in groups.items():
            if not rcpts:
                continue
            outcome = outcomes[name]
            if outcome == "encrypt":
                self._encrypt(result, mail_from, rcpts, parsed)
            elif outcome == "mask":
                self.queue.enqueue(mail_from, rcpts, self._masked(result, raw, text_ids))
                self.counters["masked"] += 1
            else:
                self.queue.enqueue(mail_from, rcpts, raw)
                self.counters["relayed"] += 1
            done.append(outcome)
        if "encrypt" in done:
            return f"250 2.0.0 Message encrypted and queued. The password was sent to you separately. Reference {ref}"
        if "mask" in done:
            return f"250 2.0.0 Message queued with sensitive information removed. Reference {ref}"
        return "250 2.0.0 Message accepted for delivery"

    def _masked(self, result, raw: bytes, text_ids: list[str | None]) -> bytes:
        parsed = parse_mail(raw)  # a fresh copy to rewrite
        subject = result.replacements.get(text_ids[0]) if text_ids and text_ids[0] else None
        masked = {i - 1: result.replacements[sid] for i, sid in enumerate(text_ids)
                  if 0 < i <= len(parsed.bodies) and sid and sid in result.replacements}
        return apply_masks(parsed, masked, subject)

    @staticmethod
    def _subject_clean(result, parsed: ParsedMail) -> bool:
        return not any(c.segment_id == parsed.subject_segment for c in result.decision.findings)

    def _encrypt(self, result, mail_from: str, rcpts: list[str], parsed: ParsedMail) -> None:
        password = new_password()
        clean = self._subject_clean(result, parsed)
        self.queue.enqueue(mail_from, rcpts, build_encrypted(parsed, password, clean))
        subject = parsed.subject if clean else "(subject withheld)"
        self.queue.enqueue("", [mail_from], build_password_notice(
            self.cfg.notice_from, mail_from, rcpts, subject, password, result.event.get("id", "")), kind="notice")
        self.counters["encrypted"] += 1

    @staticmethod
    def _types(result) -> str:
        types = sorted({t for f in result.decision.findings for t in f.entity_types})
        return ", ".join(types[:6]) or "content that could not be inspected"

    def _block(self, result, mail_from: str, parsed: ParsedMail) -> str:
        self.counters["blocked"] += 1
        ref = result.event.get("id", "")
        types = self._types(result)
        if self.cfg.notify_sender and mail_from:
            subject = parsed.subject if self._subject_clean(result, parsed) else "(subject withheld)"
            text = (f"Your message was not sent because it contains sensitive information ({types}).\n\n"
                    f"Subject: {subject or '(no subject)'}\nReference: {ref}\n\n"
                    "Remove the sensitive information and send it again, or contact the security team if you "
                    "need to send it.\n")
            self.queue.enqueue("", [mail_from], build_notice(self.cfg.notice_from, mail_from,
                                                             "Your message was blocked", text), kind="notice")
        return f"550 5.7.1 Message blocked by the data protection policy: it contains sensitive information ({types}). " \
               f"Reference {ref}"

    # ------------------------------------------------------------ quarantine

    def _quarantine_file(self, hold_id: str):
        return self.runtime.settings.file(f"mail_quarantine/{hold_id}.enc")

    def _hold(self, result, mail_from: str, rcpts: list[str], raw: bytes, parsed: ParsedMail) -> str:
        hold_id = uuid.uuid4().hex[:12]
        self._quarantine_file(hold_id).save({
            "id": hold_id, "mail_from": mail_from, "rcpts": rcpts, "created": time.time(),
            "event_id": result.event.get("id"), "case_id": result.event.get("case_id"),
            "subject_hash": hashlib.sha256(parsed.subject.encode("utf-8")).hexdigest()[:16],
            "size": len(raw), "raw": base64.b64encode(raw).decode("ascii"),
        })
        result.event.setdefault("mail", {})["hold_id"] = hold_id
        self.counters["held"] += 1
        if self.cfg.notify_sender and mail_from:
            text = ("Your message contains information that needs a review by the security team before it can be "
                    f"sent ({self._types(result)}). It will be delivered if they approve it.\n\n"
                    f"Reference: {result.event.get('id', '')}\n")
            self.queue.enqueue("", [mail_from], build_notice(self.cfg.notice_from, mail_from,
                                                             "Your message is waiting for review", text),
                               kind="notice")
        return f"250 2.0.0 Message held for review by the security team. Reference {result.event.get('id', '')}"

    def held(self) -> list[dict]:
        out = []
        for path in sorted(self.quarantine_dir.glob("*.enc")):
            item = self._quarantine_file(path.stem).load()
            if item:
                out.append({k: v for k, v in item.items() if k != "raw"})
        return out

    def release(self, hold_id: str) -> str:
        """Administrator approval: deliver the held message as it was sent."""
        item = self._take(hold_id)
        return self.queue.enqueue(item["mail_from"], item["rcpts"], base64.b64decode(item["raw"]))

    def discard(self, hold_id: str) -> None:
        self._take(hold_id)

    def _take(self, hold_id: str) -> dict:
        if not re.fullmatch(r"[0-9a-f]{12}", hold_id or ""):
            raise KeyError(hold_id)
        f = self._quarantine_file(hold_id)
        item = f.load() if f.path.exists() else None
        if not item:
            raise KeyError(hold_id)
        f.path.unlink()
        return item


def start_relay(runtime, cfg=None) -> MailRelay:
    relay = MailRelay(runtime, cfg)
    relay.start()
    runtime.mail_relay = relay
    return relay

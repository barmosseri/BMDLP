"""Built-in SMTP relay (src/dual/mail.py) and the at-rest scanner (src/dual/rest_scan.py)."""

import io
import os
import smtplib
import socket
import time
import zipfile
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser

import pyzipper
import pytest
from aiosmtpd.controller import Controller
from docx import Document

from src.config import AtRestConfig, DualConfig, SmtpConfig, SmtpNextHopConfig
from src.dlp_engine import DLPEngine
from src.dual.mail import MailRelay, RelayConfigError, check_config
from src.dual.rest_scan import RestScanner
from src.dual.runtime import DualRuntime
from src.dual.store import SettingsStore

CARD = "4111 1111 1111 1111"
AWS = "AKIAIOSFODNN7EXAMPLE"


@pytest.fixture(scope="module")
def engine():
    e = DLPEngine()
    yield e
    e.shutdown()


def make_runtime(engine, data_dir):
    cfg = DualConfig(mode="rules", data_dir=str(data_dir), use_presidio=False)
    cfg.gemma.enabled = False
    return DualRuntime(cfg, engine, SettingsStore(data_dir))


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Sink:
    """The next hop: records what the relay delivers."""

    def __init__(self):
        self.messages = []

    async def handle_DATA(self, server, session, envelope):
        self.messages.append((envelope.mail_from, list(envelope.rcpt_tos), envelope.original_content))
        return "250 OK"

    def wait(self, count: int, timeout: float = 15.0):
        deadline = time.time() + timeout
        while len(self.messages) < count and time.time() < deadline:
            time.sleep(0.1)
        assert len(self.messages) >= count, f"expected {count} messages, got {len(self.messages)}"
        return self.messages


@pytest.fixture
def relay_env(engine, tmp_path):
    sink = Sink()
    sink_port = free_port()
    sink_ctl = Controller(sink, hostname="127.0.0.1", port=sink_port)
    sink_ctl.start()
    relays = []

    def make(**overrides):
        cfg = SmtpConfig(enabled=True, port=free_port(),
                         next_hop=SmtpNextHopConfig(host="127.0.0.1", port=sink_port, starttls=False),
                         **overrides)
        relay = MailRelay(make_runtime(engine, tmp_path / f"data{len(relays)}"), cfg)
        relay.start()
        relays.append(relay)
        return relay

    yield make, sink
    for r in relays:
        r.stop()
    sink_ctl.stop()


def message(body: str, attachments=(), subject="Quarterly numbers") -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = "alice@corp.example"
    msg["To"] = "bob@partner.example"
    msg["Subject"] = subject
    msg.set_content(body)
    for name, data in attachments:
        msg.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return msg


def send(relay, msg):
    with smtplib.SMTP("127.0.0.1", relay.cfg.port, timeout=30) as client:
        client.send_message(msg)


def parse(raw: bytes):
    return BytesParser(policy=policy.default).parsebytes(raw)


def test_clean_mail_is_relayed_unchanged(relay_env):
    make, sink = relay_env
    relay = make()
    send(relay, message("Hi Bob, see you at the meeting on Tuesday."))
    mail_from, rcpts, raw = sink.wait(1)[0]
    assert (mail_from, rcpts) == ("alice@corp.example", ["bob@partner.example"])
    assert "see you at the meeting" in parse(raw).get_body(("plain",)).get_content()
    assert relay.counters["relayed"] == 1
    event = relay.runtime.events.recent(1)[0]
    assert event["channel"] == "smtp" and event["app"] == "External Email" and event["action"] == "allow"
    assert event["mail"]["to"] == ["bob@partner.example"] and event["mail"]["outcome"] == "relay"


def test_sensitive_mail_is_encrypted_and_password_goes_to_sender_only(relay_env):
    make, sink = relay_env
    relay = make()
    send(relay, message(f"Card for the booking: {CARD}, exp 12/27.",
                        [("notes.txt", b"plain attachment")]))
    messages = sink.wait(2)
    to_bob = next(m for m in messages if m[1] == ["bob@partner.example"])
    to_alice = next(m for m in messages if m[1] == ["alice@corp.example"])

    notice = parse(to_alice[2]).get_body(("plain",)).get_content()
    password = next(line.split(":", 1)[1].strip() for line in notice.splitlines()
                    if line.lower().startswith("password:"))
    assert password and CARD not in notice

    encrypted = parse(to_bob[2])
    assert CARD not in to_bob[2].decode("utf-8", "replace")
    assert password not in to_bob[2].decode("utf-8", "replace")
    archive = next(p for p in encrypted.iter_attachments() if p.get_filename().endswith(".zip"))
    with pyzipper.AESZipFile(io.BytesIO(archive.get_content())) as zf:
        with pytest.raises(RuntimeError):
            zf.read(zf.namelist()[0])  # no password
        zf.setpassword(password.encode())
        contents = {name: zf.read(name) for name in zf.namelist()}
    assert any(CARD.encode() in data for data in contents.values())
    assert contents.get("notes.txt") == b"plain attachment"
    assert relay.counters["encrypted"] == 1


def test_block_mode_rejects_with_550(relay_env):
    make, sink = relay_env
    relay = make(on_sensitive="block", notify_sender=False)
    with pytest.raises(smtplib.SMTPDataError) as err:
        send(relay, message(f"Card {CARD}"))
    assert err.value.smtp_code == 550
    assert b"5.7.1" in err.value.smtp_error
    time.sleep(0.5)
    assert sink.messages == []


def test_secret_in_docx_attachment_is_detected(relay_env):
    make, sink = relay_env
    relay = make()
    doc = Document()
    doc.add_paragraph(f"Deployment key: {AWS}")
    buf = io.BytesIO()
    doc.save(buf)
    with pytest.raises(smtplib.SMTPDataError) as err:
        send(relay, message("Config attached.", [("deploy.docx", buf.getvalue())]))
    assert err.value.smtp_code == 550  # credentials are a policy block (respect_block)
    blocked = sink.wait(1)[0]  # the notice to the sender
    assert blocked[1] == ["alice@corp.example"] and AWS.encode() not in blocked[2]
    assert relay.counters["blocked"] == 1


def test_unauthorised_client_is_refused(relay_env):
    make, _ = relay_env
    relay = make(allowed_networks=["10.99.0.0/16"])  # loopback not allowed
    with pytest.raises(smtplib.SMTPSenderRefused) as err:
        send(relay, message("hello"))
    assert err.value.smtp_code == 530


@pytest.mark.parametrize("header, value", [
    ("X-Card", CARD),
    ("X-Note", "c3VwZXJzZWNyZXR0ZXJtIGlzIEFLSUFJT1NGT0ROTjdFWEFNUExF"),  # base64 with the AWS key
    ("From", f'"{AWS}" <alice@corp.example>'),
])
def test_sensitive_header_is_inspected_and_blocked(relay_env, header, value):
    make, sink = relay_env
    relay = make(notify_sender=False)  # encrypt mode: a header hit still cannot leave
    msg = message("Hi Bob, see you on Tuesday.")
    del msg[header]
    msg[header] = value
    with pytest.raises(smtplib.SMTPDataError) as err:
        send(relay, msg)
    assert err.value.smtp_code == 550
    time.sleep(0.5)
    assert sink.messages == []


def test_mime_boundary_digits_are_not_scanned_but_attachment_names_are(relay_env):
    make, sink = relay_env
    relay = make(on_sensitive="block", notify_sender=False)
    clean = message("Hi Bob, see you on Tuesday.")
    clean.add_attachment(b"agenda", maintype="text", subtype="plain", filename="agenda.txt")
    clean.replace_header("Content-Type", 'multipart/mixed; boundary="===============4111111111111111=="')
    send(relay, clean)
    leaky = message("Hi Bob, see you on Tuesday.")
    leaky.add_attachment(b"agenda", maintype="text", subtype="plain", filename=f"{CARD}.txt")
    with pytest.raises(smtplib.SMTPDataError) as err:
        send(relay, leaky)
    assert err.value.smtp_code == 550
    time.sleep(0.5)
    assert len(sink.messages) == 1


def test_disguised_and_uuencoded_terms_in_mail_are_caught(relay_env, engine):
    import binascii
    import codecs

    engine.keyword_processor.add_keyword("bluefalconplan", "bluefalconplan")
    make, sink = relay_env
    relay = make(on_sensitive="block", notify_sender=False)
    uu = binascii.b2a_uu(b"the bluefalconplan file").decode()
    for body in (codecs.encode("bluefalconplan", "rot13"), "bluefalconplan"[::-1],
                 f"see below\nbegin 644 notes.txt\n{uu}`\nend\n"):
        with pytest.raises(smtplib.SMTPDataError) as err:
            send(relay, message(f"Notes: {body}"))
        assert err.value.smtp_code == 550, body
    # Ordinary text read backwards or in ROT13 matches no pattern rule by chance.
    send(relay, message("Lunch moved to noon; ticket KCAB-9182 is closed."))
    sink.wait(1)


def test_outside_sender_is_refused_when_internal_domains_are_set(relay_env):
    make, sink = relay_env
    relay = make(internal_domains=["corp.example"])
    msg = message("hello")
    with smtplib.SMTP("127.0.0.1", relay.cfg.port, timeout=30) as client:
        with pytest.raises(smtplib.SMTPSenderRefused) as err:
            client.send_message(msg, from_addr="me@gmail.example")
        assert err.value.smtp_code == 553
    del msg["From"]
    msg["From"] = "me@gmail.example"
    with smtplib.SMTP("127.0.0.1", relay.cfg.port, timeout=30) as client:
        with pytest.raises(smtplib.SMTPDataError) as err:
            client.send_message(msg, from_addr="alice@corp.example")
        assert err.value.smtp_code == 550
    send(relay, message("hello"))
    sink.wait(1)


def test_open_relay_configuration_is_refused():
    with pytest.raises(RelayConfigError):
        check_config(SmtpConfig(host="0.0.0.0", allowed_networks=[]))
    with pytest.raises(RelayConfigError):
        check_config(SmtpConfig(host="0.0.0.0"))  # only loopback networks
    with pytest.raises(RelayConfigError):
        check_config(SmtpConfig(host="127.0.0.1", allowed_networks=["0.0.0.0/0"]))
    check_config(SmtpConfig(host="0.0.0.0", allowed_networks=["10.0.0.0/8"]))
    check_config(SmtpConfig())


# ---------------------------------------------------------------- at rest


def test_at_rest_scan_finds_sensitive_files_and_is_incremental(engine, tmp_path):
    share = tmp_path / "share"
    (share / "sub").mkdir(parents=True)
    (share / "readme.txt").write_text("Team lunch is on Friday.", encoding="utf-8")
    (share / "sub" / "payments.txt").write_text(f"Customer card {CARD} exp 12/27", encoding="utf-8")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("creds.txt", f"aws_access_key_id = {AWS}")
    (share / "backup.zip").write_bytes(buf.getvalue())
    (share / "~$lock.docx").write_bytes(b"x")  # excluded by default

    runtime = make_runtime(engine, tmp_path / "data")
    scanner = RestScanner(runtime, AtRestConfig(enabled=True, targets=[str(share)], interval_minutes=0, threads=2))

    first = scanner.run_once()
    assert first["files_seen"] == 4
    assert first["skipped_excluded"] == 1
    assert first["files_scanned"] == 3
    assert first["sensitive"] == 2
    assert first["errors"] == 0
    found = {os.path.basename(r["path"]) for r in scanner.results(10)}
    assert found == {"payments.txt", "backup.zip"}

    events = [e for e in runtime.events.recent(100) if e.get("channel") == "at_rest"]
    assert len(events) == 2
    assert all(e["app_category"] == "storage_at_rest" and e["app"] == "Local disk" for e in events)
    assert not any(CARD in str(e) or AWS in str(e) for e in events)

    second = scanner.run_once()
    assert second["files_scanned"] == 0
    assert second["skipped_unchanged"] == 3

    (share / "readme.txt").write_text(f"Now with a card: {CARD}", encoding="utf-8")
    third = scanner.run_once()
    assert third["files_scanned"] == 1 and third["sensitive"] == 1

    status = scanner.status()
    assert status["last_run"]["sensitive"] == 1
    assert status["sensitive_files"] == 3 and status["known_files"] == 3
    assert not status["running"]

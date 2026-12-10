"""Multi-process proxy (src/dual/cluster): PAC worker assignment, the
coordinator RPC, and how a worker's event changes reach the shared state."""

import sys
import time
from collections import Counter
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from src.cli import app
from src.dual.cluster.coordinator import handlers, worker_command
from src.dual.cluster.rpc import RemoteError, RpcClient, RpcServer, Unavailable
from src.dual.pac import PacServer, build_pac
from src.dual.store import EventLog, SettingsStore

KEY = b"k" * 32


def test_pac_offers_the_assigned_worker_then_the_main_port():
    assert 'return "PROXY h:8090; PROXY h:8080";' in build_pac(["h:8090", "h:8080"])
    assert 'return "PROXY h:8080";' in build_pac(["h:8080", "h:8080"])  # no duplicate


def test_pac_keeps_each_client_on_one_worker_and_spreads_clients():
    srv = PacServer("127.0.0.1", 0, 8080, "", proxy_ports=[8080, 8090, 8091, 8092])
    assigned = {f"10.0.0.{i}": srv.port_for(f"10.0.0.{i}") for i in range(200)}
    assert all(srv.port_for(c) == p for c, p in assigned.items())
    counts = Counter(assigned.values())
    assert set(counts) == {8080, 8090, 8091, 8092} and min(counts.values()) >= 25
    assert PacServer("127.0.0.1", 0, 8080, "").port_for("10.0.0.1") == 8080


@pytest.fixture
def rpc():
    seen = []

    def boom():
        raise ValueError("bad input")

    server = RpcServer({"add": lambda a, b=0: a + b, "boom": boom, "note": seen.append}, KEY).start()
    yield server, RpcClient(server.address, KEY), seen
    server.stop()


def test_rpc_call_returns_results_and_remote_errors(rpc):
    _server, client, _ = rpc
    assert client.call("add", 2, b=3) == 5
    with pytest.raises(RemoteError) as e:
        client.call("boom")
    assert e.value.kind == "ValueError" and "bad input" in str(e.value)
    with pytest.raises(RemoteError) as e:
        client.call("os.system", "calc")  # only the listed handlers exist
    assert e.value.kind == "LookupError"


def test_rpc_casts_arrive_in_order(rpc):
    _server, client, seen = rpc
    for i in range(1500):  # more than one batch
        client.cast("note", i)
    assert client.flush(10)
    deadline = time.monotonic() + 10
    while len(seen) < 1500 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert seen == list(range(1500))


def test_rpc_rejects_a_wrong_key(rpc):
    server, _client, _ = rpc
    with pytest.raises(Unavailable):
        RpcClient(server.address, b"x" * 32).call("add", 1)


def test_rpc_silent_connection_does_not_block_workers(rpc):
    import socket
    server, client, _ = rpc
    with socket.create_connection(server.address):  # connects, never authenticates
        time.sleep(0.2)
        assert RpcClient(server.address, KEY, timeout=3).call("add", 1, b=1) == 2


def test_worker_changes_reach_the_stored_event_and_notice():
    rt = MagicMock()
    rt.events = EventLog()
    stored = rt.events.add({"action": "WARN", "user": "dana"})
    api = handlers(rt)

    # A worker records the event, then sends its own copy with later changes.
    api["notices.issue"]("10.0.0.5", {**stored, "outcome": "warned"}, "fp", held=True)
    issued_event = rt.notices.issue.call_args[0][1]
    assert issued_event is stored and stored["outcome"] == "warned"

    api["finalize"]({**stored, "masking_failed": True}, "tok")
    assert rt.events.get(stored["id"])["masking_failed"] is True
    assert rt.alerts.notify.call_args[0][0] is stored
    rt.notices.publish.assert_called_once_with("tok", rt.user_url.return_value)


def test_settings_change_in_one_process_is_seen_by_another(tmp_path):
    coordinator, worker = SettingsStore(tmp_path), SettingsStore(tmp_path)
    assert worker.reload_if_changed() is False
    coordinator.update("mode", "monitor")
    time.sleep(0.01)
    assert worker.reload_if_changed() is True
    assert worker.get("mode") == "monitor"


def test_worker_command_uses_its_own_port():
    base = ["mitmdump", "-s", "src/dual/entry.py", "-p", "8080", "--listen-host", "0.0.0.0"]
    cmd = worker_command(base, 8091)
    assert cmd[0] == sys.executable and cmd[1] == "-c"
    assert cmd[3:] == ["-s", "src/dual/entry.py", "-p", "8091", "--listen-host", "0.0.0.0"]


@patch("src.cli._launch")
def test_start_with_workers_runs_the_coordinator(mock_launch):
    result = CliRunner().invoke(app, ["start", "--workers", "3"])
    assert result.exit_code == 0, result.output
    exe, cmd = mock_launch.call_args[0][:2]
    assert exe == sys.executable
    assert cmd[1:5] == ["-m", "src.dual.cluster", "--ports", "8080,8090,8091"]
    proxy = cmd[cmd.index("--") + 1:]
    assert proxy[1:3] == ["-s", "src/dual/entry.py"] and proxy[proxy.index("-p") + 1] == "8080"

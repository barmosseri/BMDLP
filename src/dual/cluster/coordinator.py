"""Multi-process deployment: one coordinator, N proxy workers.

    python -m src.dual.cluster --ports 8080,8090,8091 -- mitmdump -s src/dual/entry.py ...
    (bmdlp start / start.bat do this when proxy.workers > 1)

Python runs CPU-bound code on one core per process, and inspecting
decrypted traffic is CPU-bound. So the proxy runs as several mitmdump
worker processes, one port each, and the PAC file sends each client to a
fixed worker (a stable hash of its address; it keeps the client's IP, which
a TCP load balancer in front would hide).

The coordinator (this process) owns everything shared by all users, so
every worker sees one consistent picture:

    events, counters, history, review cases     (store.py, analytics.py)
    end-user notices and WARN confirmations     (notices.py)
    behaviour and UEBA profiles                 (behavior.py, ueba.py)
    identities, sign-in sessions, lockouts      (identity.py)
    exceptions and analyst feedback             (learning.py)
    alerts and SIEM delivery                    (alerts.py, siem.py)

and serves the dashboard, the PAC / sign-in portal and the mail and
at-rest channels. Workers reach it over an authenticated localhost RPC
(cluster/rpc.py) and read rules and detection data from the encrypted files
it writes. It restarts a worker that dies, and restarts everything when the
code changes (exit code 75, like the single process).

Scope: one machine. Several machines would need the shared state in an
external database instead of this process.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import secrets
import signal
import socket
import subprocess  # nosec B404 - fixed argument lists only
import sys
import threading
import time

from src.dual import sourcewatch

logger = logging.getLogger("dual_dlp")

WORKER_BOOT = ("import sys; from mitmproxy.tools.main import mitmdump; "
               "sys.exit(mitmdump(sys.argv[1:]))")


# ------------------------------------------------------------------ API

def handlers(rt) -> dict:
    """Everything a worker may ask of the coordinator (nothing else)."""

    def merged(event: dict) -> dict:
        return rt.events.update(event) if event.get("id") else event

    def notices_issue(client, event, fp_key="", held=False):
        # The stored event, so the notice and the dashboard share one object.
        return rt.notices.issue(client, merged(event), fp_key, held=held)

    def finalize(event: dict, token: str = "") -> None:  # nosec B107 - not a credential
        stored = merged(event)
        rt.alerts.notify(stored)
        if token:
            rt.notices.publish(token, rt.user_url(token))

    def sync(name):
        return lambda *a, **kw: getattr(rt.detection.sync, name)(*a, **kw)

    res = rt.identity_resolver
    return {
        "ping": lambda: "pong",
        "record": rt.record,
        "count": rt.count,
        "finalize": finalize,
        "alerts.notify": lambda event: rt.alerts.notify(merged(event)),
        "siem.audit": rt.siem.audit,
        "siem.decision": rt.siem.decision,
        "notices.issue": notices_issue,
        "notices.confirmed": rt.notices.confirmed,
        "learning.match": rt.learning.match,
        "learning.active_exceptions": rt.learning.active_exceptions,
        "learning.recent_examples": rt.learning.recent_examples,
        "learning.false_positive_context": rt.learning.false_positive_context,
        "behavior.assess": rt.behavior.assess,
        "behavior.observe": rt.behavior.observe,
        "behavior.summary": rt.behavior.summary,
        "ueba.assess": rt.ueba.assess,
        "ueba.summary_for_ai": rt.ueba.summary_for_ai,
        "behavioral.assess": rt.behavioral.assess,
        "behavioral.observe_content": rt.behavioral.observe_content,
        "behavioral.justification_review": rt.behavioral.justification_review,
        "behavioral.on_download": rt.behavioral.on_download,
        "behavioral.upload_watermark": rt.behavioral.upload_watermark,
        "sync.observe": sync("observe"),
        "sync.record_reconcile": sync("record_reconcile"),
        "identity.resolve": res.resolve,
        "identity.authenticate_proxy": res.authenticate_proxy,
        "identity.note_request": res.note_request,
        "identity.release_connection": res.release_connection,
    }


# ------------------------------------------------------------ workers

def worker_command(base_cmd: list[str], port: int) -> list[str]:
    """The mitmdump arguments with this worker's port, run by this Python
    (not the mitmdump.exe launcher, so stopping it stops the proxy)."""
    args = list(base_cmd[1:])
    if "-p" in args:
        args[args.index("-p") + 1] = str(port)
    else:
        args += ["-p", str(port)]
    return [sys.executable, "-c", WORKER_BOOT, *args]


def _option(base_cmd: list[str], flag: str, default: str = "") -> str:
    return base_cmd[base_cmd.index(flag) + 1] if flag in base_cmd[:-1] else default


def _set_option(base_cmd: list[str], name: str, default: str = "") -> str:
    for i, arg in enumerate(base_cmd[:-1]):
        if arg == "--set" and base_cmd[i + 1].startswith(name + "="):
            return base_cmd[i + 1].split("=", 1)[1]
    return default


def _port_open(port: int, host: str = "127.0.0.1") -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.5):
            return True
    except OSError:
        return False


class Worker:
    def __init__(self, index: int, port: int, cmd: list[str], env: dict, log_path: str):
        self.index, self.port, self.cmd, self.env, self.log_path = index, port, cmd, env, log_path
        self.proc: subprocess.Popen | None = None
        self.restarts = 0
        self.started = 0.0

    def start(self) -> None:
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        log = open(self.log_path, "ab", buffering=0)
        log.write(f"\n===== worker {self.index} starting on port {self.port} at {time.ctime()} =====\n".encode())
        try:
            self.proc = subprocess.Popen(self.cmd, env=self.env, stdout=log, stderr=subprocess.STDOUT,  # nosec B603
                                         stdin=subprocess.DEVNULL, creationflags=flags,
                                         start_new_session=os.name != "nt")
        finally:
            log.close()
        self.started = time.monotonic()

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def stop(self, timeout: float = 10.0) -> None:
        if not self.alive():
            return
        self.proc.terminate()
        try:
            self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()


class Supervisor:
    """Starts the workers and restarts one that exits, with backoff."""

    def __init__(self, workers: list[Worker], ready_timeout: float = 300.0):
        self.workers = workers
        self.ready_timeout = ready_timeout
        self.stopping = threading.Event()

    def wait_ready(self, worker: Worker) -> bool:
        deadline = time.monotonic() + self.ready_timeout
        while time.monotonic() < deadline and not self.stopping.is_set():
            if not worker.alive():
                return False
            if _port_open(worker.port):
                return True
            time.sleep(0.5)
        return False

    def start(self) -> bool:
        first, rest = self.workers[0], self.workers[1:]
        # The first worker creates the CA (if missing) before the others start,
        # so they all present certificates from the same CA.
        first.start()
        if not self.wait_ready(first):
            return False
        for w in rest:
            w.start()
        return all(self.wait_ready(w) for w in rest)

    def watch(self) -> None:
        while not self.stopping.wait(1.0):
            for w in self.workers:
                if w.alive() or self.stopping.is_set():
                    continue
                rc = w.proc.returncode if w.proc else None
                uptime = time.monotonic() - w.started
                w.restarts = 0 if uptime > 60 else w.restarts + 1
                delay = min(30.0, 0.5 * 2 ** min(w.restarts, 6))
                print(f"[BMDLP] Proxy worker {w.index} (port {w.port}) exited with code {rc}; "
                      f"restarting in {delay:.0f}s. Log: {w.log_path}", flush=True)
                if self.stopping.wait(delay):
                    return
                w.start()

    def stop(self) -> None:
        self.stopping.set()
        for w in self.workers:
            if w.alive():
                w.proc.terminate()
        for w in self.workers:
            w.stop()


# ---------------------------------------------------------------- main

def _parse(argv: list[str]):
    if "--" not in argv:
        raise SystemExit("usage: python -m src.dual.cluster --ports P0,P1,... -- mitmdump <args>")
    split = argv.index("--")
    parser = argparse.ArgumentParser(prog="python -m src.dual.cluster")
    parser.add_argument("--ports", required=True)
    opts = parser.parse_args(argv[:split])
    ports = [int(p) for p in opts.ports.split(",") if p.strip()]
    return ports, argv[split + 1:]


def main(argv: list[str] | None = None) -> int:
    ports, base_cmd = _parse(list(sys.argv[1:] if argv is None else argv))
    from src.config import config
    from src.dlp_engine import DLPEngine
    from src.dual.addon import _lan_ip
    from src.dual.cluster.rpc import RpcServer
    from src.dual.cluster.worker import ENV_ADDR, ENV_INDEX, ENV_KEY, ENV_PAC_BASE
    from src.dual.runtime import DualRuntime

    # Warnings and errors only by default: every recorded event also logs an
    # INFO line, and at hundreds of events a second the console becomes the
    # bottleneck (decisions reach the dashboard and SIEM anyway).
    logging.basicConfig(level=os.environ.get("BMDLP_LOG_LEVEL", "WARNING").upper(),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    dual = config.dual
    print(f"[BMDLP] Coordinator starting: {len(ports)} proxy workers on ports "
          f"{', '.join(map(str, ports))}", flush=True)
    engine = DLPEngine()
    runtime = DualRuntime(dual, engine)
    runtime.siem.install_log_handler()
    runtime.siem.audit("system_start", src="localhost", mode=runtime.mode, workers=len(ports))
    if dual.dashboard_enabled:
        from src.dual.dashboard import start_dashboard

        start_dashboard(runtime, dual.dashboard_host, dual.dashboard_port)
    from src.dual.metrics import start_metrics

    start_metrics(runtime, cluster=True)  # the coordinator's stats aggregate every worker

    listen_host = _option(base_cmd, "--listen-host", config.proxy.host)
    confdir = _set_option(base_cmd, "confdir", "~/.mitmproxy")
    p = config.proxy
    pac = None
    if p.pac_port:
        from src.dual.pac import PacServer

        try:
            pac = PacServer(listen_host or "0.0.0.0", p.pac_port, ports[0], confdir, p.public_host,  # nosec B104
                            p.pac_bypass, p.pac_fallback_direct, runtime=runtime, proxy_ports=ports)
            pac.start()
            host = p.public_host or (_lan_ip() if listen_host in ("", "0.0.0.0", "::") else listen_host)  # nosec B104
            runtime.pac_base = f"http://{host}:{p.pac_port}"
            runtime.pac_server = pac
        except OSError as e:
            pac = None
            logger.warning(f"Client auto-setup server not started on port {p.pac_port}: {e}")

    authkey = secrets.token_bytes(32)
    rpc = RpcServer(handlers(runtime), authkey).start()
    log_dir = os.path.join(dual.data_dir, "logs")
    os.makedirs(log_dir, exist_ok=True)
    env = {**os.environ, ENV_ADDR: f"{rpc.address[0]}:{rpc.address[1]}", ENV_KEY: authkey.hex(),
           "BMDLP_WATCH_SOURCES": "0", "PYTHONPATH": sourcewatch.ROOT}
    if runtime.pac_base:
        env[ENV_PAC_BASE] = runtime.pac_base
    workers = [
        Worker(i, port, worker_command(base_cmd, port), {**env, ENV_INDEX: str(i)},
               os.path.join(log_dir, f"worker-{i}.log"))
        for i, port in enumerate(ports)
    ]
    supervisor = Supervisor(workers)
    exit_code = {"rc": 0}
    done = threading.Event()

    def restart() -> None:
        print("[BMDLP] Source code changed while running. Restarting the proxy...", flush=True)
        exit_code["rc"] = sourcewatch.RESTART_EXIT_CODE
        done.set()

    async def run() -> None:
        from src.dual.channels import start_channels, stop_channels

        start_channels(runtime, dual)
        try:
            await asyncio.to_thread(done.wait)
        finally:
            stop_channels(runtime)

    try:
        if not supervisor.start():
            print(f"[BMDLP] A proxy worker did not start. See {log_dir}", flush=True)
            exit_code["rc"] = 1
            return 1
        print(f"[BMDLP] All {len(ports)} proxy workers are running. Worker logs: {log_dir}", flush=True)
        threading.Thread(target=supervisor.watch, name="cluster-supervisor", daemon=True).start()
        if sourcewatch.enabled():
            sourcewatch.watch(restart)
        if os.name != "nt":
            signal.signal(signal.SIGTERM, lambda *_: done.set())
        asyncio.run(run())
    except KeyboardInterrupt:
        pass
    finally:
        supervisor.stop()
        rpc.stop()
        if pac is not None:
            pac.stop()
        sourcewatch.save_state(runtime)
    return exit_code["rc"]


if __name__ == "__main__":
    sys.exit(main())

"""Localhost RPC between the coordinator and the proxy workers.

`multiprocessing.connection` over TCP on 127.0.0.1 with an HMAC challenge
(a random key passed to the workers in their environment): only processes
started by the coordinator can connect. Messages are pickled; the key is
what makes that safe, so it must never leave this machine.

Only the functions in the server's handler table can be called.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from multiprocessing import AuthenticationError
from multiprocessing.connection import Client, Listener, answer_challenge, deliver_challenge

logger = logging.getLogger("dual_dlp")

CALL, CAST, BATCH = "call", "cast", "batch"
MAX_BATCH = 500
HANDSHAKE_TIMEOUT = 10.0


class _Deadline:
    """A connection whose reads give up when the handshake deadline passes,
    so a client that connects and stays silent cannot hold a thread."""

    def __init__(self, conn, timeout: float):
        self._conn = conn
        self._end = time.monotonic() + timeout

    def send_bytes(self, *args, **kwargs):
        return self._conn.send_bytes(*args, **kwargs)

    def recv_bytes(self, *args, **kwargs):
        if not self._conn.poll(max(0.0, self._end - time.monotonic())):
            raise AuthenticationError("handshake timed out")
        return self._conn.recv_bytes(*args, **kwargs)


class RemoteError(RuntimeError):
    """The coordinator raised; carries the remote exception's type name."""

    def __init__(self, kind: str, message: str):
        super().__init__(f"{kind}: {message}")
        self.kind = kind


class Unavailable(ConnectionError):
    """The coordinator cannot be reached."""


class RpcServer:
    def __init__(self, handlers: dict, authkey: bytes, host: str = "127.0.0.1", port: int = 0):
        self.handlers = dict(handlers)
        self.authkey = authkey
        # The HMAC handshake runs per connection (in _serve), not inside
        # accept(), so one silent client cannot block every other worker.
        self.listener = Listener((host, port))
        self.address = self.listener.address
        self._stop = threading.Event()
        self.calls = 0
        self.errors = 0

    def start(self) -> "RpcServer":
        threading.Thread(target=self._accept, name="cluster-rpc-accept", daemon=True).start()
        return self

    def stop(self) -> None:
        self._stop.set()
        try:
            self.listener.close()
        except OSError:
            pass

    def _accept(self) -> None:
        while not self._stop.is_set():
            try:
                conn = self.listener.accept()
            except OSError:
                if self._stop.is_set():
                    return
                continue
            except Exception as e:  # failed authentication, garbage
                logger.warning("cluster RPC: connection refused: %s", type(e).__name__)
                continue
            threading.Thread(target=self._serve, args=(conn,), name="cluster-rpc", daemon=True).start()

    def _serve(self, conn) -> None:
        with conn:
            try:
                guarded = _Deadline(conn, HANDSHAKE_TIMEOUT)
                deliver_challenge(guarded, self.authkey)
                answer_challenge(guarded, self.authkey)
            except Exception as e:  # wrong key, silence, garbage
                logger.warning("cluster RPC: connection refused: %s", type(e).__name__)
                return
            while not self._stop.is_set():
                try:
                    kind, name, args, kwargs = conn.recv()
                except (EOFError, OSError):
                    return
                except Exception:
                    logger.exception("cluster RPC: unreadable message")
                    return
                if kind == BATCH:  # queued casts sent together
                    for _kind, n, a, kw in args:
                        self.dispatch(n, a, kw)
                    continue
                reply = self.dispatch(name, args, kwargs)
                if kind != CALL:
                    continue
                try:
                    conn.send(reply)
                except (OSError, ValueError):
                    return
                except Exception as e:  # an unpicklable result
                    conn.send(("err", type(e).__name__, str(e)))

    def dispatch(self, name: str, args, kwargs):
        self.calls += 1
        fn = self.handlers.get(name)
        if fn is None:
            self.errors += 1
            return "err", "LookupError", f"unknown cluster call {name!r}"
        try:
            return "ok", fn(*args, **kwargs)
        except Exception as e:
            self.errors += 1
            logger.exception("cluster RPC %s failed", name)
            return "err", type(e).__name__, str(e)


class RpcClient:
    """Thread-safe: each call borrows a connection from a pool. `cast`
    queues a one-way message for a sender thread and never blocks."""

    def __init__(self, address, authkey: bytes, cast_queue: int = 20000, timeout: float = 30.0):
        self.address = tuple(address)
        self.authkey = authkey
        self.timeout = timeout
        self._idle: list = []
        self._lock = threading.Lock()
        self._casts: queue.Queue = queue.Queue(maxsize=cast_queue)
        self.dropped = 0
        threading.Thread(target=self._send_casts, name="cluster-rpc-cast", daemon=True).start()

    def _connect(self):
        try:
            return Client(self.address, authkey=self.authkey)
        except (OSError, EOFError) as e:
            raise Unavailable(f"coordinator unreachable: {e}") from e
        except AuthenticationError as e:
            raise Unavailable(f"coordinator rejected the cluster key: {e}") from e

    def _borrow(self):
        with self._lock:
            if self._idle:
                return self._idle.pop()
        return self._connect()

    def _give_back(self, conn) -> None:
        with self._lock:
            self._idle.append(conn)

    def call(self, name: str, *args, **kwargs):
        conn = self._borrow()
        try:
            conn.send((CALL, name, args, kwargs))
            if not conn.poll(self.timeout):
                raise Unavailable(f"coordinator did not answer {name} in {self.timeout}s")
            reply = conn.recv()
        except (OSError, EOFError) as e:
            conn.close()
            raise Unavailable(f"coordinator connection lost during {name}: {e}") from e
        except BaseException:
            conn.close()
            raise
        self._give_back(conn)
        if reply[0] == "ok":
            return reply[1]
        raise RemoteError(reply[1], reply[2])

    def cast(self, name: str, *args, **kwargs) -> None:
        """Fire and forget (counters, alerts, learning updates)."""
        try:
            self._casts.put_nowait((CAST, name, args, kwargs))
        except queue.Full:
            self.dropped += 1
            if self.dropped % 1000 == 1:
                logger.error("cluster RPC: coordinator is not keeping up; %d updates dropped", self.dropped)

    def _send_casts(self) -> None:
        conn = None
        while True:
            batch = [self._casts.get()]
            while len(batch) < MAX_BATCH:
                try:
                    batch.append(self._casts.get_nowait())
                except queue.Empty:
                    break
            msg = batch[0] if len(batch) == 1 else (BATCH, "", batch, {})
            for _attempt in (1, 2):
                try:
                    if conn is None:
                        conn = self._connect()
                    conn.send(msg)
                    break
                except (OSError, EOFError, Unavailable):
                    if conn is not None:
                        conn.close()
                    conn = None
                except Exception:
                    logger.exception("cluster RPC: cannot send %s", msg[1])
                    break
            else:
                self.dropped += len(batch)
            for _ in batch:
                self._casts.task_done()

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait until queued casts are sent."""
        deadline = time.monotonic() + timeout
        while self._casts.unfinished_tasks and time.monotonic() < deadline:
            time.sleep(0.02)
        return not self._casts.unfinished_tasks

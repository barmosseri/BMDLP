"""Load test for the DLP proxy: many virtual users, real HTTPS interception.

    python load_test.py --users 1000 --duration 60

What it does (and why the old script could not be trusted):

* Starts its own upstream web server (HTTPS with a throw-away certificate, plus
  plain HTTP) so the result measures the proxy, not the Internet.
* Sends traffic *through* the proxy, which decrypts HTTPS with its CA. Clients
  trust the proxy CA (``--ca``, default ``~/.mitmproxy/mitmproxy-ca-cert.pem``).
  The proxy must trust the test upstream: start it with ``upstream_insecure``
  and ``allow_internal_upstreams`` (``scripts/run_load_test.ps1`` does that on
  separate ports and a separate data directory).
* Every request is counted. Errors, timeouts and 5xx responses are part of the
  result and fail the run; latency percentiles cover every finished request.
* Checks correctness under load: a request with a credit card number must be
  blocked or masked. One that reaches the upstream intact is a LEAK.
* Spreads the virtual users over several processes so the load generator is
  not the bottleneck.

Each virtual user loops: pick a request (page view, clean prompt, sensitive
prompt), send it, wait a random think time, repeat.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime
import json
import multiprocessing as mp
import os
import random
import ssl
import statistics
import sys
import tempfile
import time

CARD = "4111 1111 1111 1111"
SENSITIVE_PROMPT = f"Please charge my card {CARD} and email it to jane.doe@example.com, phone 415-555-0199."
CLEAN_PROMPT = "Summarise the main differences between TCP and UDP in three bullet points."
PAGE = ("<html><head><title>Docs</title></head><body>"
        + "<p>Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor. </p>" * 400
        + "</body></html>").encode()


# --------------------------------------------------------------------- upstream


def _self_signed(dirname: str) -> tuple[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import ipaddress

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                    x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = os.path.join(dirname, "upstream.pem"), os.path.join(dirname, "upstream.key")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    return cert_path, key_path


def _upstream_main(port: int, tls_port: int, cert: str, key: str, ready) -> None:
    from aiohttp import web

    async def page(_request):
        return web.Response(body=PAGE, content_type="text/html")

    async def chat(request):
        body = await request.read()
        # Echo what arrived, so the client can tell masked from leaked.
        return web.json_response({"received": body.decode("utf-8", "replace")})

    async def main():
        app = web.Application(client_max_size=10 * 1024 * 1024)
        app.router.add_get("/page", page)
        app.router.add_post("/v1/chat", chat)
        runner = web.AppRunner(app, access_log=None)
        await runner.setup()
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.load_cert_chain(cert, key)
        await web.TCPSite(runner, "127.0.0.1", port, backlog=4096).start()
        await web.TCPSite(runner, "127.0.0.1", tls_port, ssl_context=ctx, backlog=4096).start()
        ready.set()
        await asyncio.Event().wait()

    # The default (Proactor) loop on Windows: the selector loop is limited to
    # 512 sockets, and a multi-worker proxy opens more upstream connections.
    asyncio.run(main())


# --------------------------------------------------------------------- clients


def _pick(mix: dict[str, float]) -> str:
    r, acc = random.random(), 0.0
    for kind, share in mix.items():
        acc += share
        if r < acc:
            return kind
    return kind


async def _user(session, proxy, targets, deadline, think, mix, out) -> None:
    await asyncio.sleep(random.uniform(0, think or 0.1))  # stagger the start
    while time.monotonic() < deadline:
        kind = _pick(mix)
        base = random.choice(targets)
        started = time.perf_counter()
        outcome = "ok"
        try:
            if kind == "page":
                async with session.get(f"{base}/page", proxy=proxy) as r:
                    await r.read()
                    status = r.status
            else:
                prompt = SENSITIVE_PROMPT if kind == "sensitive" else CLEAN_PROMPT
                payload = {"model": "test", "messages": [{"role": "user", "content": prompt}]}
                async with session.post(f"{base}/v1/chat", json=payload, proxy=proxy) as r:
                    text = await r.text()
                    status = r.status
                if kind == "sensitive":
                    if status == 403:
                        outcome = "blocked"
                    elif status == 200:
                        outcome = "leak" if CARD.replace(" ", "") in text.replace(" ", "") else "masked"
            if status >= 500:
                outcome = "http_5xx"
            elif status >= 400 and outcome == "ok":
                outcome = f"http_{status}"
        except asyncio.TimeoutError:
            outcome = "timeout"
        except Exception as e:  # connection refused, reset, TLS failure...
            outcome = "error:" + type(e).__name__
        out.append((kind, outcome, time.perf_counter() - started))
        if think:
            await asyncio.sleep(random.uniform(0.5, 1.5) * think)


def _client_main(users: int, first: int, proxy: str, targets: list[str], duration: float, think: float, mix: dict,
                 ca: str, timeout: float, start_at: float, queue) -> None:
    import aiohttp

    async def main():
        ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
        connector = aiohttp.TCPConnector(limit=0, ssl=ctx)
        out: list = []
        async with aiohttp.ClientSession(connector=connector,
                                         timeout=aiohttp.ClientTimeout(total=timeout)) as session:
            await asyncio.sleep(max(0.0, start_at - time.time()))
            deadline = time.monotonic() + duration
            # Several proxy ports (a multi-worker proxy): spread users across them.
            proxies = [x.strip() for x in proxy.split(",") if x.strip()]
            await asyncio.gather(*(_user(session, proxies[(first + i) % len(proxies)], targets, deadline,
                                         think, mix, out)
                                   for i in range(users)))
        queue.put(out)

    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    asyncio.run(main())


# --------------------------------------------------------------------- report


def _pct(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    values = sorted(values)
    return values[min(len(values) - 1, int(len(values) * p))]


def summarise(samples: list[tuple[str, str, float]], duration: float) -> dict:
    lat = [s[2] * 1000 for s in samples]
    outcomes: dict[str, int] = {}
    for _kind, outcome, _ in samples:
        outcomes[outcome] = outcomes.get(outcome, 0) + 1
    failed = sum(n for o, n in outcomes.items() if o.startswith(("error", "timeout", "http_")))
    per_kind = {}
    for kind in sorted({s[0] for s in samples}):
        k = [s[2] * 1000 for s in samples if s[0] == kind]
        per_kind[kind] = {"requests": len(k), "p50_ms": round(_pct(k, 0.5), 1), "p95_ms": round(_pct(k, 0.95), 1)}
    return {
        "requests": len(samples),
        "throughput_rps": round(len(samples) / duration, 1) if duration else 0,
        "failed": failed,
        "error_rate": round(failed / len(samples), 4) if samples else 1.0,
        "leaks": outcomes.get("leak", 0),
        "outcomes": dict(sorted(outcomes.items())),
        "latency_ms": {
            "avg": round(statistics.mean(lat), 1) if lat else 0,
            "p50": round(_pct(lat, 0.5), 1), "p95": round(_pct(lat, 0.95), 1),
            "p99": round(_pct(lat, 0.99), 1), "max": round(max(lat), 1) if lat else 0,
        },
        "by_kind": per_kind,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--users", type=int, default=100, help="concurrent virtual users")
    ap.add_argument("--duration", type=float, default=30, help="seconds of load")
    ap.add_argument("--think", type=float, default=1.0, help="mean seconds between a user's requests (0 = flat out)")
    ap.add_argument("--proxy", default="http://127.0.0.1:8080", help="proxy URL, or several comma-separated (users are spread across them)")
    ap.add_argument("--ca", default=os.path.expanduser("~/.mitmproxy/mitmproxy-ca-cert.pem"),
                    help="proxy CA certificate the clients trust")
    ap.add_argument("--scheme", choices=("https", "http", "both"), default="https")
    ap.add_argument("--target", help="use this upstream base URL instead of the built-in server")
    ap.add_argument("--mix", default="page=0.6,clean=0.3,sensitive=0.1", help="request mix")
    ap.add_argument("--procs", type=int, default=0, help="load-generator processes (default: users/250, max 8)")
    ap.add_argument("--timeout", type=float, default=30.0, help="per-request timeout")
    ap.add_argument("--max-error-rate", type=float, default=0.01)
    ap.add_argument("--max-p95-ms", type=float, default=0, help="fail if p95 latency is above this (0 = no limit)")
    ap.add_argument("--json", help="also write the result to this file")
    args = ap.parse_args(argv)

    mix = {k: float(v) for k, v in (p.split("=") for p in args.mix.split(","))}
    if args.ca and not os.path.exists(args.ca):
        print(f"CA certificate {args.ca} not found. Start the proxy once, or pass --ca.", file=sys.stderr)
        return 2

    ctx = mp.get_context("spawn")
    upstream = None
    if args.target:
        targets = [args.target.rstrip("/")]
    else:
        tmp = tempfile.mkdtemp(prefix="dlp-load-")
        cert, key = _self_signed(tmp)
        import socket

        ports = []
        for _ in range(2):
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                ports.append(s.getsockname()[1])
        ready = ctx.Event()
        upstream = ctx.Process(target=_upstream_main, args=(ports[0], ports[1], cert, key, ready), daemon=True)
        upstream.start()
        if not ready.wait(30):
            print("The test upstream did not start.", file=sys.stderr)
            return 2
        targets = {"http": [f"http://127.0.0.1:{ports[0]}"], "https": [f"https://localhost:{ports[1]}"],
                   "both": [f"http://127.0.0.1:{ports[0]}", f"https://localhost:{ports[1]}"]}[args.scheme]

    procs = args.procs or max(1, min(8, (args.users + 249) // 250))
    queue = ctx.Queue()
    start_at = time.time() + 3 + procs * 0.5
    shares = [args.users // procs + (1 if i < args.users % procs else 0) for i in range(procs)]
    firsts = [sum(shares[:i]) for i in range(len(shares))]
    workers = [ctx.Process(target=_client_main, args=(n, first, args.proxy, targets, args.duration, args.think,
                                                      mix, args.ca, args.timeout, start_at, queue))
               for n, first in zip(shares, firsts) if n]
    print(f"Load test: {args.users} users for {args.duration:.0f}s through {args.proxy} -> {', '.join(targets)} "
          f"({len(workers)} generator processes, think {args.think}s, mix {args.mix})", flush=True)
    for w in workers:
        w.start()
    samples: list = []
    for _ in workers:
        samples += queue.get()
    for w in workers:
        w.join()
    if upstream is not None:
        upstream.terminate()

    result = summarise(samples, args.duration)
    result["config"] = {"users": args.users, "duration_s": args.duration, "think_s": args.think,
                        "targets": targets, "mix": mix}
    print(json.dumps(result, indent=2))
    if args.json:
        with open(args.json, "w") as f:
            json.dump(result, f, indent=2)

    problems = []
    if result["leaks"]:
        problems.append(f"{result['leaks']} sensitive request(s) reached the upstream unmasked")
    if result["error_rate"] > args.max_error_rate:
        problems.append(f"error rate {result['error_rate']:.2%} > {args.max_error_rate:.2%}")
    if args.max_p95_ms and result["latency_ms"]["p95"] > args.max_p95_ms:
        problems.append(f"p95 {result['latency_ms']['p95']}ms > {args.max_p95_ms}ms")
    if not result["requests"]:
        problems.append("no request finished")
    print("FAIL: " + "; ".join(problems) if problems else "PASS")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

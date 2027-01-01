"""Measure TLS 1.3 handshake latency, classical against post-quantum (well under a minute on loopback).

The client calls libssl in-process, so a sample is one handshake and not the start-up of an `openssl` command.
It talks to `openssl s_server` on loopback. Configurations take turns in random order, so changes in machine
load hit all of them. A sample runs from just before the TCP connect until the client has verified the
certificate chain and finished its side of the handshake.

--rtt-ms only labels the result: the caller must already have added the delay to the loopback interface.
"""
import argparse
import ctypes
import json
import os
import platform
import random
import re
import shutil
import socket
import statistics
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
from pqcmig import assess, execute, lab, openssl, sshlab, validate  # noqa: E402
from pqcmig import plan as planning  # noqa: E402
from pqcmig.discover import scan  # noqa: E402

TLS13, SET_GROUPS, SET_SIGALGS, SET_MIN_PROTO, VERIFY_PEER = 0x0304, 92, 98, 123, 1
HYBRID, MLDSA = "X25519MLKEM768", "mldsa65"
# name: (client groups, signature algorithms, which root to trust)
CONFIGS = {
    "classical": ("X25519", validate.CLASSICAL_SIGALGS, ""),
    "hybrid_kex": (HYBRID, validate.CLASSICAL_SIGALGS, ""),
    "hybrid_kex_after_retry": (f"X25519:{HYBRID}", validate.CLASSICAL_SIGALGS, ""),
    "hybrid_kex_mldsa_cert": (HYBRID, MLDSA, ".pq"),
}


def load_libssl():
    """The libssl that belongs to the openssl command in use."""
    folder = Path(shutil.which(openssl.binary()) or openssl.binary()).parent
    if os.name == "nt":
        os.add_dll_directory(str(folder))
        lib = ctypes.CDLL(str(next(folder.glob("libssl-3*.dll"))))
    else:
        lib = ctypes.CDLL("libssl.so.3")
    pointer = ctypes.c_void_p
    for name, result, arguments in [
        ("TLS_client_method", pointer, []), ("SSL_CTX_new", pointer, [pointer]), ("SSL_new", pointer, [pointer]),
        ("SSL_CTX_ctrl", ctypes.c_long, [pointer, ctypes.c_int, ctypes.c_long, pointer]), ("SSL_free", None, [pointer]),
        ("SSL_CTX_load_verify_locations", ctypes.c_int, [pointer, ctypes.c_char_p, ctypes.c_char_p]),
        ("SSL_CTX_set_verify", None, [pointer, ctypes.c_int, pointer]), ("SSL_set_fd", ctypes.c_int, [pointer, ctypes.c_int]),
        ("SSL_connect", ctypes.c_int, [pointer]), ("SSL_write", ctypes.c_int, [pointer, ctypes.c_char_p, ctypes.c_int]),
        ("SSL_read", ctypes.c_int, [pointer, pointer, ctypes.c_int]), ("SSL_get0_group_name", ctypes.c_char_p, [pointer]),
    ]:
        function = getattr(lib, name)
        function.restype, function.argtypes = result, arguments
    return lib


def context(lib, groups, sigalgs, root):
    ctx = lib.SSL_CTX_new(lib.TLS_client_method())
    for option, number, text in ((SET_MIN_PROTO, TLS13, None), (SET_GROUPS, 0, groups.encode()), (SET_SIGALGS, 0, sigalgs.encode())):
        if lib.SSL_CTX_ctrl(ctx, option, number, text) != 1:
            raise SystemExit(f"libssl refused {text}")
    if lib.SSL_CTX_load_verify_locations(ctx, str(root).encode(), None) != 1:
        raise SystemExit(f"cannot load {root}")
    lib.SSL_CTX_set_verify(ctx, VERIFY_PEER, None)
    return ctx


def connect(lib, ctx, port):
    """One handshake. Returns milliseconds and the negotiated group."""
    ssl, buffer = lib.SSL_new(ctx), ctypes.create_string_buffer(65536)
    with socket.socket() as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        start = time.perf_counter()
        sock.connect(("127.0.0.1", port))
        lib.SSL_set_fd(ssl, sock.fileno())
        ok = lib.SSL_connect(ssl)
        elapsed = (time.perf_counter() - start) * 1000
        group = (lib.SSL_get0_group_name(ssl) or b"").decode()
        if ok != 1:
            raise SystemExit("handshake failed")
        # Let the single-client server finish with this connection before the next sample starts.
        lib.SSL_write(ssl, b"GET / HTTP/1.0\r\n\r\n", 18)
        while lib.SSL_read(ssl, buffer, 65536) > 0:
            pass
    lib.SSL_free(ssl)
    return elapsed, group


def median_gap_ci(base, other, rounds=2000):
    """Bootstrap 95% interval for the difference in medians."""
    rng = random.Random(1)
    gaps = sorted(statistics.median(rng.choices(other, k=len(other))) - statistics.median(rng.choices(base, k=len(base)))
                  for _ in range(rounds))
    return [round(gaps[int(rounds * 0.025)], 3), round(gaps[int(rounds * 0.975)], 3)]


def summarise(samples, baseline):
    out = {}
    for name, values in samples.items():
        ordered = sorted(values)
        out[name] = {"n": len(values), "median_ms": round(statistics.median(values), 3), "p95_ms": round(ordered[int(len(ordered) * 0.95)], 3)}
        if name != baseline:
            out[name]["added_median_ms"] = round(statistics.median(values) - statistics.median(samples[baseline]), 3)
            out[name]["added_median_ci95"] = median_gap_ci(samples[baseline], values)
    return out


def tls(samples):
    lib, policy = load_libssl(), assess.load_policy()
    with tempfile.TemporaryDirectory() as tmp:
        root = lab.build(REPO / "lab/pipelines/P1-tls-model-api", Path(tmp) / "p1")
        findings, _ = scan(root)
        assess.classify(findings, lab.context(root))
        plan = planning.create(root, assess.prioritise(findings, policy), policy)
        if execute.migrate(root, plan, planning.approve(plan, "latency.py"), policy)["status"] != "migrated":
            raise SystemExit("the lab pipeline did not migrate")
        contexts = {n: context(lib, g, s, root / f"certs/root{suffix}.crt") for n, (g, s, suffix) in CONFIGS.items()}
        results, order = {n: [] for n in CONFIGS}, list(CONFIGS)
        with lab.serve(root, "nginx.conf") as port:
            for number in range(samples + 10):
                random.shuffle(order)
                for name in order:
                    elapsed, group = connect(lib, contexts[name], port)
                    if group.lower() != ("x25519" if name == "classical" else HYBRID.lower()):
                        raise SystemExit(f"{name} negotiated {group}")
                    if number >= 10:   # warm-up
                        results[name].append(elapsed)
    return summarise(results, "classical")


def ssh(samples):
    """A whole `ssh host command`, including starting the client, so mostly fixed cost."""
    kex, results = {"classical": "curve25519-sha256", "hybrid_kex": "mlkem768x25519-sha256"}, {"classical": [], "hybrid_kex": []}
    for number in range(samples + 1):
        for name, algorithm in kex.items():
            result = sshlab.session([algorithm], [algorithm])
            if not result["ok"]:
                raise SystemExit(f"ssh failed: {result['error']}")
            if number:
                results[name].append(result["ms"])
    return {"server": sshlab.server_kind(), **summarise(results, "classical")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=300)
    parser.add_argument("--rtt-ms", type=float, default=0)
    parser.add_argument("--out", type=Path, default=REPO / "docs/latency.json")
    args = parser.parse_args()
    report = {"environment": {"openssl": re.match(r"OpenSSL \S+", openssl.run("version").stdout)[0], "platform": sys.platform,
                              "machine": platform.machine()},
              "scope": "Loopback, openssl s_server, one client at a time. Not a throughput or production figure.",
              "added_rtt_ms": args.rtt_ms, "tls_handshake": tls(args.samples)}
    if sshlab.server_kind() and not args.rtt_ms:
        report["ssh_command"] = ssh(20)
    args.out.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(report, indent=1))
    if os.environ.get("GITHUB_ACTIONS"):   # a run annotation is readable without signing in, unlike the log
        for part in ("tls_handshake", "ssh_command"):
            rows = {k: v for k, v in report.get(part, {}).items() if isinstance(v, dict)}
            if rows:
                text = "; ".join(f"{k} {v['median_ms']} ms, p95 {v['p95_ms']}, added {v.get('added_median_ms', 0)} {v.get('added_median_ci95', '')}"
                                 for k, v in rows.items())
                print(f"::notice title={part}, {args.rtt_ms:g} ms added round trip::{text}")


main()

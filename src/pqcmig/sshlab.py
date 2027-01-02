"""Live SSH sessions on loopback, to check what is negotiated rather than what a config says.

The client is always OpenSSH. The server is OpenSSH's `sshd` where installed, otherwise a simulated one
(the asyncssh library). Keys are throwaway, made per session; no user key, agent or known_hosts is used.
"""
from __future__ import annotations

import asyncio
import functools
import getpass
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

CANDIDATES = ("C:/Program Files/Git/usr/bin/ssh.exe",)


def _query(binary: str, what: str) -> frozenset:
    try:
        return frozenset(subprocess.run([binary, "-Q", what], capture_output=True, text=True, timeout=10).stdout.split())
    except OSError:
        return frozenset()


@functools.lru_cache(maxsize=1)
def client() -> str | None:
    """An ssh client, preferring one with ML-KEM: Windows' own is often older than the one Git installs."""
    found = [b for b in (os.environ.get("PQCMIG_SSH"), shutil.which("ssh"), *CANDIDATES) if b and Path(b).exists()]
    return next((b for b in found if "mlkem768x25519-sha256" in _query(b, "kex")), found[0] if found else None)


@functools.lru_cache(maxsize=1)
def client_kex() -> frozenset:
    return _query(client(), "kex") if client() else frozenset()


@functools.lru_cache(maxsize=1)
def signatures() -> frozenset:
    """Signature algorithms of the installed OpenSSH. ML-DSA keys arrived in 10.7."""
    return _query(client(), "sig") if client() else frozenset()


def sshd() -> str | None:
    return next((p for p in (shutil.which("sshd"), "/usr/sbin/sshd") if p and Path(p).exists()), None)


@functools.lru_cache(maxsize=1)
def simulated_kex() -> frozenset:
    try:
        from asyncssh.kex import get_kex_algs
    except ImportError:
        return frozenset()
    return frozenset(a.decode() for a in get_kex_algs())


def server_kind() -> str | None:
    if not client():
        return None
    return "sshd" if sshd() else "simulated" if simulated_kex() else None


# Signature algorithm -> key name and ssh-keygen arguments. Lists that hold anything else are not migrated automatically.
KEYS = {"ssh-ed25519": ("", "ed25519"), "ssh-mldsa44-ed25519": ("-mldsa44", "mldsa44-ed25519"),
        **{f"ecdsa-sha2-nistp{bits}": (f"-p{bits}", "ecdsa", "-b", str(bits)) for bits in (256, 384, 521)},
        **dict.fromkeys(("rsa-sha2-256", "rsa-sha2-512"), ("-rsa", "rsa"))}
_KEY_LOCK = threading.Lock()


def _keys() -> tempfile.TemporaryDirectory:
    # lru_cache alone lets two first callers each make a folder, and the spare one is deleted while in use.
    with _KEY_LOCK:
        return _make_keys()


@functools.lru_cache(maxsize=1)
def _make_keys() -> tempfile.TemporaryDirectory:
    folder = tempfile.TemporaryDirectory(prefix="pqcssh")
    keygen = str(Path(client()).with_name("ssh-keygen" + Path(client()).suffix))

    def make(job):
        name, *kind = job
        subprocess.run([keygen, "-q", "-t", *kind, "-N", "", "-f", f"{folder.name}/{name}"],
                       check=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=20)

    jobs = [("host", "ed25519"), ("user", "ed25519")]
    if server_kind() == "sshd":
        jobs += sorted({(owner + suffix, *kind) for alg, (suffix, *kind) in KEYS.items()
                        if suffix and alg in signatures() for owner in ("host", "user")})
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(make, jobs))
    public = "".join(p.read_text(encoding="utf-8") for p in sorted(Path(folder.name).glob("user*.pub")))
    (Path(folder.name) / "authorized").write_text(public, encoding="utf-8", newline="\n")
    return folder


def user_key(algorithm: str) -> str:
    """Name of the throwaway user key that signs with this algorithm."""
    return "user" + KEYS[algorithm][0]


@contextmanager
def _openssh_server(kex: list[str], keys: Path, settings: tuple[str, ...] = ()):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with tempfile.TemporaryDirectory() as tmp:
        config = Path(tmp) / "sshd_config"
        host_keys = "".join(f"HostKey {p}\n" for p in sorted(keys.glob("host*")) if p.suffix != ".pub")
        config.write_text(f"Port {port}\nListenAddress 127.0.0.1\n{host_keys}AuthorizedKeysFile {keys}/authorized\n"
                          f"KexAlgorithms {','.join(kex)}\nPasswordAuthentication no\nStrictModes no\nUsePAM no\nPidFile none\n"
                          "PermitRootLogin prohibit-password\n" + "".join(f"{s}\n" for s in settings))
        proc = subprocess.Popen([sshd(), "-D", "-e", "-f", str(config)], stdin=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        try:
            for _ in range(100):
                with socket.socket() as probe:
                    if probe.connect_ex(("127.0.0.1", port)) == 0:
                        break
                if proc.poll() is not None:
                    raise OSError(f"sshd did not start: {proc.stderr.read()[-300:]}")
                time.sleep(0.05)
            yield port
        finally:
            proc.terminate()
            proc.wait()
            proc.stderr.close()


@contextmanager
def _simulated_server(kex: list[str], keys: Path):
    import asyncssh

    def session(process):
        process.stdout.write("pqcmig-ok\n")
        process.exit(0)

    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()

    def run(coroutine):
        return asyncio.run_coroutine_threadsafe(coroutine, loop).result(20)

    async def close(server):
        server.close()
        await server.wait_closed()

    async def listen():
        return await asyncssh.listen("127.0.0.1", 0, server_host_keys=[f"{keys}/host"], authorized_client_keys=f"{keys}/user.pub",
                                     kex_algs=kex, process_factory=session)

    server = run(listen())
    try:
        yield server.get_port()
    finally:
        run(close(server))
        loop.call_soon_threadsafe(loop.stop)
        thread.join(5)
        loop.close()


def session(server_kex: list[str], client_kex_list: list[str], settings: tuple[str, ...] = (),
            options: tuple[str, ...] = (), user: str = "user") -> dict:
    """Log in with a key, run a command and report what was negotiated. `settings` are extra sshd lines, `options` client ones."""
    keys, kind = Path(_keys().name), server_kind()
    unsupported = []
    if kind == "simulated":
        unsupported = [k for k in server_kex if k not in simulated_kex()]
        server_kex = [k for k in server_kex if k in simulated_kex()]
    if settings and kind != "sshd":
        raise OSError("these settings can only be checked against sshd")
    with (_openssh_server(server_kex, keys, settings) if kind == "sshd" else _simulated_server(server_kex, keys)) as port:
        start = time.perf_counter()
        proc = subprocess.run([client(), "-v", "-F", "none", "-p", str(port), "-i", str(keys / user),
                               "-o", f"KexAlgorithms={','.join(client_kex_list)}", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                               "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                               "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10", *(x for o in options for x in ("-o", o)),
                               f"{getpass.getuser()}@127.0.0.1", "echo pqcmig-ok"],
                              capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL, timeout=40)
        elapsed = (time.perf_counter() - start) * 1000
    used = re.search(r"kex: algorithm: (\S+)", proc.stderr)
    host = re.search(r"kex: host key algorithm: (\S+)", proc.stderr)
    ok = proc.returncode == 0 and "pqcmig-ok" in proc.stdout
    return {"ok": ok, "kex": used[1] if used else None, "host_key": host[1] if host else None, "server": kind, "ms": round(elapsed, 1), "not_offered_by_simulated_server": unsupported,
            "error": "" if ok else proc.stderr.strip()[-200:]}

"""Start real brokers on loopback and record which TLS 1.3 key exchange each one negotiates (about 20 seconds).

    python scripts/brokers.py --nats nats-server --minio minio --kafka kafka_2.13-4.4.0 --java-home /path/to/jdk-27

Give any of the three. Certificates are the throwaway ones of lab pipeline P3. Writes docs/brokers.json.
This is where the Kafka and NATS entries in policy.yaml come from.
"""
import argparse
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
from pqcmig import lab, openssl, validate  # noqa: E402

# What a client offers. "*" sends a key share for that group in the first message.
CLIENTS = {
    "hybrid": "X25519MLKEM768",
    "classical": "X25519",
    "classical share, hybrid supported": "X25519:X25519MLKEM768",
    "both shares, classical first": "*X25519:*X25519MLKEM768",
}
NATS = {"default": "", "pinned classical": 'curve_preferences: ["CurveP256", "X25519"]',
        "hybrid added": 'curve_preferences: ["X25519MLKEM768", "X25519", "CurveP256"]', "PQ only": 'curve_preferences: ["X25519MLKEM768"]'}
KAFKA = {"default": "", "PQ only": "-Djdk.tls.namedGroups=X25519MLKEM768"}


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextmanager
def running(command, port, log, env=None):
    with log.open("w") as out:
        proc = subprocess.Popen([str(c) for c in command], stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, env={**os.environ, **(env or {})})
        try:
            for _ in range(400):
                with socket.socket() as probe:
                    if probe.connect_ex(("127.0.0.1", port)) == 0:
                        break
                if proc.poll() is not None:
                    raise SystemExit(f"{command[0]} stopped: {log.read_text()[-500:]}")
                time.sleep(0.1)
            else:
                raise SystemExit(f"{command[0]} did not listen in time: {log.read_text()[-500:]}")
            yield
        finally:
            proc.terminate()
            try:
                proc.wait(15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def probe(port):
    out = {}
    for name, groups in CLIENTS.items():
        result = validate.handshake(port, "-groups", groups)
        out[name] = result["group"] if result["ok"] else "refused"
    return out


def nats(binary, tmp, certs, name, setting):
    port, config = free_port(), tmp / f"nats-{name.replace(' ', '-')}.conf"
    # handshake_first lets a plain TLS client connect; by default NATS sends a line of text first.
    config.write_text(f'listen: 127.0.0.1:{port}\ntls {{\n cert_file: "{certs}/broker.crt"\n key_file: "{certs}/broker.key"\n handshake_first: true\n {setting}\n}}\n')
    with running([binary, "-c", config], port, config.with_suffix(".log")):
        return f"nats, {name}", probe(port)


def minio(binary, tmp, certs):
    port, folder = free_port(), tmp / "minio-certs"
    folder.mkdir()
    (folder / "public.crt").write_bytes((certs / "broker.crt").read_bytes())
    (folder / "private.key").write_bytes((certs / "broker.key").read_bytes())
    command = [binary, "server", "--certs-dir", folder, "--address", f"127.0.0.1:{port}", "--console-address", f"127.0.0.1:{free_port()}", tmp / "minio-data"]
    with running(command, port, tmp / "minio.log", {"MINIO_ROOT_USER": "labuser", "MINIO_ROOT_PASSWORD": "labpassword"}):
        return "minio, default", probe(port)


def kafka(home, java_home, tmp, certs, name, options):
    port, controller, slug = free_port(), free_port(), name.replace(" ", "-")
    store, config = tmp / f"kafka-{slug}.pem", tmp / f"kafka-{slug}.properties"
    store.write_bytes((certs / "broker.key").read_bytes() + (certs / "broker.crt").read_bytes())
    config.write_text("\n".join([
        "process.roles=broker,controller", "node.id=1", f"controller.quorum.bootstrap.servers=127.0.0.1:{controller}",
        f"listeners=SSL://127.0.0.1:{port},CONTROLLER://127.0.0.1:{controller}", "controller.listener.names=CONTROLLER",
        "inter.broker.listener.name=SSL", "listener.security.protocol.map=CONTROLLER:PLAINTEXT,SSL:SSL",
        "ssl.keystore.type=PEM", f"ssl.keystore.location={store}", "ssl.truststore.type=PEM", f"ssl.truststore.location={certs}/root.crt",
        "ssl.endpoint.identification.algorithm=", f"log.dirs={tmp}/kafka-{slug}-data", "offsets.topic.replication.factor=1", ""]))
    env = {"LOG_DIR": f"{tmp}/kafka-{slug}-logs", "KAFKA_HEAP_OPTS": "-Xmx512m", "KAFKA_OPTS": options}
    if java_home:
        env["JAVA_HOME"] = str(java_home)
    tool = home / "bin/kafka-storage.sh"
    cluster = subprocess.run([tool, "random-uuid"], capture_output=True, text=True, check=True, env={**os.environ, **env}).stdout.split()[-1]
    subprocess.run([tool, "format", "--standalone", "-t", cluster, "-c", config], capture_output=True, check=True, env={**os.environ, **env})
    with running([home / "bin/kafka-server-start.sh", config], port, config.with_suffix(".log"), env):
        return f"kafka, {name}", probe(port)


def version(command, pattern, env=None):
    done = subprocess.run([str(c) for c in command], capture_output=True, text=True, env={**os.environ, **(env or {})})
    found = re.search(pattern, done.stdout + done.stderr)
    return found[1] if found else "unknown"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--nats")
    parser.add_argument("--minio")
    parser.add_argument("--kafka", type=Path)
    parser.add_argument("--java-home", type=Path)
    parser.add_argument("--out", type=Path, default=REPO / "docs/brokers.json")
    args = parser.parse_args()
    versions = {"openssl client": version([openssl.binary(), "version"], r"OpenSSL (\S+)")}
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        certs, jobs = lab.build(REPO / "lab/pipelines/P3-message-stream", tmp / "p3") / "certs", []
        if args.nats:
            versions["nats-server"] = version([args.nats, "--version"], r"v(\d\S+)")
            jobs += [(nats, args.nats, tmp, certs, *item) for item in NATS.items()]
        if args.minio:
            versions["minio"] = version([args.minio, "--version"], r"RELEASE\.(\S+)")
            jobs.append((minio, args.minio, tmp, certs))
        if args.kafka:
            versions["kafka"] = args.kafka.resolve().name.rpartition("-")[2]
            versions["java"] = version([args.java_home / "bin/java" if args.java_home else "java", "-version"], r'version "([^"]+)"')
            jobs += [(kafka, args.kafka.resolve(), args.java_home, tmp, certs, *item) for item in KAFKA.items()]
        if not jobs:
            parser.error("give at least one of --nats, --minio and --kafka")
        with ThreadPoolExecutor(3) as pool:
            results = dict(pool.map(lambda job: job[0](*job[1:]), jobs))
    report = {"versions": versions, "scope": "Loopback, one broker each, default settings unless named. TLS 1.3 key exchange only.",
              "clients": CLIENTS, "negotiated": results}
    args.out.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(report, indent=1))


main()

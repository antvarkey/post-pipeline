"""Draw a test set at random from release archives, without showing any file's contents.

`draw_set.py lab/sources/set-N.yaml lab/external-N.yaml` writes the files with empty labels marked `todo: true`.
Files that an earlier set already holds are left out.
"""
import argparse
import hashlib
import io
import json
import random
import re
import sys
import tarfile
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath

import yaml

sys.path.insert(0, str(Path(__file__).parent))
from external_eval import download  # noqa: E402

MENTIONS = re.compile(r"(?i)\brsa|ecdsa|ed25519|ecdh|x25519|diffie|\bsha-?1\b|\bmd5\b|tlsv1|\bjwt\b|[RE]S256|secp\d|prime256")
NOT_PRODUCT = re.compile(r"(?i)(^|[/_.-])(tests?|spec|mocks?|fixtures?|examples?|vendor|node_modules|third.?party|testing)([/_.-]|$)"
                         r"|test\w*\.\w+$|\.d\.ts$|\.min\.js$")
MAX_LINES = 1500


def _json(url):
    return json.loads(download(url, 60))


def archive_url(spec):
    kind, name = spec.split(":", 1)
    if kind == "pypi":
        return next(u["url"] for u in _json(f"https://pypi.org/pypi/{name}/json")["urls"] if u["packagetype"] == "sdist")
    if kind == "npm":
        return _json(f"https://registry.npmjs.org/{name}/latest")["dist"]["tarball"]
    if kind == "gem":
        return f"https://rubygems.org/downloads/{name}-{_json(f'https://rubygems.org/api/v1/versions/{name}/latest.json')['version']}.gem"
    if kind == "go":
        return f"https://proxy.golang.org/{name}/@v/{_json(f'https://proxy.golang.org/{name}/@latest')['Version']}.zip"
    if kind == "crate":
        rows = [json.loads(x) for x in download(f"https://index.crates.io/{name[:2]}/{name[2:4]}/{name}", 60).splitlines()]
        version = [r["vers"] for r in rows if not r["yanked"] and "-" not in r["vers"]][-1]
        return f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
    if kind == "maven":
        group, artifact = name.split(":")
        base = f"https://repo1.maven.org/maven2/{group.replace('.', '/')}/{artifact}"
        version = re.search(r"<release>(.*?)<", download(f"{base}/maven-metadata.xml", 60).decode())[1]
        return f"{base}/{version}/{artifact}-{version}-sources.jar"
    if kind == "apache":
        return f"https://archive.apache.org/dist/{name}"
    raise ValueError(f"unknown package kind {kind}")


def members(data):
    """(name, bytes) of every file in a zip, tarball or gem."""
    if data[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                if not info.is_dir():
                    yield info.filename, archive.read(info)
        return
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive:
            if member.name == "data.tar.gz":
                yield from members(archive.extractfile(member).read())
                return
            if member.isfile():
                yield member.name, archive.extractfile(member).read()


def candidates(job):
    suffix, spec = job
    try:
        url = archive_url(spec)
        data = download(url, 120)
    except (OSError, StopIteration, KeyError) as error:
        print(f"skipped {spec}: {error}")
        return suffix, spec, []
    found = []
    for name, content in members(data):
        text = content.decode("utf-8", "replace")
        if PurePosixPath(name).suffix.replace(".cc", ".cpp") == suffix and not NOT_PRODUCT.search(name) \
                and text.count("\n") < MAX_LINES and MENTIONS.search(text):
            found.append({"archive": url, "archive_sha256": hashlib.sha256(data).hexdigest(), "path": name,
                          "sha256": hashlib.sha256(content).hexdigest()})
    return suffix, spec, sorted(found, key=lambda f: f["path"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sources", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    if args.out.exists():
        raise SystemExit(f"{args.out} exists; a set is drawn once")
    config = yaml.safe_load(args.sources.read_text(encoding="utf-8"))
    jobs = [(suffix, spec) for suffix, specs in config["packages"].items() for spec in specs]
    with ThreadPoolExecutor(6) as pool:
        rows = list(pool.map(candidates, jobs))
    seen, names = set(), set()
    for earlier in args.out.parent.glob("external-*.yaml"):
        for entry in yaml.safe_load(earlier.read_text(encoding="utf-8")):
            seen.add(entry["sha256"])
            names.add(PurePosixPath(entry["path"]).name)
    rows = [(s, spec, [f for f in found if f["sha256"] not in seen and PurePosixPath(f["path"]).name not in names]) for s, spec, found in rows]
    draw, chosen = random.Random(config["seed"]), []
    for suffix in config["packages"]:
        pools = [list(found) for s, _, found in rows if s == suffix and found]
        print(suffix, [len(p) for p in pools])
        draw.shuffle(pools)
        picked = []
        while len(picked) < config["per_language"] and any(pools):   # one per package in turn, so no package dominates
            for pool_ in pools:
                if pool_ and len(picked) < config["per_language"]:
                    picked.append(pool_.pop(draw.randrange(len(pool_))))
        chosen += picked
    unique = list({c["sha256"]: c for c in chosen}.values())
    for entry in unique:
        entry |= {"todo": True, "labels": {}}
    args.out.write_text(yaml.safe_dump(unique, sort_keys=False, width=1000), encoding="utf-8", newline="\n")
    print(f"{len(unique)} files")


if __name__ == "__main__":
    main()

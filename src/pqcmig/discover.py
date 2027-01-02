"""Discovery: find cryptography in configs, source code, scripts and key material.

Every finding cites a file and line. Text is matched after comments are removed, and
algorithm names in configs only count when they are the value of a crypto setting.
"""
from __future__ import annotations

import base64
import binascii
import os
import re
import subprocess
from collections.abc import Iterator
from pathlib import Path

from . import openssl
from . import languages
from .model import Finding
from .names import Names
from .prefilter import Lines

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".pqcmig"}
SKIP_FILES = {"pipeline.yaml", "pki.yaml", ".pqc-lab"}   # our own metadata
MAX_BYTES = 2_000_000
HASH_COMMENTS = {".rb", ".py"}   # source languages whose comments start with "#"
C_STYLE = set(languages.BY_SUFFIX) - HASH_COMMENTS
SOURCE = C_STYLE | HASH_COMMENTS
SHELL = {".sh", ".bash"}
# Files with no rules. Reported as uncovered, so "no findings" is never read as "clean".
NO_RULES = {".pl", ".lua", ".dart", ".ex", ".erl", ".hs", ".clj", ".groovy", ".vb", ".fs", ".zig", ".jks", ".p12", ".pfx", ".jar"}
PEM = {".pem", ".crt", ".cer", ".key", ".pub"}

# --- Algorithm names, used on the values of crypto settings --------------------------

HYBRID = re.compile(r"[\w-]*(?:mlkem|sntrup)[\w@.-]*", re.I)
VOCAB = {
    "kex": [
        ("ECDH", re.compile(r"prime256v1|secp(?:256|384|521)r1|(?:Curve)?P-?(?:256|384|521)|x25519|x448|"
                            r"curve25519[\w@.-]*|ecdh-sha2-\w+", re.I)),
        ("DH", re.compile(r"ffdhe\d+|diffie-hellman-[\w-]+", re.I)),
    ],
    "cipher": [
        ("ECDH", re.compile(r"ECDHE?|EECDH", re.I)),
        ("DH", re.compile(r"(?<![A-Z])(?:DHE|EDH|DH(?=\+))(?![A-Z])", re.I)),
        ("RSA", re.compile(r"TLS_RSA_WITH\w+|kRSA|(?<![\w+-])RSA(?=\+)|(?<![\w-])AES(?:128|256)-(?:GCM-)?SHA\d*", re.I)),
        ("3DES", re.compile(r"3DES\w*|DES-CBC3\S*", re.I)),
        ("RC4", re.compile(r"RC4|arcfour\d*", re.I)),
    ],
    "signature": [
        ("RSA", re.compile(r"\b[RP]S(?:256|384|512)\b|ssh-rsa|rsa-sha2-\d+|rsa_\w+|\bRSA[\w+-]*|\w+withRSA", re.I)),
        ("ECDSA", re.compile(r"\bES(?:256|384|512)\b|ecdsa[\w+@.-]*|ECC_NIST_\w+|\w+withECDSA", re.I)),
        ("EDDSA", re.compile(r"eddsa|(?:ssh-)?ed(?:25519|448)", re.I)),
        ("DSA", re.compile(r"ssh-dss|(?<![\w-])DSA\b", re.I)),
        ("ML-DSA", re.compile(r"ml-?dsa-?\d*", re.I)),
        ("SLH-DSA", re.compile(r"slh-?dsa[\w-]*", re.I)),
        ("SHA1", re.compile(r"\w*sha-?1(?!\d)\w*", re.I)),
    ],
    "mac": [("SHA1", re.compile(r"hmac-sha1[\w@.-]*", re.I)), ("MD5", re.compile(r"hmac-md5[\w@.-]*", re.I))],
    "protocol": [("TLS-LEGACY", re.compile(r"SSLv[23]|VersionTLS1[01]\b|TLSv?1(?:[._][01])?(?![._\d])", re.I))],
}
KEX_KEYS = re.compile(r"(?:ecdhcurves?|curves|curvepreferences|groups|namedgroups|kexalgorithms)$")
CIPHER_KEYS = re.compile(r"(?:ciphers|ciphersuites?|cipherstring)$")
SIG_KEYS = re.compile(r"(?:hostkeyalgorithms|pubkeyaccepted(?:algorithms|keytypes)|casignaturealgorithms|"
                      r"sigalgs|algs?|algorithms?|keytype|keyspec)$")
# Kubernetes takes these settings as IANA group numbers.
GROUP_IDS = {"23": "secp256r1", "24": "secp384r1", "25": "secp521r1", "29": "X25519", "30": "X448", "512": "MLKEM512", "513": "MLKEM768",
             "514": "MLKEM1024", "4587": "SecP256r1MLKEM768", "4588": "X25519MLKEM768", "4589": "SecP384r1MLKEM1024"}
MAC_KEYS = re.compile(r"^macs$")
PROTO_KEYS = re.compile(r"(?:protocols?|minprotocol|tlsminversion|tlsminimumprotocolversion)$")
KEY_VALUE = re.compile(r"""^\s*(?:-\s+)?(?:export\s+|ENV\s+|ARG\s+)?["']?([A-Za-z][\w.\-]*)["']?\s*(?::|=|\s)\s*(.*)$""")
LIST_ITEM = re.compile(r"""^\s*(?:-\s+\S|["'][^"':]+["']\s*,?\s*$)""")
JSON_PAIR = re.compile(r'"([\w.\-]+)"\s*:\s*"([^"]*)"')
INLINE = re.compile(r"(?:^|[\s\"'])-?-?D?(curves|ciphers|sigalgs|groups|jdk\.tls\.namedGroups|https\.protocols|"
                    r"tls-curve-preferences|tls-cipher-suites|tls-min-version)[\s=]+"
                    r"[\"']?([^\s\"']+)")

# --- Direct patterns: API calls, commands and key paths ------------------------------


def _p(family, primitive, pattern, flags=0):
    return family, primitive, re.compile(pattern, flags)


SOURCE_RULES = [
    _p("RSA", "signature", r"\brsa\.(?:generate_private_key|GenerateKey|Sign\w+|newkeys)|RSA\.generate|RSAKey\b"),
    _p("RSA", "pke", r"padding\.OAEP|rsa\.(?:Encrypt|Decrypt)OAEP|RSA/ECB|RSA-OAEP|publicEncrypt"),
    _p("RSA", "signature", r"getInstance\(\s*\"(?:RSA|\w+withRSA)\"|createSign\(\s*['\"]RSA|"
                           r"generateKeyPair(?:Sync)?\(\s*['\"]rsa|\bx509\.SHA\d+WithRSA\w*|padding\.PSS"),
    _p("RSA", "signature", r"[\"'][RP]S(?:256|384|512)[\"']|(?:SigningMethod|SignatureAlgorithm\.)[RP]S\d{3}"),
    _p("ECDSA", "signature", r"\bec\.(?:generate_private_key|ECDSA)|\becdsa\.(?:GenerateKey|Sign\w*)|"
                             r"getInstance\(\s*\"(?:EC|\w+withECDSA\w*)\"|ECGenParameterSpec\(|generateKeyPair(?:Sync)?\(\s*['\"]ec['\"]"),
    _p("ECDSA", "signature", r"[\"']ES(?:256|384|512)[\"']|(?:SigningMethod|SignatureAlgorithm\.)ES\d{3}"),
    _p("EDDSA", "signature", r"\bed25519\.(?:GenerateKey|Sign|Ed25519PrivateKey)|Ed25519PrivateKey\.generate"),
    _p("ECDH", "kex", r"\bec\.ECDH\b|\becdh\.(?:P\d+|X25519)\(|tls\.(?:CurveP\d+|X25519)\b|X25519PrivateKey|"
                      r"getInstance\(\s*\"(?:ECDH|X25519|XDH)\"|createECDH\(|set_ecdh_curve\(|ecdhCurve\s*:|"
                      r"set_ciphers\([^)]*ECDH"),
    _p("DH", "kex", r"\bdh\.generate_parameters|getInstance\(\s*\"(?:DH|DiffieHellman)\"|createDiffieHellman\("),
    _p("SHA1", "hash", r"hashlib\.sha1|hashes\.SHA1\b|\bsha1\.(?:New|Sum)|getInstance\(\s*\"SHA-?1\"|createHash\(\s*['\"]sha1"),
    _p("MD5", "hash", r"hashlib\.md5|\bmd5\.(?:New|Sum)|getInstance\(\s*\"MD5\"|createHash\(\s*['\"]md5"),
    _p("TLS-LEGACY", "protocol", r"tls\.VersionTLS1[01]\b|PROTOCOL_TLSv1(?:_1)?\b|TLSVersion\.TLSv1(?:_1)?\b"),
]
COMMAND_RULES = [
    _p("RSA", "signature", r"openssl\s+genrsa|-newkey\s+rsa|-algorithm\s+rsa\b|ssh-keygen\b.*-t\s*rsa|-keyalg\s+RSA", re.I),
    _p("ECDSA", "signature", r"ecparam\b|ec_paramgen_curve|ssh-keygen\b.*-t\s*ecdsa|-keyalg\s+EC\b|"
                             r"\bcosign\s+(?:sign|generate-key-pair)", re.I),
    _p("EDDSA", "signature", r"ssh-keygen\b.*-t\s*ed25519|-algorithm\s+ed25519", re.I),
    _p("DH", "kex", r"openssl\s+dhparam", re.I),
    _p("SHA1", "hash", r"(?:openssl|req|x509|dgst)\b.*\s-sha1\b|\bsha1sum\b"),
    _p("MD5", "hash", r"\bmd5sum\b|dgst\b.*\s-md5\b"),
]
CONFIG_RULES = [
    _p("RSA", "signature", r"(?:HostKey|IdentityFile)\s+\S*rsa\S*"),
    _p("ECDSA", "signature", r"(?:HostKey|IdentityFile)\s+\S*ecdsa\S*"),
    _p("EDDSA", "signature", r"(?:HostKey|IdentityFile)\s+\S*ed25519\S*"),
    _p("DH", "kex", r"ssl_dhparam\s+\S+|ssl-dh-param-file\s+\S+"),
    _p("RSA", "pke", r"RSAES_OAEP\w*|RSA-OAEP[\w-]*"),
    _p("EDDSA", "signature", r"openssh_keypair:.*type:\s*ed25519"),
    _p("RSA", "signature", r"openssh_keypair:.*type:\s*rsa"),
    _p("ECDSA", "signature", r"openssh_keypair:.*type:\s*ecdsa"),
    _p("TLS-LEGACY", "protocol", r"ELBSecurityPolicy-(?:TLS13-1-[01]|TLS-1-[01]|2015-\d\d|2016-08)\b[\w-]*"),
    _p("RSA", "signature", r"^ssh-rsa\s+AAAA"),
    _p("EDDSA", "signature", r"^ssh-ed25519\s+AAAA"),
]


def language(path: Path) -> str:
    if path.suffix in SOURCE:
        return "source"
    if path.suffix in SHELL or path.name in {"Dockerfile", "Makefile"}:
        return "shell"
    return "config"


def component(path: Path) -> str:
    name = path.name.lower()
    if path.suffix in PEM:
        return "pki"
    if name.startswith(("sshd_config", "ssh_config")) or name == "authorized_keys":
        return "openssh"
    if name == "signing.yaml":
        return "signing"
    if name.endswith(".properties"):
        return "kafka"
    for word in ("nginx", "nats", "jwt", "haproxy", "envoy"):
        if word in name:
            return word
    return "source" if language(path) in {"source", "shell"} else "other"


CHAR_LITERALS = {".rs", ".swift", ".cs", ".java", ".scala", ".kt", ".kts"} | {s for s, rules in languages.BY_SUFFIX.items() if rules is languages.C}
CHAR = re.compile(r"'(?:\\[^\n]{1,10}?|[^'\\\n])'")


# The only characters that can start a comment or a string; everything between them is copied in one piece.
SPECIAL = {(c, h): re.compile("|".join([r"/[*/]"] * c + [r"(?<!\S)#(?!\[)"] * h + ["[\"`']"])) for c in (0, 1) for h in (0, 1)}
STRING_END = {q: re.compile(rf"(?:[^{q}\\\n]|\\[\s\S])*(?:{q}|\n|\\?\Z)") for q in "\"`'"}


def strip_comments(text: str, path: Path) -> list[str]:
    """Blank out comments while keeping line numbers. Quoted text is preserved."""
    suffix = path.suffix
    if suffix == ".json":
        return text.split("\n")
    c_style = suffix in C_STYLE
    special = SPECIAL[c_style, not c_style or suffix == ".php"]
    if suffix == ".py":
        text = re.sub(r'(?m)^\s*[rb]?("""|\'\'\')[\s\S]*?\1', lambda m: "\n" * m[0].count("\n"), text)
    if suffix == ".rb":
        text = re.sub(r"(?ms)^=begin\b.*?^=end\b[^\n]*", lambda m: "\n" * m[0].count("\n"), text)
    out, at = [], 0
    while found := special.search(text, at):
        start, token = found.start(), found[0]
        out.append(text[at:start])
        if token == "/*":
            end = text.find("*/", start + 2)
            at = end + 2 if end >= 0 else len(text)
            out.append("\n" * text.count("\n", start, at))
        elif token in {"//", "#"}:
            end = text.find("\n", start)
            at = end if end >= 0 else len(text)
        elif token == "'" and suffix in CHAR_LITERALS and not CHAR.match(text, start):
            at = start + 1   # a Rust lifetime or a digit separator, not a string
            out.append(token)
        else:
            at = STRING_END[token].match(text, start + 1).end()
            out.append(text[start:at])
    out.append(text[at:])
    return "".join(out).split("\n")


def _match_vocab(kind: str, value: str) -> list[tuple[str, str, str]]:
    """Return (family, primitive, matched text) for algorithm names in a setting's value."""
    hits = []
    if kind == "kex":
        value = re.sub(r"(?<![\w.-])\d+(?![\w.-])", lambda m: GROUP_IDS.get(m[0], m[0]), value)
        hybrids = HYBRID.findall(value)
        if hybrids:
            pure = all(h.upper().startswith("MLKEM") and "X25519" not in h.upper() for h in hybrids)
            hits.append(("ML-KEM" if pure else "HYBRID-KEM", "kex", ",".join(hybrids)))
        value = HYBRID.sub(" ", value)
    if kind == "cipher":   # "!3DES" and "-RC4" switch a cipher off
        value = re.sub(r"(?<![\w])[!-][\w+-]+", " ", value)
    for family, pattern in VOCAB[kind]:
        found = [m.group(0) for m in pattern.finditer(value)]
        if found:
            primitive = kind if kind != "cipher" else {"3DES": "cipher", "RC4": "cipher"}.get(family, "kex")
            if family == "SHA1" or kind == "mac":
                primitive = "hash"
            hits.append((family, primitive, ",".join(dict.fromkeys(found))))
    return hits


def _setting_kind(key: str) -> str | None:
    norm = re.sub(r"[._\-]", "", key).lower()
    for kind, pattern in (("kex", KEX_KEYS), ("cipher", CIPHER_KEYS), ("signature", SIG_KEYS), ("protocol", PROTO_KEYS), ("mac", MAC_KEYS)):
        if pattern.search(norm):
            return kind
    return None


def scan_text(path: Path, raw: str, rel: str, pipeline: str) -> list[Finding]:
    original, lines = raw.split("\n"), strip_comments(raw, path)
    lang, comp, stripped = language(path), component(path), "\n".join(lines)
    rules = {"source": SOURCE_RULES, "shell": COMMAND_RULES + CONFIG_RULES,
             "config": CONFIG_RULES + COMMAND_RULES}[lang]
    if lang == "source":
        # The use is counted, not the import.
        if path.suffix == ".py":
            lines = languages.MANY_IMPORTS.sub(lambda m: "\n" * m[0].count("\n"), stripped).split("\n")
        suffix = path.suffix
        lines = ["" if languages.IMPORT.match(line) and "(" not in line and "=" not in line else languages.code_only(line, suffix) for line in lines]
    ready = Lines(lines)
    candidates, inline = ready.candidates(rules, lambda rule: rule[2]), ready.candidates([INLINE])
    matcher = languages.Matcher(path.suffix, stripped, ready) if lang == "source" else None
    names = Names(lines, stripped, ready, path.suffix) if lang == "source" else None
    is_json = path.suffix == ".json"
    findings: dict[tuple, Finding] = {}
    open_list = None   # kind of a setting whose values continue on later lines

    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        hits = []
        for family, primitive, pattern in candidates.get(number - 1, ()):
            match = pattern.search(line)
            if match:
                hits.append((family, primitive, match.group(0).strip(), "pattern"))
        if matcher:
            hits += [(*h, "pattern") for h in names.not_implemented_here(matcher.match(number - 1, line)) + names.match(number - 1, line)]
            for kind, value in matcher.list_values(number - 1, line):
                hits += [(*h, "option") for h in _match_vocab(kind, value)]
        else:
            body = re.sub(r"^(\s*)ssl_conf_command\s+", r"\1", line)
            match = KEY_VALUE.match(body)
            if open_list and LIST_ITEM.match(line):
                hits += [(*h, "setting") for h in _match_vocab(open_list, line)]
            else:
                kind = _setting_kind(match[1]) if match else None
                value = match[2].strip() if match else ""
                open_list = kind if value in {"", "["} else None
                if kind:
                    hits += [(*h, "setting") for h in _match_vocab(kind, value)]
        for key, value in (INLINE.findall(line) if number - 1 in inline else []) + (JSON_PAIR.findall(line) if is_json else []):
            kind = _setting_kind(key)
            if kind:
                hits += [(*h, "option") for h in _match_vocab(kind, value)]
        for family, primitive, params, detector in hits:
            # One finding per line and family: RSA signing and RSA wrapping on one line are one change.
            findings.setdefault((number, family), Finding(
                rel, number, family, primitive, params, original[number - 1].strip()[:200], detector, comp, pipeline))
    counted_elsewhere = names.only_defined({(number - 1, family) for number, family in findings}) if names else ()
    return [f for f in findings.values() if f.line - 1 not in counted_elsewhere]


# Family of a key from what OpenSSL prints. The numbers are how releases before 3.5 show ML-DSA and SLH-DSA.
KEY_TYPES = [("RSA", r"rsaEncryption|rsassaPss|^Modulus:"), ("ML-DSA", r"ML-DSA-\d+|2\.16\.840\.1\.101\.3\.4\.3\.1[789]\b"),
             ("SLH-DSA", r"SLH-DSA-[\w-]+|2\.16\.840\.1\.101\.3\.4\.3\.(?:2\d|3[01])\b"), ("ML-KEM", r"ML-KEM-\d+"),
             ("EDDSA", r"ED25519|ED448"), ("ECDH", r"X25519|X448"), ("DH", r"DH Public-Key|dhKeyAgreement|X9\.42 DH"),
             ("ECDSA", r"id-ecPublicKey|ASN1 OID: \w+|NIST CURVE"), ("DSA", r"dsaEncryption|^Q:")]
KEY_TYPES = [(family, re.compile(pattern, re.M)) for family, pattern in KEY_TYPES]
SSH_TYPES = {b"ssh-rsa": "RSA", b"ssh-ed25519": "EDDSA", b"ecdsa-sha2-": "ECDSA", b"ssh-dss": "DSA"}
PEM_BLOCK = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----[\s\S]+?-----END \1-----")


def _key(label: str, block: str) -> tuple[str | None, str, str]:
    """(family, details, full description) of one PEM object. Only public parameters are read out or reported."""
    if label == "OPENSSH PRIVATE KEY":   # names its key type before the encrypted part, so no passphrase is needed
        try:
            head = base64.b64decode("".join(block.split("\n")[1:-1]))[:400]
        except binascii.Error:
            return None, "", ""
        family = next((f for name, f in SSH_TYPES.items() if name in head), None)
        return family, f"{family} (OpenSSH key)", ""
    if label.endswith("CERTIFICATE"):
        text = _openssl(["x509", "-noout", "-text"], block)
        # Not the whole text: an EC certificate issued by an ML-DSA authority names both.
        about = text.partition("Public Key Algorithm:")[2].partition("X509v3 extensions:")[0].partition("Signature Algorithm:")[0]
    elif label.endswith("PRIVATE KEY"):
        text = about = _openssl(["pkey", "-noout", "-text_pub", "-passin", "pass:"], block)
    elif label == "PUBLIC KEY":
        text = about = _openssl(["pkey", "-pubin", "-noout", "-text"], block)
    else:
        return None, "", ""
    for family, pattern in KEY_TYPES:
        if found := pattern.search(about):
            size = re.search(r"\((\d+) bit", about)
            name = found[0] if found[0].startswith(family) else family
            return family, f"{family} {size[1]} bit" if size else name, text
    # A passphrase hides the key, but the older formats still name its type: "RSA PRIVATE KEY".
    family = {"RSA": "RSA", "EC": "ECDSA", "DSA": "DSA"}.get(label.removesuffix(" PRIVATE KEY"))
    return family, f"{family} (details unreadable)", text


def _pem_objects(raw: str, rel: str, pipeline: str, seen: set[str], line: int | None = None) -> tuple[list[Finding], list[str]]:
    """Inspect certificates and keys. Returns findings, and a note for each object that could not be read.

    `line` is where the text came from, if it was decoded from a single line of a larger file.
    """
    findings: dict[tuple, Finding] = {}
    unread = []

    def add(number, family, primitive, detail, evidence):
        findings.setdefault((number, family), Finding(rel, number, family, primitive, detail, evidence, "pem", "pki", pipeline))

    for match in PEM_BLOCK.finditer(raw):
        label, block = match[1], match[0]
        if block in seen:   # the same certificate repeated in a chain file is one asset
            continue
        seen.add(block)
        number = line or raw.count("\n", 0, match.start()) + 1
        family, detail, text = _key(label, block)
        if family:
            add(number, family, {"ECDH": "kex", "DH": "kex", "ML-KEM": "kex"}.get(family, "signature"), detail, f"{label.title()}: {detail}")
        else:
            unread.append(f"{rel}:{number}: {label.lower()} could not be read (damaged, encrypted or unsupported)")
        if label.endswith("CERTIFICATE") and re.search(r"Signature Algorithm: \S*sha1", text, re.I):
            add(number, "SHA1", "hash", "sha1 certificate signature", "Certificate signed with SHA-1")
    return list(findings.values()), unread


def scan_pem(raw: str, rel: str, pipeline: str, seen: set[str]) -> tuple[list[Finding], list[str]]:
    if not PEM_BLOCK.search(raw):
        return [], [f"{rel}: no complete PEM object"]
    return _pem_objects(raw, rel, pipeline, seen)


BASE64_PEM = re.compile(r"LS0tLS1CRUdJTi[A-Za-z0-9+/]+=*")   # "-----BEGIN", as in a Kubernetes Secret or kubeconfig


def scan_embedded(raw: str, rel: str, pipeline: str, seen: set[str]) -> tuple[list[Finding], list[str]]:
    """Certificates and keys inside a config file, as indented PEM text or in base64."""
    findings, unread = [], []
    if "-----BEGIN " in raw:
        findings, unread = _pem_objects("\n".join(line.strip() for line in raw.split("\n")), rel, pipeline, seen)
    for match in BASE64_PEM.finditer(raw):
        line = raw.count("\n", 0, match.start()) + 1
        try:
            text = base64.b64decode(match[0]).decode("utf-8", errors="replace").replace("\r\n", "\n")
        except binascii.Error:
            text = ""
        if not PEM_BLOCK.search(text):
            unread.append(f"{rel}:{line}: base64 PEM could not be read")
        found, notes = _pem_objects(text, rel, pipeline, seen, line)
        findings, unread = findings + found, unread + notes
    return findings, unread


def _openssl(args: list[str], data: str) -> str:
    try:
        return subprocess.run([openssl.binary(), *args], input=data, capture_output=True, text=True,
                              errors="replace", timeout=15, env=openssl.env()).stdout
    except subprocess.TimeoutExpired:
        return ""


# (file name, TLS or SSH is in use, key exchange is set, what decides otherwise)
DEFAULT_KEX = [
    (re.compile(r"\.conf$"), re.compile(r"(?m)^\s*listen\s[^;]*\bssl\b"), 
     re.compile(r"ssl_ecdh_curve|ssl_conf_command\s+(?:Groups|Curves)"), "OpenSSL"),
    (re.compile(r"nats.*\.conf$"), re.compile(r"(?m)^\s*tls\b"), re.compile(r"curve_preferences"), "the Go release nats-server was built with"),
    (re.compile(r"\.properties$"), re.compile(r"(?m)^\s*(?:listeners|security\.protocol|security\.inter\.broker\.protocol)\s*=.*SSL"),
     re.compile(r"ssl\.named\.groups"), "the Java release, or jdk.tls.namedGroups"),
    (re.compile(r"^sshd?_config"), re.compile(r"\S"), re.compile(r"(?mi)^\s*KexAlgorithms\b"), "OpenSSH"),
]


def default_kex(path: Path, raw: str) -> str | None:
    """Name what decides key exchange where a config leaves it open. Such a file may be PQ or not; the text cannot tell."""
    checks = [check for check in DEFAULT_KEX if check[0].search(path.name)]
    text = "\n".join(strip_comments(raw, path)) if checks else ""
    return next((decider for _, in_use, chosen, decider in checks if in_use.search(text) and not chosen.search(text)), None)


def _files(root: Path, errors: list[str]) -> Iterator[tuple[Path, str]]:
    """Files to look at, without descending into skipped folders. Folders that cannot be opened are added to `errors`."""
    def note(error):
        errors.append(f"{Path(error.filename).relative_to(root).as_posix()}: {error.strerror}")

    for folder, folders, names in os.walk(root, onerror=note):
        folders[:] = [f for f in folders if f not in SKIP_DIRS]
        for name in names:
            path = Path(folder, name)
            if name not in SKIP_FILES and name not in SKIP_DIRS and path.is_file():
                yield path, path.relative_to(root).as_posix()


def _scan_file(path: Path, rel: str, pipeline: str, seen: set[str]) -> tuple[list[Finding], list[str]]:
    if path.is_symlink():
        return [], [rel]
    try:
        data = path.read_bytes() if path.stat().st_size <= MAX_BYTES else b"\0"
    except OSError as error:
        return [], [f"{rel}: {error.strerror}"]
    if b"\0" in data[:4096]:
        return [], [rel]
    raw = data.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    # Private keys often have no extension (id_rsa), so the content decides too.
    if raw.lstrip().startswith("-----BEGIN ") or path.suffix.lower() in PEM and "-----BEGIN " in raw:
        return scan_pem(raw, rel, pipeline, seen)
    notes = [rel] if path.suffix.lower() in NO_RULES else []
    if decider := default_kex(path, raw):
        notes.append(f"{rel}: key exchange is not set, so it depends on {decider}")
    findings = scan_text(path, raw, rel, pipeline)
    if language(path) == "config":
        found, unread = scan_embedded(raw, rel, pipeline, seen)
        findings, notes = findings + found, notes + unread
    return findings, notes


def scan(root: Path, pipeline: str = "") -> tuple[list[Finding], list[str]]:
    """Scan a pipeline directory. Returns findings, and what was not (fully) covered: a path, with a reason where there is one."""
    root = Path(root)
    if not root.is_dir():
        raise NotADirectoryError(f"{root} is not a directory")
    pipeline = pipeline or root.name
    findings, uncovered, seen = [], [], set()
    # Chain files go last so a certificate is attributed to its own file, not the bundle.
    for path, rel in sorted(_files(root, uncovered), key=lambda f: (".fullchain." in f[0].name, f[1])):
        found, notes = _scan_file(path, rel, pipeline, seen)
        findings += found
        uncovered += notes
    return findings, uncovered

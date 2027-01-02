"""Discovery: find cryptography in configs, source code, scripts and key material.

Every finding cites a file and line. Text is matched after comments are removed, and
algorithm names in configs only count when they are the value of a crypto setting.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

from . import openssl
from . import languages
from . import names
from . import resolve, syntax
from .model import Finding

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
# ML-DSA signed together with a classical key, as OpenSSH 10.7 does. Safe while either half holds.
COMPOSITE = re.compile(r"[\w-]*mldsa\d+-(?:ed25519|p\d+)[\w@.-]*", re.I)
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
        ("DSA", re.compile(r"ssh-dss|\bDSA\b", re.I)),
        ("ML-DSA", re.compile(r"ml-?dsa-?\d*", re.I)),
        ("SHA1", re.compile(r"\w*sha-?1(?!\d)\w*", re.I)),
    ],
    "mac": [("SHA1", re.compile(r"hmac-sha1[\w@.-]*", re.I)), ("MD5", re.compile(r"hmac-md5[\w@.-]*", re.I))],
    "protocol": [("TLS-LEGACY", re.compile(r"SSLv[23]|TLSv?1(?:[._][01])?(?![._\d])", re.I))],
}
KEX_KEYS = re.compile(r"(?:ecdhcurves?|curves|curvepreferences|groups|namedgroups|kexalgorithms)$")
CIPHER_KEYS = re.compile(r"(?:ciphers|ciphersuites?|cipherstring)$")
SIG_KEYS = re.compile(r"(?:hostkeyalgorithms|pubkeyaccepted(?:algorithms|keytypes)|casignaturealgorithms|"
                      r"sigalgs|algs?|algorithms?|keytype|keyspec)$")
MAC_KEYS = re.compile(r"^macs$")
PROTO_KEYS = re.compile(r"(?:protocols?|minprotocol|tlsminversion|tlsminimumprotocolversion)$")
KEY_VALUE = re.compile(r"""^\s*(?:-\s+)?(?:export\s+|ENV\s+|ARG\s+)?["']?([A-Za-z][\w.\-]*)["']?\s*(?::|=|\s)\s*(.*)$""")
LIST_ITEM = re.compile(r"""^\s*(?:-\s+\S|["'][^"':]+["']\s*,?\s*$)""")
JSON_PAIR = re.compile(r'"([\w.\-]+)"\s*:\s*"([^"]*)"')
INLINE = re.compile(r"(?:^|[\s\"'])-?-?D?(curves|ciphers|sigalgs|groups|jdk\.tls\.namedGroups|https\.protocols)[\s=]+"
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
                             r"getInstance\(\s*\"(?:EC|\w+withECDSA)\"|ECGenParameterSpec\(\s*\"|generateKeyPair(?:Sync)?\(\s*['\"]ec['\"]"),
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
    _p("ML-DSA", "signature", r"ssh-keygen\b.*-t\s*(?:ssh-)?mldsa", re.I),
    _p("DH", "kex", r"openssl\s+dhparam", re.I),
    _p("SHA1", "hash", r"(?:openssl|req|x509|dgst)\b.*\s-sha1\b|\bsha1sum\b"),
    _p("MD5", "hash", r"\bmd5sum\b|dgst\b.*\s-md5\b"),
]
CONFIG_RULES = [
    _p("RSA", "signature", r"(?:HostKey|IdentityFile)\s+\S*rsa\S*"),
    _p("ECDSA", "signature", r"(?:HostKey|IdentityFile)\s+\S*ecdsa\S*"),
    _p("EDDSA", "signature", r"(?:HostKey|IdentityFile)\s+(?!\S*mldsa)\S*ed25519\S*"),
    _p("ML-DSA", "signature", r"(?:HostKey|IdentityFile)\s+\S*mldsa\S*"),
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


def strip_comments(text: str, path: Path) -> list[str]:
    """Blank out comments while keeping line numbers. Quoted text is preserved."""
    suffix = path.suffix
    c_style = suffix in C_STYLE
    hash_style = not c_style or suffix == ".php"
    if path.suffix == ".json":
        return text.splitlines()
    if path.suffix == ".py":
        text = re.sub(r'(?m)^\s*[rb]?("""|\'\'\')[\s\S]*?\1', lambda m: "\n" * m[0].count("\n"), text)
    if suffix == ".rb":
        text = re.sub(r"(?ms)^=begin\b.*?^=end\b[^\n]*", lambda m: "\n" * m[0].count("\n"), text)
    out, quote, block, i = [], "", False, 0
    while i < len(text):
        ch, two = text[i], text[i:i + 2]
        if block:
            if two == "*/":
                block, i = False, i + 1
            elif ch == "\n":
                out.append(ch)
        elif quote:
            out.append(ch)
            if ch == "\\" and i + 1 < len(text):
                out.append(text[i + 1])
                i += 1
            elif ch == quote or ch == "\n":
                quote = ""
        elif c_style and two == "/*":
            block, i = True, i + 1
        elif (c_style and two == "//") or (hash_style and ch == "#" and text[i:i + 2] != "#[" and (i == 0 or text[i - 1].isspace())):
            while i < len(text) and text[i] != "\n":
                i += 1
            continue
        else:
            # A lone apostrophe in these languages is a Rust lifetime or a digit separator, not a string.
            if ch in "\"`" or ch == "'" and (suffix not in CHAR_LITERALS or CHAR.match(text, i)):
                quote = ch
            out.append(ch)
        i += 1
    return "".join(out).split("\n")


def _match_vocab(kind: str, value: str) -> list[tuple[str, str, str]]:
    """Return (family, primitive, matched text) for algorithm names in a setting's value."""
    hits = []
    if kind == "kex":
        hybrids = HYBRID.findall(value)
        if hybrids:
            pure = all(h.upper().startswith("MLKEM") and "X25519" not in h.upper() for h in hybrids)
            hits.append(("ML-KEM" if pure else "HYBRID-KEM", "kex", ",".join(hybrids)))
        value = HYBRID.sub(" ", value)
    if kind == "signature" and (composite := COMPOSITE.findall(value)):
        hits.append(("ML-DSA", "signature", ",".join(composite)))
        value = COMPOSITE.sub(" ", value)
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


def _repeats_next(lines: list[str], number: int) -> bool:
    """`name: 'ES256',` right above `value: 'ES256',` is the label of the same option."""
    label = re.match(r"""\s*(?:name|label|title)\s*:\s*(["'][\w.-]+["']),?\s*$""", lines[number - 1])
    return bool(label) and number < len(lines) and bool(re.match(r"\s*(?:value|id)\s*:\s*" + re.escape(label[1]), lines[number]))


AGREES = re.compile(r"\bdh_compute_key\b|\bECDH_compute_key\(")
SIGNS = re.compile(r"(?i)ecdsa|dsa_(?:sign|verify)|\.(?:sign|verify)\w*\(")


def _ephemeral(lines: list[str], number: int) -> bool:
    """An EC_KEY that is then handed to a key exchange is ECDH, not ECDSA."""
    text = "\n".join(lines)
    if AGREES.search(text) and not SIGNS.search(text):
        return True
    made = re.search(r"(\w+)\s*=\s*EC_KEY_new", lines[number - 1])
    return bool(made) and bool(re.search(rf"(?:set_tmp_ecdh|ECDH_compute_key)\([^;]*\b{made[1]}\b", "\n".join(lines[number:number + 10])))


def scan_text(path: Path, rel: str, pipeline: str) -> list[Finding]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    original, lines = raw.splitlines(), strip_comments(raw, path)
    lang, comp, stripped = language(path), component(path), "\n".join(lines)
    rules = {"source": SOURCE_RULES, "shell": COMMAND_RULES + CONFIG_RULES,
             "config": CONFIG_RULES + COMMAND_RULES}[lang]
    findings: dict[tuple, Finding] = {}
    context = names.Names(lines, path) if lang == "source" else None
    open_list = None   # kind of a setting whose values continue on later lines

    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        hits = []
        if lang == "source" and languages.IMPORT.match(line) and not re.search("[(=]", line):
            continue   # the use is counted, not the import
        if lang == "source":
            if number in context.vocabulary | context.labels or _repeats_next(lines, number):
                continue   # a name for an algorithm; its uses are counted
            line = languages.code_only(line)
        for family, primitive, pattern in rules:
            match = pattern.search(line)
            if match:
                hits.append((family, primitive, match.group(0).strip(), "pattern"))
        if lang == "source":
            hits += [(*h, "pattern") for h in languages.match(line, path.suffix, stripped, context, number)]
            for kind, call in languages.LIST_CALLS:
                for value in call.findall(line):
                    hits += [(*h, "option") for h in _match_vocab(kind, value)]
        if lang != "source":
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
        for key, value in INLINE.findall(line) + (JSON_PAIR.findall(line) if path.suffix == ".json" else []):
            kind = _setting_kind(key)
            if kind:
                hits += [(*h, "option") for h in _match_vocab(kind, value)]
        if lang == "source":
            hits = [("ECDH", "kex", *h[2:]) if h[0] == "ECDSA" and _ephemeral(lines, number) else h for h in hits]
        for family, primitive, params, detector in hits:
            # One finding per line and family: RSA signing and RSA wrapping on one line are one change.
            findings.setdefault((number, family), Finding(
                rel, number, family, primitive, params, original[number - 1].strip()[:200], detector, comp, pipeline,
                *ROLES[detector]))
    return list(findings.values())


ROLES = {"pattern": ("uses", 0.7), "setting": ("selects", 0.9), "option": ("selects", 0.8)}


def scan_syntax(root: Path, files: dict[Path, str], pipeline: str) -> tuple[list[Finding], set[Path]]:
    """Findings from parsed source, and the files handled. Files the parser cannot read are left to the patterns."""
    modules, handled = [], set()
    for path in files:
        if path.suffix not in syntax.LANGUAGES:
            continue
        handled.add(path)
        if not resolve.RELEVANT.search(path.read_text(encoding="utf-8", errors="replace")):
            continue
        try:
            modules.append(syntax.parse(path))
        except (RecursionError, AttributeError, IndexError):   # a tree shape the reader does not know
            handled.discard(path)
    findings = []
    resolved = resolve.scan(root, modules)
    handled -= {m.path for m in modules} - resolved.keys()
    for path, uses in resolved.items():
        lines = path.read_bytes().decode("utf-8", "replace").split("\n")
        findings += [Finding(files[path], u.line, u.family, u.primitive, u.params, lines[u.line - 1].strip()[:200], "syntax", component(path),
                             pipeline, u.role, u.confidence) for u in uses]
    return findings, handled


PUBLIC_KEY = [("RSA", r"RSA Public-Key|rsaEncryption|Modulus:"), ("ML-DSA", r"ML-DSA-\d+"),
              ("EDDSA", r"ED25519|ED448"), ("ECDSA", r"id-ecPublicKey|ASN1 OID: \w+|NIST CURVE")]


def scan_pem(path: Path, rel: str, pipeline: str, seen: set[str]) -> list[Finding]:
    """Inspect certificates and keys. Only public parameters are read out or reported."""
    text = path.read_text(encoding="utf-8", errors="replace")
    findings = []
    for match in re.finditer(r"-----BEGIN ([A-Z ]+)-----[\s\S]+?-----END \1-----", text):
        if match[0] in seen:   # the same certificate repeated in a chain file is one asset
            continue
        seen.add(match[0])
        label, line = match[1], text.count("\n", 0, match.start()) + 1
        if label == "CERTIFICATE":
            proc = _pipe(["x509", "-noout", "-text"], match[0])
        elif label.endswith("PRIVATE KEY"):
            public = _pipe(["pkey", "-pubout"], match[0])
            proc = _pipe(["pkey", "-pubin", "-noout", "-text"], public)
        elif label == "PUBLIC KEY":
            proc = _pipe(["pkey", "-pubin", "-noout", "-text"], match[0])
        else:
            continue
        size = re.search(r"\((\d+) bit", proc)
        family = next((f for f, pattern in PUBLIC_KEY if re.search(pattern, proc)), None)
        if family:
            detail = f"{family} {size[1]} bit" if size and family != "ML-DSA" else re.search(r"ML-DSA-\d+|$", proc)[0] or family
            findings.append(Finding(rel, line, family, "signature", detail, f"{label.title()}: {detail}",
                                    "pem", "pki", pipeline, "uses", 1.0))
        if label == "CERTIFICATE" and re.search(r"Signature Algorithm: \S*sha1", proc, re.I):
            findings.append(Finding(rel, line, "SHA1", "hash", "sha1 certificate signature",
                                    "Certificate signed with SHA-1", "pem", "pki", pipeline, "uses", 1.0))
    return findings


def _pipe(args: list[str], data: str) -> str:
    proc = subprocess.run([openssl.binary(), *args], input=data, capture_output=True, text=True,
                          errors="replace", timeout=15, env=openssl.env())
    return proc.stdout


def scan(root: Path, pipeline: str = "", parser: bool | None = None) -> tuple[list[Finding], list[str]]:
    """Scan a pipeline directory. Returns findings and the files not (fully) covered.

    Python, Go and Java are parsed when tree-sitter is installed (`parser=None`). `parser=False` uses text patterns for them too.
    """
    parser = syntax.available() if parser is None else parser
    root, pipeline = Path(root), pipeline or Path(root).name
    findings, skipped, seen, text_files = [], [], set(), {}
    # Chain files go last so a certificate is attributed to its own file, not the bundle.
    for path in sorted(root.rglob("*"), key=lambda p: (".fullchain." in p.name, p.as_posix())):
        rel = path.relative_to(root).as_posix()
        if not path.is_file() or path.name in SKIP_FILES or SKIP_DIRS & set(path.relative_to(root).parts):
            continue
        if path.is_symlink() or path.stat().st_size > MAX_BYTES or b"\0" in path.read_bytes()[:4096]:
            skipped.append(rel)
            continue
        if path.suffix.lower() in NO_RULES:
            skipped.append(rel)
        is_pem = path.suffix in PEM and b"-----BEGIN" in path.read_bytes()
        if is_pem:
            findings += scan_pem(path, rel, pipeline, seen)
        else:
            text_files[path] = rel
    parsed, handled = scan_syntax(root, text_files, pipeline) if parser else ([], set())
    findings += parsed
    for path, rel in text_files.items():
        if path not in handled:
            findings += scan_text(path, rel, pipeline)
    return findings, skipped

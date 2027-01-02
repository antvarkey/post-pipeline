"""Follow an algorithm through the names a file gives it.

Application code rarely passes an algorithm to a library directly. It defines a constant and passes that, imports a function
under another name, or calls a helper named after the algorithm. Each is counted where it is used. A constant that its own
file never uses is reported where it is defined, so that it is not lost.
"""
from __future__ import annotations

import re

from .prefilter import Lines

# What a whole string value names.
VALUES = [(family, primitive, re.compile(pattern, re.I)) for family, primitive, pattern in (
    ("RSA", "signature", r"RSA(?:SSA-PSS|SSA-PKCS1-v1_5|-PSS|-OAEP[\w-]*|/.+)?|[RP]S(?:256|384|512)|(?:SHA-?\d+|MD5)withRSA\w*|ssh-rsa|rsa-sha2-\d+"),
    ("ECDSA", "signature", r"EC|ECDSA|ES(?:256K?|384|512)|SHA-?\d+withECDSA\w*|ecdsa-sha2-\w+|prime256v1|secp\d+[rk]1"),
    ("EDDSA", "signature", r"EdDSA|Ed25519|Ed448|ssh-ed25519"),
    ("ECDH", "kex", r"ECDH|X25519|X448|XDH|ecdh-sha2-\w+|curve25519-sha256(?:@libssh\.org)?|(?:TLS_)?ECDHE[\w:-]+"),
    ("DH", "kex", r"DH|DiffieHellman|diffie-hellman-group[\w-]+"), ("DSA", "signature", r"DSA|SHA-?\d+withDSA|ssh-dss"),
    ("SHA1", "hash", r"SHA-?1|hmac-?sha-?1|SHA-?1with\w+"), ("MD5", "hash", r"MD5|hmac-?md5|MD5with\w+"),
    ("TLS-LEGACY", "protocol", r"TLSv1(?:\.[01])?|SSLv[23]"))]
DEFINED = re.compile(r"^\s*(?P<before>(?:[\w<>\[\],.@&'()]+\s+)*?)(?P<name>[A-Za-z_]\w*)\s*(?::\s*[&'\w .?]+)?\s*(?::?=|(?<=\w)\s(?=\"))\s*"
                     r"(?:[A-Za-z_]\w*\()?[\"'](?P<value>[\w./@:-]+)[\"']\)?\s*[;,]?\s*$")
CONSTANT = re.compile(r"\b(?:const|final|static|val|let|readonly|define)\b")
# Python's hash functions are imported by name, and then named freely.
IMPORTED = re.compile(r"(?m)^\s*from\s+(?:hashlib|Crypto\.Hash|Cryptodome\.Hash)\s+import\s+\(?([^\n)]+)")

# Calls named after an algorithm. A bare hash name is enough; for the others the name must also say what it does.
C_FILES = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh"}
WORD = {"MD5": r"md5", "SHA1": r"sha_?1(?!\d)", "RSA": r"rsa(?![a-z]{2})", "ECDSA": r"ecdsa", "ECDH": r"(?:ecdhe?|x25519)", "EDDSA": r"ed(?:25519|dsa)",
        "DH": r"dh(?:param|(?!_compute|[a-z]))"}
PRIMITIVE = {"MD5": "hash", "SHA1": "hash", "ECDH": "kex", "DH": "kex"}
ACTION = r"(?:generate|keygen|new|create|sign|verify|encrypt|decrypt|load|import|from|private_key|derive|compute|agree|exchange|(?:set|use)_?tmp|curve|param)"
CALLS = [(family, PRIMITIVE.get(family, "signature"), re.compile(
    # The word starts a part of the name: md5, pg_md5_hash, hexMd5. In capitals it may also follow capitals.
    rf"(?<![\w$])(?P<name>(?:\w*(?:_|(?<=[a-z0-9])(?=[A-Z])))?(?i:{word})\w*)(?P<member>(?:\.|::)\w+)?\s*[!?]?\("))
         for family, word in WORD.items()]
HASH_USE = re.compile(r"(?i)^(?:get|is|has|set|check|validate|parse|with|on|show|print|assert|test|expect|supports?|content|file|key|to|no)(?=_|[A-Z]|md5|sha)"
                      r"|(?:exception|error|len|length|type|size|name|hash_?type|value|failed)$|key_?md5$")
NOT_KEY_USE = re.compile(r"(?i)^(?:get|is|has|to|export|print|show|assert|test|expect|check|supports?)(?=_|[A-Z]|rsa|ec|ed)|serialize|(?:exception|error|spec|type|size|length|name|message|received|event|args|handler|listener)$")
MEMBER = re.compile(rf"(?i)\W+(?:{ACTION})\w*$")
STORED = re.compile(r"(?<![\w.)])(?:this\.)?(?!hashlib|digest|hash)[a-z]\w*\.$")
KEY_USE = re.compile(rf"(?i){ACTION}")
DECLARES = re.compile(r"(?:^|(?:^|[\s*&])(?:def|func|fn|fun|function|sub)\s+(?:\([^)]*\)\s*)?(?:self\.|[\w<>]+\.)?|^.*[\w>\]?*&]\s+[*&]?)$")
NOT_A_TYPE = re.compile(r"(?:^|\W)(?:return|await|new|in|else|throw|yield|not|and|or|if|when|do|try|unless|case|of|is|defer|go|typeof|puts|raise)\s+$")


def _declares(line: str, start: int) -> bool:
    """Whether the name at `start` is being defined rather than called: `func md5(`, `Guid GetMD5(`, or C's `md5_text(` in column 0."""
    before = line[:start]
    if before.endswith("::") and (owner := re.sub(r"[\w:]+::$", "", before)).strip():
        before = owner   # C++: `Secret Key::ComputeSecret(`
    if before.strip() == "case" or not before and line.rstrip().endswith(";"):
        return before != ""
    return bool(DECLARES.search(before)) and not NOT_A_TYPE.search(before) and not before.rstrip().endswith((",", "(", "=", "|", "&&", ":"))


def family_of(value: str) -> tuple[str, str] | None:
    return next(((family, primitive) for family, primitive, pattern in VALUES if pattern.fullmatch(value)), None)


class Names:
    """The algorithm names one file defines. `imports` is its source before imports were blanked."""

    def __init__(self, lines: list[str], imports: str, ready: Lines, suffix: str):
        self.known: dict[str, tuple[str, str]] = {}
        self.definitions: dict[int, str] = {}   # line index to the constant defined there
        self.calls = ready.candidates(CALLS, lambda call: call[2])
        for index, line in enumerate(lines):
            if ('"' in line or "'" in line) and (found := DEFINED.match(line)) and (family := family_of(found["value"])) \
                    and (found["name"].isupper() or (suffix == ".go" and found["name"][0].isupper()) or CONSTANT.search(found["before"])):
                self.known[found["name"]] = family
                self.definitions[index] = found["name"]
        if suffix == ".py":
            for names in IMPORTED.findall(imports):
                for item in names.split(","):
                    original, _, alias = item.strip().partition(" as ")
                    if family := family_of(original.strip()):
                        self.known[(alias or original).strip()] = family
        self.uses = None
        if self.known:
            either = "|".join(map(re.escape, sorted(self.known, key=len, reverse=True)))
            self.uses = re.compile(rf"(?:(?:[(,\[=:{{?]|\breturn|=>|->|\bor)\s*&?(?:\w+(?:\.|::))*|^\s*(?:\w+(?:\.|::))+|^\s*)({either})\b(?=\s*(?:[,;)\]}}:]|$))"
                                   + (rf"|(?<![\w.])({either})\(" if suffix == ".py" else ""))
        self.declared = {found["name"] for index, calls in self.calls.items() for _, _, pattern in calls
                         for found in pattern.finditer(lines[index]) if _declares(lines[index], found.start())}
        self.source, self.php, self.c = imports, suffix == ".php", suffix in C_FILES

    def not_implemented_here(self, hits: list[tuple[str, str, str]]) -> list[tuple[str, str, str]]:
        """Leave out C functions that this file itself defines: sha1.c implements SHA-1 and selects nothing."""
        return [h for h in hits if not (self.c and h[2].rstrip("(").strip() in self.declared)]

    def match(self, index: int, line: str) -> list[tuple[str, str, str]]:
        """(family, primitive, matched text) for the line at `index`."""
        if index in self.definitions:
            return [(*self.known[self.definitions[index]], self.definitions[index])]
        hits = []
        if self.uses:
            for found in self.uses.finditer(line):
                name = found[1] or found[2]
                hits.append((*self.known[name], name))
        for family, primitive, pattern in self.calls.get(index, ()):
            for found in pattern.finditer(line):
                name, member = found["name"], found["member"] or ""
                if name in self.declared or self.php and line[:found.start()].endswith(("->", "::")):   # PHP's own md5() is a plain function
                    continue
                if primitive == "hash":
                    # spec.md5() reads a stored hash; Hashing.md5() and text.encode().sha1() compute one.
                    stored = line[found.end():found.end() + 1] == ")" and STORED.search(line[:found.start()])
                    counts = not HASH_USE.search(name) and not member and not stored
                else:
                    counts = MEMBER.search(member) if member else KEY_USE.search(name) and not NOT_KEY_USE.search(name)
                if counts:
                    hits.append((family, primitive, name + member))
                    break
        return hits

    def only_defined(self, found: set[tuple[int, str]]) -> set[int]:
        """Lines that only define a constant: its file mentions it again, and has its family on a line that is not a definition."""
        elsewhere = {family for index, family in found if index not in self.definitions}
        return {index for index, name in self.definitions.items() if self.known[name][0] in elsewhere
                and len(re.findall(rf"\b{re.escape(name)}\b", self.source)) > 1}

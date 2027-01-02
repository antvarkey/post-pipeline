"""What the names in a source file say about its algorithms.

`key.sign(data)` or `getInstance(ALGORITHM)` names no algorithm on its own line. This module looks at
constants defined in the file and at the functions, classes and file around a line to work it out.
It is a set of text heuristics based on indentation, not a parser.
"""
from __future__ import annotations

import re
from pathlib import Path

SIGN, AGREE = {"RSA", "ECDSA", "EDDSA", "DSA"}, {"ECDH", "DH"}

WORDS = {
    "RSA": r"rsa\d*|rsassa|rsaes|pss|pkcs1|pkcs1v15|oaep", "ECDSA": r"ecdsa|ec|es(?:256k?|384|512)",
    "EDDSA": r"eddsa|ed25519|ed448", "ECDH": r"ecdhe?|xdh|x25519|x448|curve25519", "DH": r"dhe?|diffie", "DSA": r"dsa",
    "ML-DSA": r"mldsa\d*|pqdsa", "ML-KEM": r"mlkem\d*|kyber\d*",
}
WORDS = {family: re.compile(rf"(?:^|_)(?:{words})(?=_|$)") for family, words in WORDS.items()}


def families(name: str) -> set[str]:
    """Algorithm families in an identifier: `generateRsaKeyPair`, `KeyExchangeECDH`, `rsa_sign`."""
    name = re.sub(r"(?i)(ed|ec|ml|pq)_?(dsa|dh|kem)", lambda m: f"_{m[1]}{m[2]}_".lower(), name)
    name = name.replace("RSA", "_rsa_")   # RSAwithSHA256
    snake = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", name)
    return {family for family, pattern in WORDS.items() if pattern.search(re.sub(r"\W+", "_", snake).lower())}


# --- Algorithm names and object identifiers ------------------------------------------------

OIDS = [("RSA", "1.2.840.113549.1.1"), ("ECDSA", "1.2.840.10045.2.1"), ("ECDSA", "1.2.840.10045.4"), ("DSA", "1.2.840.10040.4"),
        ("ECDH", "1.3.132.1.12"), ("ECDH", "1.3.101.110"), ("ECDH", "1.3.101.111"), ("EDDSA", "1.3.101.112"),
        ("EDDSA", "1.3.101.113"), ("DH", "1.2.840.113549.1.3.1"), ("DH", "1.2.840.10046.2.1")]
OIDS = [(family, re.compile(r"(?<![\d.])" + r"(?:[._]|,\s*)".join(oid.split(".")) + r"(?!\d)")) for family, oid in OIDS]
STRINGS = [(family, re.compile(pattern, re.I)) for family, pattern in (
    ("RSA", r"rsa[-_]?\d*|rsassa-p\S+|[rp]s(?:256|384|512)|sha-?\d+withrsa\S*|ssh-rsa|rsa-sha2-\d+|rsa[-/]\S+"),
    ("ECDSA", r"ec|ecdsa|es(?:256k?|384|512)|p-?(?:256|384|521)|secp\d+[rk]1|prime256v1|sha-?\d+withecdsa|ecdsa-sha2-\S+"),
    ("EDDSA", r"eddsa|(?:ssh-)?ed(?:25519|448)"), ("ECDH", r"ecdh|xdh|x25519|x448"), ("DH", r"dh|diffie-?hellman"), ("DSA", r"dsa|ssh-dss"),
    ("TLS-LEGACY", r"tlsv?1(?:[._][01])?|sslv[23]"))]
PRIMITIVE = {"ECDH": "kex", "DH": "kex", "TLS-LEGACY": "protocol"}


def oid_families(line: str) -> list[tuple[str, str]]:
    return [(family, found[0]) for family, pattern in OIDS if (found := pattern.search(line))]


def _value_family(value: str) -> str | None:
    """Family of a constant's right-hand side: one algorithm string, perhaps wrapped in a type, or one OID."""
    text = re.fullmatch(r"(?:[\w.]+\()?[bru]?[\"']([^\"']+)[\"']\)?", value)
    if re.match(r"(?:\w+\.)*(?:create|generate|get|load|make|new|open|read)\w*\(", value):
        return None   # an object made with the algorithm, already counted here
    if text and (oid := oid_families(text[1])):
        return oid[0][0]
    if text:
        return next((family for family, pattern in STRINGS if pattern.fullmatch(text[1])), None)
    oid = oid_families(value)
    return oid[0][0] if len(oid) == 1 and "(" not in value else None


CONSTANT = re.compile(r"^\s*(?:[\w<>\[\]]+\s+)*?([A-Za-z_]\w*)(?:\s*:\s*[\w.<>\[\]&' ]+?)?\s*=\s*([^=].*?)\s*[;,]?\s*$")
MACRO = re.compile(r"^\s*#\s*define\s+(\w+)\s+(\"[^\"]*\"|\(?(?:0x)?[0-9a-fA-F]+\)?|[A-Za-z_]\w*)\s*$")   # #define TXT_RSA "RSA"
CURVE = re.compile(r"[\"'](?:secp|prime)\w+")
NOT_AN_ALGORITHM = re.compile(r"(?i)(?:prefix|suffix|header|footer|label|title)$")
MESSAGE_CALL = re.compile(r"(?i)\b(?:log(?:ger)?|console|print\w*|warn|debug|info)\b[\w.]*[(!]|Error\b|Exception\b")

COMPARES = re.compile(r"(?i)\.(?:equals\w*|contains\w*|startsWith|endsWith|includes|indexOf)\(")

# --- Enclosing functions and classes -------------------------------------------------------

_KEYWORDS = r"(?!(?:return|else|if|for|foreach|while|switch|new|throw|case|await|using|catch|do|goto|yield|unless|assert|delete|sizeof|guard|let|var|val|raise|not|in|is)\b)"
DEFINITION = re.compile(
    r"\b(?:fn|func|def|fun|function)\s+(?:self\.)?(?:\([^)]*\)\s*)?(?P<word>\w+)"
    r"|^\s*" + _KEYWORDS + r"(?:[\w:<>,*&\[\]?@.~]*[\w>*&\]?]\s+)+[*&]*(?:\w+::)?(?P<typed>~?\w+)\s*\([^;=]*(?:=>.*)?$")
SCOPE = re.compile(r"\b(?:class|object|struct|trait|interface|enum|extension|module|mod)\s+(?P<type>[\w.:]+)"
                   r"|\b(?:const|let|var|val)\s+(?P<arrow>\w+)\s*=\s*[^;]*\{\s*$")
PROTOTYPE = re.compile(r"^\s*" + _KEYWORDS + r"(?:[\w*&]+\s+)+[*&]*(?P<typed>\w+)\([^;=]*\)\s*;\s*$")
# Lines at a function's own indentation that do not end it.
CONTINUES = re.compile(r"^\s*(?:[{})\];,]|#|\w+:\s*$|(?:rescue|ensure|else|elsif|catch|finally|throws|where)\b)")


def definition(line: str) -> re.Match | None:
    return DEFINITION.search(line)


def _indent(line: str) -> int:
    line = line.expandtabs(4)
    return len(line) - len(line.lstrip())


class Names:
    """Constants, definitions and enclosing names for one comment-free file."""

    def __init__(self, lines: list[str], path: Path):
        self.stem, self.scopes, self.defined = path.stem, [], set()
        self.constants: dict[str, str] = {}
        self.ambiguous: set[str] = set()
        self.vocabulary: set[int] = set()   # lines that only name an algorithm: `val RSA = "RSA"`
        self.labels: set[int] = set()       # lines that label one: `keyPrefix = "ssh-rsa"`
        stack: list[tuple[int, str, bool]] = []
        for number, line in enumerate(lines, 1):
            if line.strip():
                self._constant(number, line)
                depth, found = _indent(line), definition(line)
                if found or not CONTINUES.match(line):
                    while stack and stack[-1][0] >= depth:
                        stack.pop()
                scope = None if found else SCOPE.search(line)
                if found:
                    name = found["word"] or found["typed"]
                    self.defined.add(name)
                    stack.append((depth, name, True))
                elif scope:
                    stack.append((depth, scope["type"] or scope["arrow"], bool(scope["arrow"])))
            self.scopes.append([(name, function) for _, name, function in reversed(stack)])
        names = "|".join(sorted(map(re.escape, self.constants.keys() - self.ambiguous), key=len, reverse=True))
        self.use = re.compile(rf"(?<=[(,\[{{:&\s])(?:\w+(?:\.|::))*({names})\b(?!\s*[=(.:])") if names else None

    def _constant(self, number: int, line: str) -> None:
        macro = MACRO.match(line)
        if macro and (families(macro[1]) or re.search(r"MD5|SHA_?1|RC4|DES|TLS|SSL", macro[1])) and not CURVE.search(macro[2]):
            self.vocabulary.add(number)
            return
        match = CONSTANT.match(line)
        family = match and _value_family(match[2])
        if not family:
            return
        name = match[1]
        if NOT_AN_ALGORITHM.search(name):
            self.labels.add(number)
            return
        if self.constants.setdefault(name, family) != family:
            self.ambiguous.add(name)   # assigned different algorithms in different places
        same = family in families(name) or (family == "TLS-LEGACY" and re.search(r"(?i)tls|ssl", name)) or \
            (family == "ECDSA" and re.fullmatch(r"(?i)(?:secp|p_?)\d+\w*|elliptic\w*", name))
        picks_curve = CURVE.search(match[2]) and not re.search(r"\d", name)   # EC_NAME = "secp384r1"
        if same and not picks_curve:
            self.vocabulary.add(number)

    def constant_uses(self, number: int, line: str) -> list[tuple[str, str]]:
        """Constants passed to a call or set as a field. Their own definition and log messages do not count."""
        if not self.use or number in self.vocabulary or MESSAGE_CALL.search(line) or COMPARES.search(line) or not re.search(r"\(|\w\s*:\s*\w", line):
            return []
        match = CONSTANT.match(line)
        own = match[1] if match else None
        return [(self.constants[m[1]], m[0]) for m in self.use.finditer(line) if m[1] != own]

    def enclosing(self, number: int, allowed: set[str], functions_only: bool = False) -> str | None:
        """The one allowed family named by the nearest function, class or file name that names any."""
        names = [name for name, function in self.scopes[number - 1] if function or not functions_only]
        for name in names + ([] if functions_only else [self.stem]):
            found = families(name)
            if found:
                return next(iter(found)) if len(found) == 1 and found <= allowed else None
        return None


# --- Operations that do not name their algorithm -------------------------------------------

OPERATIONS = [
    (SIGN, re.compile(r"(?P<evp>\bEVP_(?:Digest(?:Sign|Verify)|PKEY_(?:sign|verify)_?)[Ii]nit(?:_ex)?)\(|\bcrypto\.(?:sign|verify)\(|"
                      r"\bopenssl_(?:sign|verify)\(|\bself\.(?:0|inner)\.(?:sign|verify)\(|"
                      r"(?<![\w.>:])(?P<callee>sign|verify|\w*[a-z0-9](?:Sign|Verify))\(")),
    (SIGN | AGREE, re.compile(r"\bKeyPairGenerator\.getInstance\(\s*[a-z]\w*\s*[,)]|\bPrivateKey::(?:new|generate)\(|"
                              r"\.[Gg]enerate(?:Client|Server|Ephemeral)\w*Key\w*\(")),
    (AGREE, re.compile(r"(?:\.|->)(?:derive|derive_?[Ss]ecret|agree|[Cc]alculate_?[Aa]greement|[Cc]ompute_?[Ss]hared_?[Ss]ecret)\(")),
]

# A helper named after the algorithm and the operation: `ecdsa_from_pkcs8(`, `rsaSha256Sign(`.
WRAPPER = re.compile(r"(?<![\w.:>])((?:rsa|ecdsa|ed25519|ecdh|x25519)(?:_\w*(?:from|sign|verify|generate|encrypt|decrypt)|[A-Z]\w*(?:Sign|Verify|Encrypt|Decrypt))\w*)\(")


def operation(names: Names, number: int, line: str, sole: str | None) -> tuple[str, str] | None:
    """(family, matched text) for a sign, key-generation or key-agreement call that leaves its algorithm unsaid."""
    wrapper = WRAPPER.search(line)
    if wrapper and wrapper[1] not in names.defined and len(found := families(wrapper[1])) == 1:
        return next(iter(found)), wrapper[0]
    for allowed, pattern in OPERATIONS:
        found = pattern.search(line)
        if not found or re.search(r"(?i)hmac|hkdf|pbkdf|kdf\b", line):
            continue
        callee = found.groupdict().get("callee")
        # A call into this file is counted inside the callee, unless only the caller's name says which algorithm it is.
        inside = callee in names.defined or bool(found.groupdict().get("evp"))
        family = names.enclosing(number, allowed, functions_only=inside)
        # Falling back to the file's only algorithm is a guess, so only the plainest calls get it.
        if not family and not inside and sole in allowed and (callee in {"sign", "verify"} or "PrivateKey::" in found[0]):
            family = sole
        if family:
            return family, found[0]
    return None

"""Find cryptography in parsed source by following names to the library calls in `data/crypto_apis.yaml`.

Every result says what the line does: it *uses* an algorithm (a call), *selects* one (an option, a list entry),
*defines* a name for one, or only *mentions* one (a comparison, a log message). Only the first two need migration.
"""
from __future__ import annotations

import functools
import re
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

import yaml

from . import names
from .syntax import Function, Module, Node

DEPTH = 6   # how many names, constants and wrappers to follow
SURE, LIKELY, GUESS = 0.95, 0.8, 0.5
PRIMITIVE = {"ECDH": "kex", "DH": "kex", "TLS-LEGACY": "protocol", "SHA1": "hash", "MD5": "hash", "3DES": "cipher", "RC4": "cipher"}


@dataclass(frozen=True)
class Use:
    line: int
    family: str
    primitive: str
    params: str
    role: str
    confidence: float


@functools.lru_cache(maxsize=None)
def _table(language: str) -> dict:
    raw = yaml.safe_load(resources.files("pqcmig").joinpath("data/crypto_apis.yaml").read_text(encoding="utf-8"))[language]

    def compiled(group):
        return [(*key.split(), re.compile(rf"(?:^|[./])(?:{'|'.join(patterns)})$")) for key, patterns in raw[group].items()]

    return {"uses": compiled("uses"), "constants": compiled("constants"),
            "argument": [(re.compile(rf"(?:^|[./])(?:{p})$"), *rest) for p, *rest in raw["argument"]],
            "operations": re.compile(raw["operations"])}


# --- Names of algorithms -----------------------------------------------------------------

STRINGS = [*((f, p.pattern.replace(r"|rsa[-/]\S+", r"|rsa[-/](?:oaep|pss|pkcs|sha|ecb|none|\d)\S*")) for f, p in names.STRINGS),
           ("SHA1", r"(?:hmac[-_]?)?sha-?1|sha|sha-?1with\S+|ssh-rsa-sha1"), ("MD5", r"(?:hmac[-_]?)?md5|md5with\S+"),
           ("3DES", r"(?:desede|3des|des3|des-ede3)\S*"), ("RC4", r"rc4|arcfour\d*|arc4")]
STRINGS = [(f, re.compile(p, re.I)) for f, p in STRINGS]
SUITE = re.compile(r"(?:TLS|SSL)_\w+_WITH_\w+")
SUITE_PARTS = [("ECDH", "_ECDHE?_"), ("DH", "_DHE?_"), ("RSA", "^(?:TLS|SSL)_RSA_"), ("3DES", "3DES"), ("RC4", "RC4")]
CIPHERS = [("ECDH", "ECDHE?|EECDH"), ("DH", "(?<![A-Z])(?:DHE|EDH|DH(?=\\+))(?![A-Z])"), ("3DES", "3DES|DES-CBC3"), ("RC4", "RC4"),
           ("RSA", r"kRSA|(?<![\w+-])RSA(?=\+)|(?<![\w-])AES(?:128|256)-(?:GCM-)?SHA\d*")]
# An identifier names an algorithm when it holds nothing but algorithm words and these.
BROKEN = {"SHA1": "SHA1", "MD5": "MD5", "RC4": "RC4", "ARCFOUR": "RC4", "3DES": "3DES", "TRIPLEDES": "3DES", "DES3": "3DES", "DESEDE": "3DES"}
QUALIFIER = re.compile(r"(?:sha|sha\d+|md5|mgf1|\d+|v15|v1|5|key|keys|keypair|algo|alg|algorithm|type|alias|signing|signature|sig|method|with|and|"
                       r"curve|p\d+|nistp?\d*|ssh|cert|default|pair|generator|name|id|kt|using|jws|jwk|padding|in|format|sign|private|public|exchange|agreement|kex|group|size|bits)$")
KEY_LINE = re.compile(r"(ssh-rsa|ssh-ed25519|ssh-dss|ecdsa-sha2-\S+) AAAA")   # a public key as OpenSSH writes it
HYBRID = re.compile(r"(?i)mlkem|ml_kem|sntrup|kyber")
ACTS = re.compile(r"(?i)^(?:generate|gen|parse|marshal|unmarshal|load|sign|verify|import|new|create|decode|encode|derive|\w*secret)")
REPORTS = re.compile(r"(?i)^(?:string|\w*name|\w*type|describe\w*|to_?string)$")   # functions that say what something is
CURVES = re.compile(r"(?i)(?:secp|prime|nistp?|curvep?)_?\d+(?:[rkv]1)?$|^P[-_]?(?:256|384|521)$")


@functools.lru_cache(maxsize=8192)
def string_families(text: str) -> tuple[str, ...]:
    """Families of a string that is an algorithm name and nothing else."""
    text = text.strip()
    if key := KEY_LINE.match(text):
        text = key[1]
    if not 1 < len(text) < 80 or " " in text:
        return ()
    if SUITE.fullmatch(text):
        return tuple(f for f, p in SUITE_PARTS if re.search(p, text))
    oid = [f for f, pattern in names.OIDS if (m := pattern.match(text)) and re.fullmatch(r"[\d.]+", text[m.end():] or "0")]
    return tuple(dict.fromkeys(oid or [f for f, pattern in STRINGS if pattern.fullmatch(text)]))


@functools.lru_cache(maxsize=8192)
def identifier_families(text: str) -> tuple[str, ...]:
    """Families of a constant such as `SSH_RSA`, `RS256`, `RSA_SHA256_KEY_TYPE_ALIAS` or `SigningMethodES256`."""
    if SUITE.fullmatch(text):
        return string_families(text)
    if oid := names.oid_families(text):
        return (oid[0][0],)
    if CURVES.search(text) and len(text) < 14 or re.fullmatch(r"EC_?(?:256|384|521)", text):
        return ("ECDSA",)
    jws = re.fullmatch(r"(?:\w*?[a-z_])?([RPE]S)(?:256|384|512)K?", text)
    if jws:
        return ("ECDSA",) if jws[1] == "ES" else ("RSA",)
    split = re.sub(r"(?i)(ed|ec|ml)_?(dsa|dhe?)|(x|ed)(25519|448)", lambda m: f"_{m[0].replace('_', '')}_".lower(), text).replace("RSA", "_rsa_")
    words = [w.lower() for w in re.split(r"_+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", split) if w]
    found = {f: [w for w in words if p.search(w)] for f, p in names.WORDS.items()}
    found = {f: w for f, w in found.items() if w and not f.startswith("ML-")}
    rest = [w for w in words if not any(w in hit for hit in found.values())]
    if not found:
        joined = text.upper().replace("_", "")
        return (BROKEN[joined],) if joined in BROKEN else ()
    return tuple(found) if all(QUALIFIER.match(w) for w in rest) else ()


def _type_families(text: str) -> set[str]:
    """`*rsa.PrivateKey`, `RSAPublicKey`, `ed25519.PublicKey`."""
    return names.families(re.sub(r"\W+", "_", text)) if re.search(r"(?i)key|signer|verifier", text) else set()


def constant_text(node: Node) -> str:
    """The string in `"RSA"` or in a typed constant such as `KeyType("rsa2048")`."""
    if node.kind == "call" and node.target.kind in {"name", "type"} and len(node.kids) == 1:
        node = node.kids[0]
    return node.text if node.kind == "string" else ""


# --- Project-wide lookup -----------------------------------------------------------------


class Project:
    """All parsed files, so a constant or wrapper can be followed into the file that defines it."""

    def __init__(self, root: Path, modules: list[Module]):
        self.root, self.modules = Path(root), modules
        self.by_name: dict[str, list[Module]] = {}
        self.siblings: dict[tuple, list[Module]] = {}
        for m in modules:
            rel = m.path.relative_to(self.root)
            dotted = ".".join(rel.with_suffix("").parts).removesuffix(".__init__")
            if m.language == "python":
                keys = [dotted.split(".", i)[-1] for i in range(dotted.count(".") + 1)]
            elif m.language == "java":
                keys = [f"{m.package}.{m.path.stem}"]
            else:   # a Go import path ends with the package's directory
                parts = rel.parent.parts
                keys = ["/".join(parts[i:]) for i in range(len(parts))]
            for key in keys:
                self.by_name.setdefault(key, []).append(m)
            if m.language != "python":
                self.siblings.setdefault((m.language, m.path.parent, m.package), []).append(m)

    def family_of(self, module: Module) -> list[Module]:
        """The files that share this one's names without importing them."""
        return [m for m in self.siblings.get((module.language, module.path.parent, module.package), []) if m is not module]

    def find(self, module: Module, full: str) -> tuple[list[Module], str]:
        """Split a full name into the project files it may come from and what is left of it."""
        if module.language == "go":
            path, _, rest = full.rpartition(".")
            while path:
                if path in self.by_name:
                    return self.by_name[path], rest
                path = path.partition("/")[2]
            return [], full
        if module.language == "python" and full.startswith("."):
            here = module.path.relative_to(self.root).with_suffix("").parts
            dots = len(full) - len(full.lstrip("."))
            full = ".".join([*here[:len(here) - dots], *filter(None, full.lstrip(".").split("."))])
        parts = full.split(".")
        for i in range(len(parts) - 1, 0, -1):
            if found := self.by_name.get(".".join(parts[:i])):
                return found, ".".join(parts[i:])
        return [], full


@dataclass(frozen=True, eq=False)
class Place:
    module: Module
    scope: Function | None = None


class Resolver:
    def __init__(self, project: Project, module: Module):
        self.project, self.module = project, module
        self.found: dict[tuple, Use] = {}
        self.hybrid = False

    # --- following names ---

    def full(self, node: Node | None, at: Place) -> str:
        """`rsa.generate_private_key` in full, with the import behind `rsa` filled in."""
        if node is None:
            return ""
        if node.kind in {"name", "type"}:
            first, dot, rest = node.text.lstrip("*&[]").partition(".")
            if at.scope and node.kind == "name" and (first in at.scope.assigned or first in at.scope.params):
                return first + dot + rest
            return at.module.imports.get(first, first) + dot + rest
        if node.kind == "member":
            return f"{self.full(node.target, at)}.{node.text}"
        if node.kind == "call":
            return f"{self.full(node.target, at)}()"
        return "?"

    def values(self, node: Node, at: Place) -> list[tuple[Node, Place]]:
        """What a name or constant was set to, here or in another file."""
        if node.kind == "name":
            scope = at.scope
            while scope:
                if node.text in scope.assigned:
                    return [(v, Place(at.module, scope)) for v in scope.assigned[node.text]]
                if node.text in scope.params:
                    return []
                scope = scope.parent
            for module in (at.module, *self.project.family_of(at.module)):
                if node.text in module.assigned:
                    return [(v, Place(module)) for v in module.assigned[node.text]]
            full = at.module.imports.get(node.text, "")
        elif node.kind == "member":
            if node.target.kind == "name" and node.target.text in {"self", "cls", "this", at.module.path.stem} or self._receiver(node.target, at):
                return [(v, Place(at.module)) for v in at.module.assigned.get(node.text, [])] or self._fields(node.text, at.module)
            full = self.full(node, at)
        else:
            return []
        modules, rest = self.project.find(at.module, full) if full else ([], "")
        if not modules and node.kind == "member" and node.target.kind == "name":   # a class in the same package
            modules, rest = [m for m in self.project.family_of(at.module) if m.path.stem == node.target.text], node.text
        return [(v, Place(m)) for m in modules for v in m.assigned.get(rest.split(".")[-1], [])]

    @staticmethod
    def _receiver(target: Node, at: Place) -> bool:
        return at.module.language == "go" and target.kind == "name" and at.scope is not None and bool(at.scope.owner) \
            and next(iter(at.scope.params), None) == target.text

    @staticmethod
    def _fields(name: str, module: Module) -> list[tuple[Node, Place]]:
        """`self.key = ...` is recorded in the method that sets it."""
        return [(v, Place(module, f)) for group in module.functions.values() for f in group for v in f.assigned.get(name, [])
                if module.language != "go"][:4]

    def functions(self, callee: Node, at: Place) -> list[tuple[Function, Module]]:
        if callee.kind == "name":
            for module in (at.module, *self.project.family_of(at.module)):
                if callee.text in module.functions:
                    return [(f, module) for f in module.functions[callee.text]]
        if callee.kind == "member" and callee.target.kind == "name" and (
                callee.target.text in {"self", "cls", "this", at.module.path.stem} or self._receiver(callee.target, at)):
            return [(f, at.module) for f in at.module.functions.get(callee.text, [])]
        modules, rest = self.project.find(at.module, self.full(callee, at))
        return [(f, m) for m in modules for f in m.functions.get(rest.split(".")[-1], [])]

    # --- what an expression stands for ---

    def algorithms(self, node: Node | None, at: Place, depth: int = 0) -> set[str]:
        """Families an expression stands for: a name string, a constant, a key, or a call that returns one."""
        if node is None or depth > DEPTH:
            return set()
        if node.kind == "string":
            return set(string_families(node.text))
        if node.kind in {"group", "pair", "return"}:
            return set().union(*(self.algorithms(k, at, depth + 1) for k in node.kids)) if len(node.kids) <= 3 else set()
        if node.kind == "call":
            if node.target.kind == "member" and node.text in {"encode", "lower", "upper", "public_key", "Public", "getPublic", "getPrivate", "name",
                                                              "generateKeyPair", "toString", "getBytes", "private_key"}:
                return self.algorithms(node.target.target, at, depth + 1)
            if found := self.called(node, at, depth):
                return {family for family, *_ in found}
            out = set()
            for function, module in self.functions(node.target, at)[:3]:
                for value in function.returns[:6]:
                    out |= self.algorithms(value, Place(module, function), depth + 1)
            return out
        if node.kind not in {"name", "member"}:
            return set()
        if constant := self.constant(node, at):
            return {constant[0]}
        out = set()
        for value, place in self.values(node, at)[:6]:
            if value is not node:
                out |= self.algorithms(value, place, depth + 1)
        if out:
            return out
        declared = self.declared(node, at)
        if declared:
            return _type_families(declared)
        return set(identifier_families(node.text)) if self.is_constant(node, at) else set()

    def declared(self, node: Node, at: Place) -> str:
        scope = at.scope
        while scope and node.kind == "name":
            if node.text in scope.params:
                return scope.params[node.text]
            scope = scope.parent
        return at.module.types.get(node.text, "")

    def is_constant(self, node: Node, at: Place) -> bool:
        """A library constant: `tls.X25519`, `SignatureAlgorithm.RS256`, or an imported `SSH_RSA`."""
        if node.kind == "name":
            if at.scope and (node.text in at.scope.params or node.text in at.scope.assigned):
                return False
            return bool(re.fullmatch(r"[A-Z][A-Z\d_]+", node.text)) and (node.text in at.module.imports or at.module.language == "go") \
                or at.module.language == "go" and bool(re.match(r"[A-Z]\w*[a-z]", node.text)) and not self.functions(node, at)
        target = node.target
        if target.kind == "member":
            return target.text[:1].isupper() and bool(re.match(r"[A-Z]", node.text))
        if target.kind != "name" or at.scope and (target.text in at.scope.params or target.text in at.scope.assigned):
            return False
        if at.module.language == "go":
            return target.text in at.module.imports and node.text[:1].isupper()
        return target.text[:1].isupper() and bool(re.fullmatch(r"[A-Z][A-Z\d_]+|Ed\d+|sha1|md5", node.text))

    def constant(self, node: Node, at: Place) -> tuple[str, str] | None:
        full = self.full(node, at)
        return next(((family, primitive) for family, primitive, pattern in _table(at.module.language)["constants"] if pattern.search(full)), None)

    def called(self, node: Node, at: Place, depth: int = 0) -> list[tuple[str, str, int, float]]:
        """(family, primitive, line, confidence) for a call the API table knows."""
        table, full = _table(at.module.language), self.full(node.target, at)
        for family, primitive, pattern in table["uses"]:
            if pattern.search(full):
                return [(family, primitive, node.line, SURE)]
        for pattern, position, keyword, kind in table["argument"]:
            if not pattern.search(full):
                continue
            pairs = {k.text: k for k in node.kids if k.kind == "pair"}
            plain = [k for k in node.kids if k.kind != "pair"]
            argument = pairs.get(keyword) or (plain[position] if len(plain) > position else None)
            if argument is None:
                continue
            if kind == "cipherlist":   # an OpenSSL cipher string
                text = re.sub(r"(?<!\w)[!-][\w+-]+", "", argument.text if argument.kind == "string" else "")
                return [(f, PRIMITIVE.get(f, "kex"), argument.line, SURE) for f, part in CIPHERS if re.search(part, text)]
            found = self.algorithms(argument, at, depth + 1)
            if not found and not depth and argument.kind == "name" and at.scope and full.endswith("getInstance"):   # generateEdDSAKeyPair(curveName)
                found = names.families(at.scope.name)
                found = found if len(found) == 1 else set()
            if kind == "kex":
                found = {"ECDH" if f == "ECDSA" else f for f in found}
            pke = full.endswith("Cipher.getInstance")
            return [(f, "pke" if pke and f == "RSA" else PRIMITIVE.get(f, "signature"), node.line, SURE if argument.kind == "string" else LIKELY)
                    for f in sorted(found)]
        return []

    # --- walking the file ---

    def add(self, line: int, family: str, primitive: str, params: str, role: str, confidence: float) -> None:
        if self.hybrid and family in names.AGREE | {"ECDSA"}:
            return
        rank = {"uses": 3, "selects": 2, "defines": 1, "mentions": 0}
        old = self.found.get((line, family))
        if not old or (rank[role], confidence) > (rank[old.role], old.confidence):
            self.found[line, family] = Use(line, family, primitive, params, role, confidence)

    def name(self, node: Node, families, role: str, confidence=LIKELY) -> None:
        for family in families:
            self.add(node.line, family, PRIMITIVE.get(family, "signature"), node.text, role, confidence)

    def run(self) -> list[Use]:
        self.walk(self.module.tree, Place(self.module), "", frozenset())
        return self._as_agreements(sorted(self.found.values(), key=lambda u: (u.line, u.family)))

    def walk(self, node: Node, at: Place, role: str, told: frozenset) -> None:
        """`role` is set below a comparison, message or definition. `told` holds families the call around this already reported."""
        handler = getattr(self, f"_{node.kind}", None)
        if handler:
            handler(node, at, role, told)
        else:
            self.children(node, at, role, told)

    def children(self, node, at, role, told):
        for kid in node.kids:
            self.walk(kid, at, role, told)

    def _compare(self, node, at, role, told):
        self.children(node, at, "mentions", told)

    _message = _compare

    def _type(self, node, at, role, told):
        pass

    def _function(self, node, at, role, told):
        for default in node.kids[:-1]:
            self.walk(default, at, "", frozenset())
        self.walk(node.function.body, Place(at.module, node.function), "", frozenset())

    def _string(self, node, at, role, told):
        self.name(node, set(string_families(node.text)) - told, role or "selects")
        self.children(node, at, role, told)

    def _return(self, node, at, role, told):
        values = node.kids
        while len(values) == 1 and values[0].kind == "group":
            values = values[0].kids
        for value in values:
            named = value.kind == "string" and (SUITE.fullmatch(value.text) or at.scope and REPORTS.match(at.scope.name))
            self.walk(value, at, "mentions" if named else role, told)

    def _name(self, node, at, role, told):
        self._reference(node, at, role, told)

    def _member(self, node, at, role, told):
        if not self._reference(node, at, role, told):
            self.walk(node.target, at, role, told)

    def _reference(self, node, at, role, told) -> bool:
        if constant := self.constant(node, at):
            if constant[0] not in told:
                self.add(node.line, *constant, node.text, role or "selects", SURE)
            return True
        found = set(identifier_families(node.text)) if self.is_constant(node, at) else set()
        if not found and re.fullmatch(r"[A-Z][A-Z\d_]+|[a-z]*[A-Z]\w*", node.text) and not (at.scope and node.kind == "name" and node.text in at.scope.assigned):
            # A constant of this project: what it was set to, if that is one algorithm name.
            for value, _ in self.values(node, at)[:3]:
                found |= set(string_families(constant_text(value))) or set(identifier_families(value.text) if value.kind == "member" else ())
        self.name(node, found - told, role or "selects")
        return bool(found)

    def _assign(self, node, at, role, told):
        if HYBRID.search(node.text):
            outer, self.hybrid = self.hybrid, True   # the classical half of a hybrid is not a finding
            self._assigned(node, at, role, told)
            self.hybrid = outer
        else:
            self._assigned(node, at, role, told)

    def _assigned(self, node, at, role, told):
        for value in node.kids:
            simple = value.kind in {"string", "member", "name"} or bool(constant_text(value))
            named = set(names.families(node.text)) | set(identifier_families(node.text)) or re.match(r"(?i)_*(?:tls|ssl)_?v?\d|elliptic", node.text)
            named = named or constant_text(value).upper() in {"SHA", "SHA1", "SHA-1", "MD5"} and re.match(r"(?i)_*(?:sha_?1?|md5)$", node.text)
            vocabulary = simple and (bool(named) or bool(names.NOT_AN_ALGORITHM.search(node.text)))
            role_here = "defines" if vocabulary or getattr(node, "enum", False) else role
            self.walk(value, at, role_here, told)

    def _class(self, node, at, role, told):
        self.children(node, at, role, told)

    def _pair(self, node, at, role, told):
        key, value = node.target, node.kids[0]
        while value.kind == "group" and len(value.kids) == 1:
            value = value.kids[0]
        if key is not None:
            # constant -> printable name, but not a struct field -> algorithm
            lookup = value.kind == "string" and (key.kind == "member" or key.kind == "name" and bool(identifier_families(key.text)))
            curves = key.kind == value.kind == "string" and CURVES.search(key.text) and CURVES.search(value.text)
            if curves:   # one name of a curve -> another
                return
            if lookup:
                self.walk(key, at, "defines", told)
                self.walk(value, at, "defines" if key.kind in {"member", "name"} or SUITE.fullmatch(value.text) else role, told)
                return
            self.walk(key, at, role, told) if key.kind in {"string", "member", "name"} else None
        self.walk(value, at, role, told)

    def _call(self, node, at, role, told):
        callee, full = node.target, self.full(node.target, at)
        if MESSAGES.search(full):
            return self.children(node, at, "mentions", told)
        if TESTS.search(callee.text if callee.kind != "type" else ""):
            self.walk(callee.target, at, "mentions", told) if callee.target else None
            return self.children(node, at, "mentions", told)
        found = self.called(node, at)
        for family, primitive, line, confidence in found:
            if family not in told:
                self.add(line, family, primitive, full, role or "uses", confidence)
        told = told | {family for family, *_ in found} | ({"ECDSA"} if any(f == "ECDH" for f, *_ in found) else set())   # the curve's name
        if not found:
            told = told | self._operation(node, at, role, told)
        if callee.kind == "member":
            if callee.target.kind in {"call", "group"}:
                self.walk(callee.target, at, role, told)
        self.children(node, at, role, told)

    def _operation(self, node, at, role, told) -> set[str]:
        callee = node.target
        if callee.kind == "member" and callee.text.lower() in {"sha1", "md5"} and node.kids:
            self.add(node.line, callee.text.upper(), "hash", callee.text, role or "uses", LIKELY)
            return {callee.text.upper()}
        bare = callee.text.rpartition(".")[2] if callee.kind == "type" else callee.text
        built, named = node.text == "new" and callee.kind == "type", identifier_families(ACTS.sub("", bare) or bare)
        if built and re.fullmatch(r"(?:EC|X)?DH(?:E|G|GEX)?", bare):   # new ECDH(curve)
            family = "DH" if bare.startswith("DH") else "ECDH"
            self.add(node.line, family, "kex", f"new {bare}", role or "uses", LIKELY)
            return {family, "ECDSA"}
        if not built and callee.kind == "member" and len(named) == 1 and ACTS.match(bare) and len(bare) > 8 and not self.functions(callee, at):
            self.add(node.line, named[0], PRIMITIVE.get(named[0], "signature"), bare, role or "uses", LIKELY)   # MarshalEd25519PrivateKey(key)
            return set(named)
        if callee.kind != "member" or not _table(at.module.language)["operations"].fullmatch(callee.text) or self.functions(callee, at):
            return set()
        kinds = names.SIGN | names.AGREE
        if any(self._names(kid, at) & kinds for kid in node.kids):
            return set()   # the padding or algorithm argument is reported where it is written
        found, confidence = self.algorithms(callee.target, at) & kinds, LIKELY
        if found and callee.target.kind == "name" and at.scope and any(
                v.kind == "call" and self.called(v, at) for v in at.scope.assigned.get(callee.target.text, [])):
            return found   # the object was made in this function, where it was reported
        if not found and callee.target.kind in {"name", "member"}:
            found, confidence = self._around(at), GUESS
        if len(found) != 1:
            return set()
        for family in found:
            self.add(node.line, family, PRIMITIVE.get(family, "signature"), f"{callee.text} with {family} key", role or "uses", confidence)
        return found

    def _names(self, node, at) -> set[str]:
        return {f for f, *_ in self.called(node, at)} if node.kind == "call" else self.algorithms(node, at) if node.kind in {"string", "member"} else set()

    def _around(self, at: Place) -> set[str]:
        scope = at.scope
        while scope:
            for name in (scope.name, scope.owner):
                if found := names.families(name):
                    return found
            scope = scope.parent
        return names.families(at.module.path.stem)

    def _as_agreements(self, uses: list[Use]) -> list[Use]:
        """An EC key made in a function that agrees on keys and never signs is an ECDH key."""
        spans = [(f.body.line, max((n.line for n in _all(f.body)), default=f.body.line), f) for fs in self.module.functions.values() for f in fs]
        out = {}
        for u in uses:
            if (u.family, u.role) == ("ECDSA", "uses"):
                inside = [(a, b) for a, b, f in spans if a <= u.line <= b]
                near = [o for o in uses if inside and o.role == "uses" and min(inside, key=lambda s: s[1] - s[0])[0] <= o.line <= min(inside, key=lambda s: s[1] - s[0])[1]]
                lines = self.module.text.splitlines()
                if any(o.family == "ECDH" for o in near):
                    a, b = min(inside, key=lambda s: s[1] - s[0])
                    if not SIGNING.search("\n".join(lines[a - 1:b])):
                        u = Use(u.line, "ECDH", "kex", u.params, u.role, u.confidence)
            out.setdefault((u.line, u.family), u)
        return list(out.values())


MESSAGES = re.compile(r"(?i)(?:^|[./(])(?:log(?:ger|ging)?|slog|klog|zap|console|warnings?|fmt|errors|stderr|stdout|out|err)(?:\(\))?\.\w+$|"
                      r"(?:^|[./])(?:print\w*|\w*(?:Error|Exception|Errorf|Warn(?:ing)?f?|Debugf?|Infof?))$")
TESTS = re.compile(r"^(?:equals\w*|contains\w*|startsWith|startswith|endsWith|endswith|isinstance|issubclass|indexOf|index|HasPrefix|HasSuffix|Contains|"
                   r"EqualFold|replace|ReplaceAll|split|find|getattr|hasattr|remove\w*|filter\w*)$")
SIGNING = re.compile(r"(?i)ecdsa|\.(?:sign|verify)\w*\(")


def _all(node: Node):
    stack = [node]
    while stack:
        item = stack.pop()
        yield item
        stack += item.kids


RELEVANT = re.compile(r"(?i)alg|objectidentifier|1[._]2[._]840|1[._]3[._]1[03]|[rpe]s(?:256|384|512)|rsa|dsa|ecd|25519|x448|sha_?-?1|md5|curve|crypto|tls|ssl|jw[tsk]|cipher|[\"']ec[\"']|p-?256|sign|diffie|\bdh|rc4|arcfour|des3|3des|elliptic")


def scan(root: Path, modules: list[Module]) -> dict[Path, list[Use]]:
    """Uses per file. `modules` should be every relevant file, so names can be followed between them."""
    project = Project(root, modules)
    found = {}
    for module in modules:
        try:
            found[module.path] = Resolver(project, module).run()
        except RecursionError:   # nested too deeply to walk; the caller falls back to text patterns
            pass
    return found

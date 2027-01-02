"""The parser follows names to library calls, within a file and between files."""
import pytest

from pqcmig import syntax
from pqcmig.discover import scan

pytestmark = pytest.mark.skipif(not syntax.available(), reason="needs the parser extra")


def found(tmp_path, files, active=True):
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return {(f.file, f.line, f.family) if active else (f.file, f.line, f.family, f.role)
            for f in scan(tmp_path, parser=True)[0] if f.needs_migration or not active}


def test_python_alias_and_constant_from_another_file(tmp_path):
    assert found(tmp_path, {
        "settings.py": "TOKEN_ALG = 'RS256'\n",
        "keys.py": "from cryptography.hazmat.primitives.asymmetric import rsa as r\n\ndef make():\n    return r.generate_private_key(65537, 2048)\n",
        "app.py": "import jwt\nfrom settings import TOKEN_ALG\n\ndef token(c, k):\n    return jwt.encode(c, k, algorithm=TOKEN_ALG)\n",
    }) == {("settings.py", 1, "RSA"), ("keys.py", 4, "RSA"), ("app.py", 5, "RSA")}


def test_python_key_from_a_wrapper_in_another_file(tmp_path):
    hits = found(tmp_path, {
        "pkg/keys.py": "from cryptography.hazmat.primitives.asymmetric import ed25519\n\ndef make():\n    return ed25519.Ed25519PrivateKey.generate()\n",
        "pkg/use.py": "from .keys import make\n\ndef go(data):\n    key = make()\n    return key.sign(data)\n"})
    assert ("pkg/use.py", 5, "EDDSA") in hits


def test_go_import_path_decides_not_the_word(tmp_path):
    assert found(tmp_path, {
        "a.go": 'package a\n\nimport r "crypto/rsa"\n\nfunc f() { r.GenerateKey(nil, 2048) }\n',
        "b.go": 'package a\n\nimport "example.com/shapes/rsa"\n\nfunc g() { rsa.GenerateKey(nil, 2048) }\n'}) == {("a.go", 5, "RSA")}


def test_go_constant_from_a_project_package(tmp_path):
    assert ("main.go", 6, "ECDSA") in found(tmp_path, {
        "conf/conf.go": 'package conf\n\nconst SigningAlg = "ES256"\n',
        "main.go": 'package main\n\nimport "example.com/app/conf"\n\nfunc main() {\n\tsetup(conf.SigningAlg)\n}\n'})


def test_java_constant_from_another_class(tmp_path):
    assert found(tmp_path, {
        "Algs.java": 'package a;\nclass Algs { static final String RSA = "RSA"; }\n',
        "Keys.java": 'package a;\nimport java.security.*;\nclass Keys {\n  Object k() throws Exception {\n    return KeyPairGenerator.getInstance(Algs.RSA);\n  }\n}\n',
    }) == {("Keys.java", 5, "RSA")}


def test_roles(tmp_path):
    text = ('import hashlib\nRSA = "RSA"\ndef f(kind, log):\n    if kind == "RSA":\n        log.info("rsa")\n'
            '    hashlib.md5(b"")\n    return use(kind="RSA")\n')
    assert found(tmp_path, {"a.py": text}, active=False) == {
        ("a.py", 2, "RSA", "defines"), ("a.py", 4, "RSA", "mentions"), ("a.py", 5, "RSA", "mentions"),
        ("a.py", 6, "MD5", "uses"), ("a.py", 7, "RSA", "selects")}


def test_types_docstrings_and_imports_are_silent(tmp_path):
    assert found(tmp_path, {
        "a.py": '"""Uses RSA."""\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n\ndef f(k: rsa.RSAPublicKey):\n    """RSA"""\n    return isinstance(k, rsa.RSAPublicKey)\n',
        "a.go": 'package a\n\nimport "crypto/rsa"\n\ntype T struct{ k *rsa.PublicKey }\n'}) == set()


def test_recursive_definitions_end(tmp_path):
    found(tmp_path, {"a.py": "def f():\n    return g()\ndef g():\n    x = f()\n    x = x\n    return x\nA = B\nB = A\nkey = f()\nkey.sign(A)\n"})


def test_go_object_identifier(tmp_path):
    assert found(tmp_path, {"a.go": 'package a\n\nimport "encoding/asn1"\n\nvar kind = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}\n'}) == {("a.go", 5, "ECDSA")}


def test_broken_source_is_still_read(tmp_path):
    assert ("a.py", 3, "MD5") in found(tmp_path, {"a.py": "import hashlib\ndef f(:\n  hashlib.md5(b'')\n"})


def test_without_the_parser_patterns_still_run(tmp_path):
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'')\n")
    assert [(f.line, f.family) for f in scan(tmp_path, parser=False)[0]] == [(2, "MD5")]


@pytest.mark.parametrize("name,text,expected", [
    ("a.java", "class A {\n  Object a() { return new ECDH(Curves.nistp256); }\n}\n", {(2, "ECDH")}),
    ("a.java", "enum A {\n  mlkem768x25519(1) {\n    Object a() { return new XDH(Curves.x25519, true); }\n  };\n}\n", set()),
    ("a.go", 'package a\n\nvar r = &csr.KeyRequest{\n\tA: "ecdsa",\n}\n', {(4, "ECDSA")}),
    ("a.go", 'package a\n\nfunc (s *T) String() string {\n\treturn "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"\n}\n', set()),
    ("a.py", "def private_key_type(k):\n    return 'RSA'\n", set()),
    ("a.py", "NAMES = {'secp256r1': 'P-256'}\n", set()),
    ("a.py", "connect(key='ssh-rsa AAAAB3NzaC1yc2 user')\n", {(1, "RSA")}),
])
def test_rules_learned_from_set_5(tmp_path, name, text, expected):
    assert {(line, family) for _, line, family in found(tmp_path, {name: text})} == expected


def test_deep_nesting_falls_back_to_patterns(tmp_path):
    deep = "x = " + "f(" * 3000 + "1" + ")" * 3000
    assert ("a.py", 3, "MD5") in found(tmp_path, {"a.py": f"import hashlib\n{deep}\nhashlib.md5(b'')\n"})


def test_a_web_of_wrappers_stays_fast(tmp_path):
    import time
    lines = [f"def f{i}(a):\n" + "".join(f"    if a: return f{(i * 7 + j) % 300}(a)\n" for j in range(1, 7)) + f"    return f{i - 1}(a)" for i in range(1, 300)]
    lines += [f"key{i} = f{i}(1)\nkey{i}.sign(b'rsa')" for i in range(1, 300)]
    start = time.perf_counter()
    found(tmp_path, {"a.py": "\n".join(lines)})
    assert time.perf_counter() - start < 5

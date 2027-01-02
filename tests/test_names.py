"""Algorithms that reach a library through a constant, an imported name or a helper."""
import pytest

from pqcmig.discover import scan_text


def found(tmp_path, suffix, text):
    path = tmp_path / f"app{suffix}"
    return {(f.line, f.family) for f in scan_text(path, text, path.name, "p")}


@pytest.mark.parametrize("suffix,text,expected", [
    # a constant counts where it is used, not where it is defined
    (".java", 'private static final String ALG = "SHA256withRSA";\nSignature s = Signature.getInstance(ALG);', {(2, "RSA")}),
    (".cs", 'private const string Sha = "SHA1";\nhashAlgorithm = Sha;', {(2, "SHA1")}),
    (".scala", 'val EC = "EC"\nval key = parse(pem, EC)', {(2, "ECDSA")}),
    (".go", 'const KeyAlg = "RS256"\ntoken := issue(claims, KeyAlg)', {(2, "RSA")}),
    # a constant its file does not use is not lost
    (".java", 'public static final String ALG = "SHA256withRSA";', {(1, "RSA")}),
    (".py", "from hashlib import md5 as _md5, sha256\ndigest = _md5(data)\nother = sha256(data)", {(2, "MD5")}),
    (".py", "from hashlib import sha1\ndef checksum(data, hash_func=sha1):\n    return hash_func(data)", {(2, "SHA1")}),
    # helpers named after an algorithm
    (".c", "if (pg_md5_hash(buf, len, out) == false)", {(1, "MD5")}),
    (".c", "\tngx_sha1_init(&sha1);", {(1, "SHA1")}),
    (".kt", "val hash = HashingSink.sha1(source)", {(1, "SHA1")}),
    (".kt", "val id = payload.encodeUtf8().sha1()", {(1, "SHA1")}),
    (".rs", "let key = ecdsa_from_pkcs8(alg, der, rng)?;", {(1, "ECDSA")}),
    (".ts", "const pair = await Rsa.generate();", {(1, "RSA")}),
    # the helper's body is counted, not each call to it in the same file
    (".py", "import hashlib\ndef md5sum(data):\n    return hashlib.md5(data)\nx = md5sum(b'')", {(3, "MD5")}),
    (".kt", "CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,\nCipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA", {(1, "ECDH"), (2, "RSA")}),
])
def test_a_name_is_followed_to_its_use(tmp_path, suffix, text, expected):
    assert found(tmp_path, suffix, text) == expected


@pytest.mark.parametrize("suffix,line", [
    (".java", 'if (key.getAlgorithm().equals("RSA")) {'), (".java", 'if ("RSA".equalsIgnoreCase(name)) {'),
    (".c", 'errmsg("could not compute %s hash: %s", "MD5", why);'), (".java", "request.contentMD5(spec.md5());"),
    (".java", "throw new Md5FailureException();"), (".kt", "val sum = getMD5FromResponse(response)"), (".cs", "public static Guid GetMD5(string text)"),
    (".swift", "static let TLS_RSA_WITH_AES_128_CBC_SHA = Suite(rawValue: 0x2F)"), (".cs", "Send(new KeyExchangeEcdhInitMessage(value));"),
    (".php", "$repo->sha1($x);"), (".ts", "const universal = conversation.create(x);"), (".js", "const x = adhd_new(y);"),
])
def test_look_alikes_are_silent(tmp_path, suffix, line):
    assert not found(tmp_path, suffix, line)

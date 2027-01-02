"""One line of real API use per text-pattern family, and the look-alikes that must stay silent. Parsed languages: test_resolve.py."""
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pathlib import Path

from pqcmig import languages, names
from pqcmig.discover import NO_RULES, SOURCE, scan, strip_comments

POSITIVE = [
    (".c", 'pkey = EVP_RSA_gen(2048);', "RSA"),
    (".c", 'RSA_public_encrypt(n, in, out, rsa, RSA_PKCS1_OAEP_PADDING);', "RSA"),
    (".c", 'EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);', "ECDSA"),
    (".c", 'crypto_sign_detached(sig, NULL, m, mlen, sk);', "EDDSA"),
    (".c", 'crypto_box_easy(c, m, mlen, n, pk, sk);', "ECDH"),
    (".c", 'DH_generate_key(dh);', "DH"),
    (".c", 'SHA1(buf, len, digest);', "SHA1"),
    (".c", 'ctx = SSL_CTX_new(TLSv1_1_client_method());', "TLS-LEGACY"),
    (".c", 'SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768");', "HYBRID-KEM"),
    (".h", 'return EVP_get_digestbyname("sha1");', "SHA1"),
    (".cpp", 'RSASS<PSS, SHA256>::Signer signer(key);', "RSA"),
    (".cpp", 'boost::asio::ssl::context ctx(boost::asio::ssl::context::tlsv11);', "TLS-LEGACY"),
    (".cpp", 'auto n = 1\'000\'000; BCryptOpenAlgorithmProvider(&h, BCRYPT_RSA_ALGORITHM, 0, 0); // x', "RSA"),
    (".cs", 'using var rsa = RSA.Create(2048);', "RSA"),
    (".cs", 'using (var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256)) {', "ECDSA"),
    (".cs", 'var key = alice.DeriveKeyMaterial(bob.PublicKey);', "ECDH"),
    (".cs", 'options.SslProtocols = SslProtocols.Tls11;', "TLS-LEGACY"),
    (".cs", 'return new HMACSHA1(key);', "SHA1"),
    (".rs", 'let key = RsaPrivateKey::new(&mut rng, 2048)?;', "RSA"),
    (".rs", 'let alg = &signature::ECDSA_P256_SHA256_ASN1_SIGNING;', "ECDSA"),
    (".rs", "fn f<'a>(s: &'a EphemeralSecret) { EphemeralSecret::random() } // RsaPrivateKey::new", "ECDH"),
    (".rs", 'let h = Sha1::digest(data);', "SHA1"),
    (".rb", 'key = OpenSSL::PKey::RSA.new(2048)', "RSA"),
    (".rb", 'secret = ec.dh_compute_key(peer)', "ECDH"),
    (".rb", 'ctx.min_version = OpenSSL::SSL::TLS1_VERSION', "TLS-LEGACY"),
    (".rb", 'OpenSSL::Digest.new("SHA1")', "SHA1"),
    (".php", 'openssl_private_decrypt($c, $m, $key);', "RSA"),
    (".php", "'private_key_type' => OPENSSL_KEYTYPE_EC,", "ECDSA"),
    (".php", '$sig = sodium_crypto_sign_detached($m, $sk);', "EDDSA"),
    (".php", '$h = sha1($x);', "SHA1"),
    (".swift", 'let key = P256.Signing.PrivateKey()', "ECDSA"),
    (".swift", 'let s = try key.sharedSecretFromKeyAgreement(with: peer)', "ECDH"),
    (".swift", 'let attrs = [kSecAttrKeyType: kSecAttrKeyTypeRSA]', "RSA"),
    (".scala", 'val g = KeyPairGenerator.getInstance("RSA")', "RSA"),
    (".scala", 'Jwt.encode(claim, key, JwtAlgorithm.ES256)', "ECDSA"),
    (".java", 'Signature s = Signature.getInstance("Ed25519");', "EDDSA"),
    (".kt", 'val s = SSLContext.getInstance("TLSv1.1")', "TLS-LEGACY"),
    (".ts", 'crypto.subtle.generateKey({name: "ECDH", namedCurve: "P-256"}, true, [])', "ECDH"),
    (".tsx", 'createSign("RSA-SHA256")', "RSA"),
    (".go", 'return rsa.VerifyPKCS1v15(key, crypto.SHA256, sum, sig)', "RSA"),
    (".go", 'tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,', "ECDH"),
    (".py", 'public_key.verify(sig, data, ec.ECDSA(hashes.SHA256())) # crypto', "ECDSA"),
    (".py", 'cipher = PKCS1_OAEP.new(key)', "RSA"),
    (".js", "const crypto = 1, kex = ['ecdh-sha2-nistp256']", "ECDH"),
    (".js", "crypto.createVerify('RSA-SHA' + bits)", "RSA"),
    (".swift", 'let crypto = Algorithm.sha256WithRSAEncryption', "RSA"),
    (".java", 'crypto.createSignatureFor(rsaPrivate, data)', "RSA"),
    (".mjs", 'generateKeyPairSync("ed25519")', "EDDSA"),
]
NEGATIVE = [
    (".c", '#include <openssl/rsa.h>'), (".c", '/* EVP_PKEY_RSA */ int x;'), (".c", 'SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1);'),
    (".c", 'SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);'), (".c", 'SHA256(buf, len, out);'),
    (".c", 'fprintf(stderr, "EVP_PKEY_RSA is not supported here");'), (".c", 'if (type == EVP_PKEY_RSA) n++;'), (".c", 'case TLS1_VERSION:'),
    (".java", 'rsaKey = crypto.parse(ecdsaKey); key.sign(data);'),
    (".cs", 'using System.Security.Cryptography;'), (".cs", 'private readonly RSA _rsa;'), (".cs", 'SslProtocols.Tls12 | SslProtocols.Tls13'),
    (".cs", 'SHA256.HashData(b);'), (".rs", 'use rsa::{RsaPrivateKey, pkcs1v15::SigningKey};'), (".rs", 'SigningKey::random(&mut rng)'),
    (".rb", 'require "openssl"'), (".rb", '# OpenSSL::PKey::RSA.new'), (".rb", 'Digest::SHA256.hexdigest(x)'),
    (".php", '# openssl_seal()'), (".php", '$repo->sha1($x);'), (".php", "hash('sha256', $x);"),
    (".swift", 'let d = SHA256.hash(data: x)'), (".swift", 'let k = SymmetricKey(size: .bits256)'),
    (".scala", 'val s = "RSA conference"'), (".ts", 'const title = "RSA badge"'),
    (".js", 'tls.connect({minVersion: "TLSv1.2"})'),
]


def families(tmp_path, suffix, line):
    (tmp_path / f"a{suffix}").write_text(line, encoding="utf-8")
    findings, skipped = scan(tmp_path, parser=False)
    assert not skipped
    return {f.family for f in findings}


@pytest.mark.parametrize("suffix,line,family", POSITIVE)
def test_api_use_is_found(tmp_path, suffix, line, family):
    assert families(tmp_path, suffix, line) == {family}


@pytest.mark.parametrize("suffix,line", NEGATIVE)
def test_look_alikes_are_silent(tmp_path, suffix, line):
    assert not families(tmp_path, suffix, line)


def test_shared_type_names_are_resolved_by_library(tmp_path):
    for library, family in (("p256::ecdsa::SigningKey", "ECDSA"), ("ed25519_dalek::SigningKey", "EDDSA")):
        assert families(tmp_path, ".rs", f"use {library};\nlet k = SigningKey::generate(&mut r);") == {family}


def lines_found(tmp_path, suffix, text, name="a"):
    (tmp_path / f"{name}{suffix}").write_text(text, encoding="utf-8")
    return {(f.line, f.family) for f in scan(tmp_path, parser=False)[0]}


CONTEXT = [
    # A constant named after its algorithm is vocabulary: its uses count. One named after a role is the choice itself.
    (".scala", 'val RSA = "RSA"\nval g = KeyFactory.getInstance(RSA)', {(2, "RSA")}),
    (".rb", 'ALGORITHM = "X25519"\nk = OpenSSL::PKey.generate_key(ALGORITHM)', {(1, "ECDH"), (2, "ECDH")}),
    (".java", 'static final Oid RSA_ID = Oid.OID_1_2_840_113549_1_1_1;\nparse(bytes, RSA_ID);', {(2, "RSA")}),
    (".kt", 'algorithm = "RSA"\nalgorithm = "EC"\ncrypto.make(algorithm)', {(1, "RSA"), (2, "ECDSA")}),
    (".java", 'static final String EC = "EC";\nif (name.equals(EC)) log.info("x", EC);', set()),
    (".go", 'var ids = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}', {(1, "ECDSA")}),
    # Enclosing functions and classes name the algorithm of a generic call, innermost first.
    (".cpp", "bool rsaVerify(Key * k)\n{\n    return genericVerify(k);\n}\nbool macVerify(Key * k)\n{\n    return otherVerify(k);\n}", {(3, "RSA")}),
    (".js", "const ecdsaOk = (() => {\n  sig = crypto.sign(null, d, k);\n})();\nconst ed25519Ok = (() => {\n  sig = crypto.sign(null, d, k);\n})();", {(2, "ECDSA"), (5, "EDDSA")}),
    (".cs", "class KeyExchangeECDH {\n    void Go() {\n        var s = impl.CalculateAgreement(peer);\n    }\n}", {(3, "ECDH")}),
    (".rs", "let k = rsa_key_pair_from(der)?;", {(1, "RSA")}),
    (".c", "EC_KEY *e = EC_KEY_new_by_curve_name(nid);\nSSL_CTX_set_tmp_ecdh(ctx, e);", {(1, "ECDH"), (2, "ECDH")}),
    (".rb", "def go(pub)\n  k = OpenSSL::PKey::EC.new(NAME)\n  k.dh_compute_key(pub)\nend", {(2, "ECDH"), (3, "ECDH")}),
    (".c", "apr_md5_init(&ctx);\napr_md5_final(out, &ctx);", {(1, "MD5"), (2, "MD5")}),
    (".kt", "var hash: HashAlgorithm = HashAlgorithm.SHA1\nif (x == HashAlgorithm.SHA1) return", {(1, "SHA1")}),
    (".py", "spec = dict(checksum_algorithm=dict(default='sha1', choices=['md5', 'sha256']))\nh = module.sha1(path)", {(1, "SHA1"), (1, "MD5"), (2, "SHA1")}),
    (".c", '    { 0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "DHE-RSA-AES128-SHA" },', set()),
    (".swift", 'case md5 = "MD5"\nreturn CC_MD5 // crypto', {(2, "MD5")}),
    (".js", "const x = new xmlCrypto.SignedXml(); // rsa", set()),
    # Names that label an algorithm without using it.
    (".php", "OPENSSL_KEYTYPE_RSA => 'RSA',", set()),
    (".ts", "{\n  name: 'ES256',\n  value: 'ES256',\n}", {(3, "ECDSA")}),
    (".h", '#define TXT_ECDHE_RSA "ECDHE-RSA-AES128-SHA"\nint SHA1_Init(SHA_CTX *c);', set()),
    (".h", '#define DEFAULT_CIPHERS "ECDHE-RSA-AES128-SHA"', {(1, "ECDH")}),
    (".py", "import crypto\nif isinstance(key, RSAKey):\n    pass", set()),
    (".rs", 'x.map_err(|e| DecodingError::parse("ECDSA", e)) // crypto', set()),
]


@pytest.mark.parametrize("suffix,text,expected", CONTEXT)
def test_names_are_followed_within_a_file(tmp_path, suffix, text, expected):
    assert lines_found(tmp_path, suffix, text) == expected


@pytest.mark.parametrize("name,expected", [("KeyExchangeECDH", {"ECDH"}), ("generateEcKeyPair", {"ECDSA"}), ("EdDSA", {"EDDSA"}),
                                           ("MLDSA65", {"ML-DSA"}), ("decode", set()), ("hmacSHA256", set()), ("rsaOrEcdsa", {"RSA", "ECDSA"})])
def test_families_in_identifiers(name, expected):
    assert names.families(name) == expected


def test_large_files_are_scanned_in_linear_time(tmp_path):
    """Per-line lookups used to repeat whole-file searches."""
    import time
    (tmp_path / "a.py").write_text("crypto = 1\n" + "value = some_call(first, second) + other  # words\n" * 8000)
    started = time.perf_counter()
    scan(tmp_path)
    assert time.perf_counter() - started < 8


def test_every_language_with_rules_has_a_positive_example():
    tested = {str(languages.BY_SUFFIX[s]) for s, *_ in POSITIVE}
    assert tested == {str(r) for r in languages.BY_SUFFIX.values()} and not SOURCE & NO_RULES


@settings(max_examples=150, deadline=None)
@given(st.text(alphabet="ab'\"`/*#\\\n =[", max_size=80), st.sampled_from(sorted(SOURCE | {".yaml", ".conf"})))
def test_comment_stripping_keeps_line_numbers(text, suffix):
    assert len(strip_comments(text, Path(f"x{suffix}"))) == text.count("\n") + 1

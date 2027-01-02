"""Per-language crypto API patterns, applied on top of the shared source rules in discover.py.

A rule marks a line that selects, creates or uses an algorithm. Imports and bare type names are
not matched: they would count one use several times. An optional fourth item is a pattern the
file must also contain, for names such as Rust's `SigningKey` that several libraries share.
"""
from __future__ import annotations

import re

from .prefilter import Lines

IMPORT = re.compile(r"^\s*(?:import|from|use|using|require|require_once|package|namespace|#\s*(?:include|import))\b")

MANY_IMPORTS = re.compile(r"(?m)^[ \t]*from\s+[\w.]+\s+import\s*\([^)]*\)")


def _r(family, primitive, *patterns, needs=None, flags=0):
    return family, primitive, re.compile("|".join(patterns), flags), re.compile(needs) if needs else None


C = [
    _r("RSA", "signature", r"\bEVP_PKEY_RSA(?:_PSS|2)?\b", r"\bEVP_RSA_gen\(", r"\bEVP_PKEY_CTX_set_rsa_\w+\(",
       r"(?:\b|SSL_)RSA_(?:new|set0_key|generate_key(?:_ex)?|sign|verify|(?:public|private)_(?:en|de)crypt)\w*\(",
       r"\bRSA_(?:PKCS1|NO|X931)_\w*PADDING\b", r"(?:new_from_name|Q_keygen|fetch)\([^;]*\"RSA", r"\bBCRYPT_RSA\w*ALG\w*",
       r"\bmbedtls_rsa_\w+\(", r"\bMBEDTLS_PK_RSA\w*", r"\bwc_(?:Rsa|MakeRsa)\w+\(", r"\bCKM_RSA_\w+", r"\bCALG_RSA_\w+",
       r"\bRSA::(?:PrivateKey|PublicKey)\b", r"\bRSA(?:SS|ES)_?\w*(?:<|::)", r"\bRSA_(?:Private|Public)Key\s*\(", r"\balgorithm::[rp]s\d{3}\b"),
    _r("ECDSA", "signature", r"\bEVP_PKEY_EC\b", r"\bEVP_EC_gen\(", r"\bEC_KEY_(?:new|new_by_curve_name|generate_key)\w*\(",
       r"\bECDSA_(?:do_)?(?:sign|verify)\w*\(", r"(?:\b|_)set_ec_paramgen_curve_nid\(", r"(?:new_from_name|Q_keygen|fetch)\([^;]*\"EC\"",
       r"\bBCRYPT_ECDSA\w*ALG\w*", r"\bmbedtls_ecdsa_\w+\(", r"\bwc_ecc_(?:sign|verify|make_key)\w*\(", r"\bCKM_ECDSA\w*",
       r"\bsecp256k1_(?:ecdsa_(?:sign(?!ature)|verify|recover(?!able_sig))\w*|ec_seckey_\w+|ec_pubkey_(?:create|tweak\w+)|schnorrsig_(?:sign|verify)\w*|keypair_(?:create|\w*tweak\w*))\(", r"\bECDSA<", r"\bECDSA_(?:Private|Public)Key\s*\(", r"\balgorithm::es\d{3}k?\b"),
    _r("EDDSA", "signature", r"\bEVP_PKEY_ED(?:25519|448)\b", r"\bcrypto_sign(?:_\w+)?\(", r"(?:new_from_name|Q_keygen)\([^;]*\"ED(?:25519|448)",
       r"\bwc_[Ee]d(?:25519|448)_\w+\(", r"\bed25519_(?:sign|verify|create_keypair)\w*\("),
    _r("ECDH", "kex", r"\bEVP_PKEY_X(?:25519|448)\b", r"\bECDH_compute_key\(", r"\bcrypto_(?:box|kx|scalarmult)(?:_\w+)?\(",
       r"(?:\b|_)set_(?:tmp_ecdh|ecdh_auto)\(", r"\bBCRYPT_ECDH\w*ALG\w*", r"\bmbedtls_ecdh_\w+\(", r"\bwc_(?:ecc_shared_secret|[Cc]urve\d+)\w*\(",
       r"\bCKM_ECDH\w*", r"(?:new_from_name|Q_keygen)\([^;]*\"X(?:25519|448)", r"\bECDH<", r"\bsecp256k1_(?:ecdh|ellswift_(?:create|xdh))\(", r"\bcurve25519_donna\("),
    _r("DH", "kex", r"\bDH_(?:new|generate_\w+|compute_key\w*|get_\d+_\d+|check)\(", r"\bEVP_PKEY_DHX?\b",
       r"(?:\b|_)(?:set|use)_(?:tmp_dh|dh_auto|tmp_dh_callback)\(", r"\bPEM_read_\w*DHparams\(", r"\bmbedtls_dhm_\w+\(", r"\bCKM_DH_\w+"),
    _r("DSA", "signature", r"\bDSA_(?:new|generate_\w+|(?:do_)?(?:sign|verify))\w*\(", r"\bEVP_PKEY_DSA\b"),
    _r("SHA1", "hash", r"\bEVP_sha1\b", r"(?:\b|SSL_)SHA1(?:_?(?:Init|Update|Final|Transform))?\s*\(", r"\bCC_SHA1\(", r"\bmbedtls_sha1\w*\(",
       r"(?:digestbyname|MD_fetch)\([^;]*\"sha-?1\"", r"\bMBEDTLS_MD_SHA1\b", r"\bBCRYPT_SHA1_ALG\w*", r"\bCALG_SHA1?\b", r"\bNID_sha1\b",
       flags=re.I),
    _r("MD5", "hash", r"\bEVP_md5\b", r"\bMD5(?:_?(?:Init|Update|Final|Transform))?\s*\(", r"\bCC_MD5\(", r"\bmbedtls_md5\w*\(",
       r"(?:digestbyname|MD_fetch)\([^;]*\"md5\"", r"\bMBEDTLS_MD_MD5\b", r"\bBCRYPT_MD5_ALG\w*", r"\bCALG_MD5\b", flags=re.I),
    *(_r(family, kind, rf'(?:\bDECODER_CTX_new_for_pkey\([^;]*|"(?:PEM|DER)",\s*[^,]+,\s*)"{name}"') for family, kind, name in
      (("RSA", "signature", "RSA"), ("ECDSA", "signature", "EC"), ("DH", "kex", "DHX?"), ("DSA", "signature", "DSA"))),
    _r("RC4", "cipher", r"\bEVP_rc4\w*\b", r"\bRC4(?:_set_key)?\s*\(", r"\bCALG_RC4\b"),
    _r("3DES", "cipher", r"\bEVP_des_ede3?\w*\b", r"\bDES_ede3_\w+\(", r"\bCALG_3DES\w*"),
    _r("TLS-LEGACY", "protocol", r"\b(?:TLS1(?:_1)?|SSL3)_VERSION\b", r"\b(?:TLSv1(?:_1)?|SSLv3)_(?:client_|server_)?method\b",
       r"\bCURL_SSLVERSION_(?:TLSv1(?:_[01])?|SSLv[23])\b", r"\bcontext(?:_base)?::(?:tlsv1|tlsv11|sslv[23])(?:_client|_server)?\b",
       r"\bQSsl::(?:TlsV1_[01]\w*|SslV[23])\b"),
]

CSHARP = [
    _r("RSA", "signature", r"\bRSA(?:CryptoServiceProvider|Cng|OpenSsl)?\.Create\(", r"\bnew\s+RSA(?:CryptoServiceProvider|Cng|OpenSsl|PKCS1\w+|OAEP\w+)\(",
       r"\bSecurityAlgorithms\.Rsa\w+", r"\bRSA(?:Encryption|Signature)Padding\.", r"\bRSA(?:Encryption|Signature)PaddingMode\.",
       r"\.GetRSA(?:Private|Public)Key\(", r"\bXmlDsigRSA\w+", r"\bnew\s+(?:Rsa\w+(?:Generator|Engine|Signer)|Pkcs1Encoding|OaepEncoding|PssSigner)\(",
       r"(?i:\b\w*rsa\w*)\.(?:Sign|Verify|(?:En|De)crypt(?!With)|Import(?:Parameters|FromPem|RSA|Pkcs8|Subject|Encrypted))\w*\(", r"\"[\w/-]*withRSA\w*\"", r"\(RSA(?:CryptoServiceProvider|Cng)?\)\s*\w", r"\bJwsAlgorithm\.[RP]S\d+"),
    _r("ECDSA", "signature", r"\bECDsa(?:Cng|OpenSsl)?\.Create\(", r"\bnew\s+ECDsa(?:Cng|OpenSsl|Signer)\(", r"\bSecurityAlgorithms\.Ecdsa\w+",
       r"\.GetECDsa(?:Private|Public)Key\(", r"(?i:\b\w*ecdsa\w*)\.(?:Sign|Verify)\w*\(", r"\"[\w-]*withECDSA\"", r"\bCngAlgorithm\.ECDsa\w*"),
    _r("ECDH", "kex", r"\bECDiffieHellman(?:Cng|OpenSsl)?\.Create\(", r"\bnew\s+(?:ECDiffieHellman\w+|ECDH\w*Agreement|X25519Agreement)\(",
       r"\.(?:DeriveKey(?:Material|FromHash|FromHmac|Tls)|DeriveRawSecretAgreement)\(", r"\bCngAlgorithm\.ECDiffieHellman\w*",
       r"\.GetECDiffieHellman(?:Private|Public)Key\("),
    _r("EDDSA", "signature", r"\bnew\s+Ed(?:25519|448)\w*\(", r"\bSignatureAlgorithm\.Ed25519"),
    _r("DSA", "signature", r"(?<!EC)\bDSA(?:CryptoServiceProvider|Cng|OpenSsl)?\.Create\(", r"\bnew\s+DSA(?:CryptoServiceProvider|Cng|OpenSsl)\("),
    _r("SHA1", "hash", r"\bSHA1(?:Managed|Cng|CryptoServiceProvider)?\.(?:Create|HashData)\w*\(", r"\bnew\s+(?:HMAC)?SHA1\w*(?:\(|\s*\{|\s*$)",
       r"\bHMACSHA1\.\w+\(", r"\bHashAlgorithmName\.SHA1\b", r"\bnew\s+Sha1Digest\(", r"\bSecurityAlgorithms\.\w*Sha1\b"),
    _r("MD5", "hash", r"\bMD5(?:Cng|CryptoServiceProvider)?\.(?:Create|HashData)\w*\(", r"\bnew\s+(?:HMAC)?MD5\w*\(", r"\bHashAlgorithmName\.MD5\b"),
    _r("3DES", "cipher", r"\bTripleDES\w*\.Create\(", r"\bnew\s+TripleDES\w+\("),
    _r("TLS-LEGACY", "protocol", r"\b(?:SslProtocols|SecurityProtocolType)\.(?:Tls|Tls11|Ssl[23]|Default)\b"),
]

RUST = [
    _r("RSA", "signature", r"\b(?:Private|Public)Key::(?:new|from)\w*\(", needs=r"\brsa::"),
    _r("DH", "kex", r"\b(?:PrivateKey::new\(|\w+\.compute_(?:public_key|shared_secret)\()", needs=r"\bDiffieHellman\b"),
    _r("RSA", "signature", r"\bRsaPrivateKey::(?:new|from)\w*", r"\bRsa::(?:generate|private_key|public_key|from)\w*", r"\bRSA_P(?:KCS1|SS)_\w+",
       r"\bOaep::new\w*", r"\bPkcs1v15(?:Sign|Encrypt)\b(?!\s*[,;}])", r"\bRsaKeyPair::(?:from|generate|new)\w*", r"\bAlgorithm::[RP]S\d+", r"\bPKey::from_rsa\(",
       r"\bPadding::PKCS1\w*", r"\bSignatureScheme::RSA_\w+", r"\bPKCS_RSA_\w+", r"\bSigAlg::Rsa\w*"),
    _r("ECDSA", "signature", r"\bECDSA_P\d+_\w+", r"\bEcdsaKeyPair::(?:from|generate|new)\w*", r"\bEcKey::(?:generate|from|private)\w*", r"\bEcdsaSig::\w+\(",
       r"\bAlgorithm::ES\d+", r"\bPKCS_ECDSA_\w+", r"\bSignatureScheme::ECDSA_\w+", r"\bPKey::from_ec_key\(", r"(?<!use )\b(?:p256|p384|p521|k256)::(?:\w+::)*[A-Z]\w+"),
    _r("ECDSA", "signature", r"\bSigningKey::\w+\(", r"\bVerifyingKey::from\w*\(", r"\bSignature::from\w*\(",
       needs=r"\b(?:p256|p384|p521|k256)::(?:\w+::)*(?:\{[^}]*)?ecdsa|\becdsa::(?:\{|SigningKey)"),
    _r("EDDSA", "signature", r"\bEd25519KeyPair::\w+\(", r"\bPKey::generate_ed(?:25519|448)\(", r"\bPKCS_ED25519\b", r"(?:\bsignature::|&)ED25519\b",
       r"\bAlgorithm::EdDSA\b", r"\bSignatureScheme::ED\d+"),
    _r("EDDSA", "signature", r"\b(?:SigningKey|Keypair)::\w+\(", r"\bVerifyingKey::from\w*\(", needs=r"\bed25519(?:_dalek)?\b"),
    _r("ECDH", "kex", r"\bEphemeralSecret::\w+\(", r"\b(?:StaticSecret|ReusableSecret)::\w+\(", r"\bagreement::(?:X25519|ECDH_P\d+)\b",
       r"\bEphemeralPrivateKey::generate\(", r"\bPKey::generate_x(?:25519|448)\(", r"\bkx_group::(?:X25519|SECP\d+R1)\b(?!MLKEM)", r"\bx25519\(",
       r"\bdiffie_hellman\(", r"\bCurve25519(?:Public|Secret)Key::(?:new|from)\w*\(", r"\bMontgomeryPoint::\w+\(", r"\.mul_(?:base_)?clamped\("),
    _r("DH", "kex", r"\bDh::(?:get|params|generate|from)\w*\(", r"\bset_tmp_dh\("),
    _r("SHA1", "hash", r"\bSha1::(?:new|digest|default)\w*", r"\bMessageDigest::sha1\(", r"\b(?:HMAC_)?SHA1_FOR_LEGACY\w*", r"\bsha1::\w+\("),
    _r("MD5", "hash", r"\bMd5::(?:new|digest|default)\w*", r"\bMessageDigest::md5\(", r"\bmd5::compute\("),
    _r("TLS-LEGACY", "protocol", r"\bSslVersion::(?:TLS1(?:_1)?|SSL3)\b", r"\bProtocol::(?:Tlsv1[01]|Sslv3)\b(?!\)?\s*=>)", r"\bVersion::TLS_1_[01]\b"),
]

RUBY = [
    _r("SHA1", "hash", r"(?<![\w:\[]):sha1\s*,"), _r("MD5", "hash", r"(?<![\w:\[]):md5\s*,"),
    _r("RSA", "signature", r"\bPKey::RSA(?:\.(?:new|generate)|\()", r"\.(?:public|private)_(?:en|de)crypt\b", r"generate_key\(\s*['\"]RSA",
       r"\bRSA_(?:PKCS1|NO)_\w*PADDING\b", r"\.sign_pss\b|\.verify_pss\b"),
    _r("ECDSA", "signature", r"\bPKey::EC\.(?:new|generate)", r"\.dsa_(?:sign|verify)_asn1\b", r"generate_key\(\s*['\"]EC['\"]", r"\bEC::Group\.new"),
    _r("EDDSA", "signature", r"\b(?:RbNaCl|Ed25519)::(?:SigningKey|VerifyKey)\b", r"generate_key\(\s*['\"]ED(?:25519|448)", r"['\"]EdDSA['\"]|['\"]ED25519['\"]"),
    _r("ECDH", "kex", r"\.dh_compute_key\b", r"\bRbNaCl::(?:PrivateKey|PublicKey|Box|SimpleBox)\b", r"generate_key\(\s*['\"]X(?:25519|448)", r"\bX25519::Scalar\b"),
    _r("DH", "kex", r"\bPKey::DH(?:\.new|\()"),
    _r("DSA", "signature", r"\bPKey::DSA(?:\.(?:new|generate)|\()"),
    _r("SHA1", "hash", r"\bDigest::SHA1\b", r"\bDigest(?:\.new)?\(\s*['\"]sha-?1['\"]", r"(?:hex|b64)?digest\(\s*['\"]sha1['\"]", flags=re.I),
    _r("MD5", "hash", r"\bDigest::MD5\b", r"\bDigest(?:\.new)?\(\s*['\"]md5['\"]", r"(?:hex|b64)?digest\(\s*['\"]md5['\"]", flags=re.I),
    _r("TLS-LEGACY", "protocol", r"\bSSL::(?:TLS1(?:_1)?|SSL3)_VERSION\b", r"(?::|['\"])(?:TLSv1(?:_1)?|SSLv[23])\b(?!_[23])"),
]

PHP = [
    _r("RSA", "signature", r"\bopenssl_(?:public|private)_(?:en|de)crypt\(", r"\bopenssl_seal\(", r"\bOPENSSL_KEYTYPE_RSA\b", r"\bRSA::(?:createKey|load\w*)\(",
       r"\bnew\s+(?:\\?\w+\\)*RSA\(", r"\bOPENSSL_PKCS1_\w*PADDING\b", r"::(?:SIGNATURE_(?:PSS|PKCS1)|ENCRYPTION_(?:OAEP|PKCS1))\b"),
    _r("ECDSA", "signature", r"\bOPENSSL_KEYTYPE_EC\b", r"\bEC::createKey\(\s*['\"](?!Ed|Curve)", r"['\"]curve_name['\"]\s*=>"),
    _r("EDDSA", "signature", r"\bsodium_crypto_sign\w*\(", r"\bEC::createKey\(\s*['\"]Ed", r"['\"]EdDSA['\"]"),
    _r("ECDH", "kex", r"\bsodium_crypto_(?:box|kx|scalarmult)\w*\(", r"\bopenssl_pkey_derive\(", r"\bDH::computeSecret\("),
    _r("DH", "kex", r"\bOPENSSL_KEYTYPE_DH\b", r"\bopenssl_dh_compute_key\("),
    _r("DSA", "signature", r"\bOPENSSL_KEYTYPE_DSA\b", r"\bDSA::createKey\("),
    _r("SHA1", "hash", r"(?<![\w>:$])sha1(?:_file)?\(", r"\bhash(?:_hmac|_init|_file)?\(\s*['\"]sha1['\"]", r"\bOPENSSL_ALGO_SHA1\b"),
    _r("MD5", "hash", r"(?<![\w>:$])md5(?:_file)?\(", r"\bhash(?:_hmac|_init|_file)?\(\s*['\"]md5['\"]", r"\bOPENSSL_ALGO_MD5\b"),
    _r("TLS-LEGACY", "protocol", r"\bSTREAM_CRYPTO_(?:METHOD|PROTO)_(?:TLSv1_[01]|SSLv[23])\w*", r"\bCURL_SSLVERSION_(?:TLSv1(?:_[01])?|SSLv[23])\b"),
]

SWIFT = [
    _r("RSA", "signature", r"(?:[=\[(:,]|\breturn)\s*\.rsaP(?:kcs1|ss)\w*"), _r("ECDSA", "signature", r"(?:[=\[(:,]|\breturn)\s*\.ecdsaP\d+\w*"),
    _r("EDDSA", "signature", r"(?:[=\[(:,]|\breturn)\s*\.ed25519\b"), _r("SHA1", "hash", r"(?:[=\[(:,]|\breturn)\s*\.sha1\b"), _r("MD5", "hash", r"(?:[=\[(:,]|\breturn)\s*\.md5\b"),
    _r("RSA", "signature", r"\bkSecAttrKeyTypeRSA\b", r"\.rsa(?:Signature|Encryption)\w*", r"\b_?RSA\.(?:Signing|Encryption)\.\w+(?:\.init)?\(", r"\bkSecPaddingPKCS1\w*"),
    _r("ECDSA", "signature", r"\bP(?:256|384|521)\.Signing\.\w+\s*\(", r"\bkSecAttrKeyTypeEC\w*", r"\.ecdsaSignature\w*"),
    _r("EDDSA", "signature", r"\bCurve25519\.Signing\.\w+\s*\("),
    _r("ECDH", "kex", r"\b(?:P(?:256|384|521)|Curve25519)\.KeyAgreement\.\w+\s*\(", r"\.sharedSecretFromKeyAgreement\(", r"\.ecdhKeyExchange\w*"),
    _r("SHA1", "hash", r"\bInsecure\.SHA1\b", r"\bCC_SHA1\("),
    _r("MD5", "hash", r"\bInsecure\.MD5\b", r"\bCC_MD5\("),
    _r("TLS-LEGACY", "protocol", r"\.(?:TLSv1[01]|tlsv1[01]?|tlsProtocol1[01]?|sslProtocol3)\b", r"\bk(?:TLSProtocol1|TLSProtocol11|SSLProtocol3)\b"),
]

# What is left of `case "1.2.840.10045.2.1" => "ec"` once the pattern is dropped.
_RESULT = r"^\s*\"(?i:"
JVM = [
    _r("RSA", "signature", _RESULT + r"rsa)\"\s*$"), _r("ECDSA", "signature", _RESULT + r"ec|secp\d+[rk]1|prime256v1)\"\s*$", r"\bECPrivateKeySpec\("),
    _r("EDDSA", "signature", _RESULT + r"ed25519|ed448|eddsa)\"\s*$"), _r("ECDH", "kex", _RESULT + r"x25519|x448)\"\s*$"),
    _r("MD5", "hash", r"getInstance\(\s*\"(?i:md5)\""), _r("SHA1", "hash", r"getInstance\(\s*\"(?i:sha-?1)\""),
    _r("RSA", "signature", r"\bRSAKeyGenParameterSpec\(", r"getInstance\(\s*(?:\w+\.)*(?i:rsa)\w*(?:\.\w+\(\))?\s*[,)]", r"\bnew\s+RSA(?:Engine|DigestSigner|Key\.Builder)\(", r"\bRSAKeyPairGenerator\(", r"\bnew\s+RSA\w+Spec\(", r"\bgetKey(?:PairGenerator|Factory)\([\w.]*RSA\w*\)", r"\bSSH_RSA\b(?!\s*[.=])", r"\bRSA_SHA\d+_\w+", r"\bJWSAlgorithm\.[RP]S\d+", r"\bJWEAlgorithm\.RSA\w+", r"\bJwtAlgorithm\.[RP]S\d+",
       r"\bAlgorithm\.RSA\d+\("),
    _r("ECDSA", "signature", r"\bJWSAlgorithm\.ES\d+", r"\bJwtAlgorithm\.ES\d+", r"\bAlgorithm\.ECDSA\d+\(", r"getInstance\(\s*\"ECDSA\"", r"(?:[(,]|\breturn)\s*\"EC\"\s*[,);]"),
    _r("EDDSA", "signature", r"getInstance\(\s*\"(?:EdDSA|Ed25519|Ed448)\"", r"\bJWSAlgorithm\.EdDSA\b", r"\bEd25519Signer\("),
    _r("ECDH", "kex", r"getInstance\(\s*\"X448\"", r"\bJWEAlgorithm\.ECDH\w+", r"[(,]\s*\"XDH\"\s*[,)]"),
    _r("DSA", "signature", r"getInstance\(\s*\"(?:DSA|\w+withDSA)\"", r"[(,]\s*\"DSA\"\s*[,)]"),
    _r("TLS-LEGACY", "protocol", r"getInstance\(\s*\"(?:TLSv1(?:\.1)?|SSLv?[23]?)\""),
]

JAVASCRIPT = [
    _r("RSA", "signature", r"['\"]RSASSA-PKCS1-v1_5['\"]", r"['\"]RSA-PSS['\"]", r"\bprivateDecrypt\(", r"\bcreate(?:Sign|Verify)\(\s*['\"`]RSA", r"\bconstants\.RSA_(?!PSS_SALT)\w+", r"\bforge\.(?:pki\.)?rsa\.\w+"),
    _r("ECDSA", "signature", r"['\"]ECDSA['\"]"),
    _r("EDDSA", "signature", r"generateKeyPair(?:Sync)?\(\s*['\"]ed(?:25519|448)", r"['\"](?:EdDSA|Ed25519)['\"]", r"\bnacl\.sign\b"),
    _r("ECDH", "kex", r"['\"]ECDH['\"]", r"generateKeyPair(?:Sync)?\(\s*['\"]x(?:25519|448)", r"['\"]X25519['\"]", r"\bnacl\.box\b"),
    _r("TLS-LEGACY", "protocol", r"minVersion\s*:\s*['\"]TLSv1(?:\.1)?['\"]", r"secureProtocol\s*:\s*['\"]TLSv1(?:_1)?_method['\"]"),
]

# Every language. Method calls on a variable named after the algorithm, and algorithm names as whole strings.
_CRYPTO = r"(?i:openssl|crypto|keypair|key_pair|keyfactory|signature|\bjwt|\bpkey|\bssh)"
_VERB = r"\w*(?:\(\))?(?:\.|->|::)_?(?:signature|sign|verify|encrypt|decrypt|derive)\w*\("
_KEYED = r"(?i:\b(?:key_?|sig\w*_?)?(?:type|alg|algo|algorithm)\b[^'\"\n]{0,12}(?:['\"]|\s:)"
_DIGEST = r"(?i:digest|hash|checksum|hmac|crypto|\bssh|signature)"
_HASHED = r"(?i:\b\w*(?:hash|digest|alg|hmac|checksum)\w*['\"]?\s*(?:[:=(]|=>)\s*['\"]"
# A constant named after the algorithm and handed over: signature_method=SIGNATURE_RSA. Sizes and header names are not uses.
_ARGUMENT = r"[=(,]\s*(?:\w+\.)*(?![A-Z\d_]*(?:SIZE|LEN|CONTENT|HEADER))[A-Z][A-Z\d_]*"
COMMON = [
    _r("RSA", "signature", _ARGUMENT + r"_RSA\s*[,);]"), _r("ECDSA", "signature", _ARGUMENT + r"_ECDSA\s*[,);]"),
    _r("3DES", "cipher", _ARGUMENT + r"_3DES\s*[,);]"), _r("RC4", "cipher", _ARGUMENT + r"_(?:RC4|ARCFOUR)\s*[,);]"),
    _r("RSA", "signature", r"(?i:\b\w*rsa)" + _VERB, r"['\"](?:RSA|RSA-PSS|RSASSA-PSS|[RP]S(?:256|384|512)|(?:SHA-?\d+|MD5)withRSA|ssh-rsa|rsa-sha2-\d+)['\"]",
       _KEYED + r"rsa\b)", r"(?i:\bsha_?\d+_?with_?rsa\w*)", needs=_CRYPTO),
    _r("ECDSA", "signature", r"(?i:\b\w*(?:ecdsa|p256|p384|p521))" + _VERB, r"['\"](?:ECDSA|ES(?:256K?|384|512)|SHA-?\d+withECDSA|ecdsa-sha2-\w+|ssh-ecdsa)['\"]",
       r"(?<![=!<>])=\s*['\"](?:EC|prime256v1|secp\d+[rk]1)['\"]", _KEYED + r"(?:ec|ecdsa)\b)", r"(?i:\b(?:sha_?\d+_?with_?ecdsa|ecdsa_?with_?sha_?\d+)\b)", needs=_CRYPTO),
    _r("EDDSA", "signature", r"(?i:\b\w*ed(?:25519|dsa))" + _VERB, r"['\"](?:EdDSA|Ed25519|Ed448|ED25519|ssh-ed25519)['\"]", _KEYED + r"ed25519\b)", needs=_CRYPTO),
    _r("ECDH", "kex", r"(?i:\b\w*(?:ecdh|x25519))" + _VERB, r"['\"](?:ECDH|X25519|X448|ecdh-sha2-\w+|curve25519-sha256(?:@libssh\.org)?)['\"]", needs=_CRYPTO),
    _r("DH", "kex", r"['\"]diffie-hellman-group[\w-]+['\"]"),
    _r("RSA", "signature", r"\b[A-Z]\w*(?:\.|::)[RP]S(?:256|384|512)\b", r"\bTLS_RSA_WITH_\w+(?!\w|\s*=[^=>])"),
    _r("ECDSA", "signature", r"\b[A-Z]\w*(?:\.|::)ES(?:256K?|384|512)\b"), _r("EDDSA", "signature", r"\b[A-Z]\w*(?:\.|::)EdDSA\b", r"\b\w*Algorithm(?:\.|::)Ed25519\b"),
    _r("ECDH", "kex", r"\bTLS_ECDHE_\w+(?!\w|\s*=[^=>])"), _r("DH", "kex", r"\bTLS_DHE_\w+_WITH_\w+(?!\w|\s*=[^=>])"),
    _r("SHA1", "hash", r"\b[A-Z]\w*(?:(?:\.|::)(?:SHA_?1|Sha1)|::sha1)\b(?!::|\()", _ARGUMENT + r"_SHA1\s*[,);]", r"<(?:\w+::)*(?:SHA1|Sha1)>\s*\(", _HASHED + r"sha-?1['\"])", needs=_DIGEST),
    _r("MD5", "hash", r"\b[A-Z]\w*(?:(?:\.|::)(?:MD5|Md5)|::md5)\b(?!::|\()", _ARGUMENT + r"_MD5\s*[,);]", r"<(?:\w+::)*(?:MD5|Md5)>\s*\(", _HASHED + r"md5['\"])", needs=_DIGEST),
    _r("SHA1", "hash", r"['\"](?:SHA-?1|hmac-sha1[\w@.-]*)['\"]", r"(?i:\bsha_?1_?with_?\w+)", needs=_DIGEST),
    _r("MD5", "hash", r"['\"](?:MD5|hmac-md5[\w@.-]*)['\"]", needs=_DIGEST),
    _r("TLS-LEGACY", "protocol", r"(?i:['\"](?:TLSv1(?:[._][01])?|TLS1[._][01]|SSLv[23])['\"])"),
]

GO = [
    _r("RSA", "signature", r"\bParseRSA(?:Private|Public)KeyFromPEM\w*\(", r"\.AlgRSA\b"), _r("ECDSA", "signature", r"\bParseEC(?:Private|Public)KeyFromPEM\(", r"\.AlgEC(?:DSA|C)\b"),
    _r("EDDSA", "signature", r"\bParseEd(?:Private|Public)KeyFromPEM\(", r"\.AlgEd25519\b"),
    _r("RSA", "signature", r"\brsa\.(?:Verify|Encrypt|Decrypt|Sign)\w+\(", r"\bx509\.(?:Parse|Marshal)PKCS1\w+\(", r"\btls\.TLS_RSA_\w+", r"\bKeyAlgoRSA\w*",
       r"\b(?:jose|jwa|jwt)\.[RP]S\d{3}\b"),
    _r("ECDSA", "signature", r"\becdsa\.Verify\w*\(", r"\belliptic\.P\d+\(", r"\bx509\.(?:ECDSAWith\w+|(?:Parse|Marshal)ECPrivateKey)", r"\bKeyAlgoECDSA\w*",
       r"\b(?:jose|jwa|jwt)\.ES\d{3}\b"),
    _r("EDDSA", "signature", r"\bed25519\.(?:Verify|NewKeyFromSeed)\w*\(", r"\bKeyAlgoED25519\b", r"\b(?:jose|jwa)\.EdDSA\b"),
    _r("ECDH", "kex", r"\btls\.TLS_ECDHE_\w+", r"\bcurve25519\.(?:X25519|ScalarMult|ScalarBaseMult)\(", r"\bbox\.(?:Seal|Open|GenerateKey|Precompute)\w*\("),
    _r("DSA", "signature", r"\bdsa\.(?:GenerateKey|Sign|Verify)\("),
    _r("SHA1", "hash", r"\bcrypto\.SHA1\b"), _r("MD5", "hash", r"\bcrypto\.MD5\b"), _r("RC4", "cipher", r"\brc4\.NewCipher\("),
    _r("3DES", "cipher", r"\bdes\.NewTripleDESCipher\("), _r("TLS-LEGACY", "protocol", r"\btls\.VersionSSL30\b"),
]

PYTHON = [
    _r("TLS-LEGACY", "protocol", r"\bSSL\.(?:TLS1(?:_1)?|SSL[23])_VERSION\b"), _r("ECDH", "kex", r"\.set_tmp_ecdh\("), _r("DH", "kex", r"(?:\.|_)set_tmp_dh\("),
    _r("RSA", "signature", r"\bPKCS1v15\(", r"\bPKCS1_(?:OAEP|v1_5|PSS)\.new", r"\bpkcs1_15\.new", r"\bpss\.new\(", r"\bRSA\.(?:import_key|importKey|construct)\("),
    _r("ECDSA", "signature", r"(?<!\.)\bECDSA\(", r"\bec\.SECP\d+\w+\(", r"\bECC\.(?:generate|import_key)\(", r"\bDSS\.new\(", r"\bECDSAKey\b",
       r"\becdsa\.(?:SigningKey|VerifyingKey)\."),
    _r("EDDSA", "signature", r"\bEd25519Key\b", r"\bEd25519PublicKey\.\w+\(", r"\bnacl\.signing\.\w+\(", r"\beddsa\.new\("),
    _r("EDDSA", "signature", r"\b(?:SigningKey|VerifyKey)(?:\.generate)?\(", needs=r"\bnacl\b"),
    _r("ECDH", "kex", r"\bX25519PublicKey\.\w+\(", r"\bnacl\.public\.\w+\(", r"(?<!\.)\bECDH\("),
    _r("SHA1", "hash", r"\bhashlib\.new\(\s*['\"]sha1", r"(?<!\.)\bSHA1\(", r"\bSHA1?\.new\("), _r("MD5", "hash", r"\bhashlib\.new\(\s*['\"]md5", r"\bMD5\.new\("),
    _r("3DES", "cipher", r"\bDES3\.new\(|\bTripleDES\("), _r("RC4", "cipher", r"\bARC4(?:\.new)?\("),
]

BY_SUFFIX = {
    ".go": GO, ".py": PYTHON,
    **dict.fromkeys((".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".m", ".mm"), C), ".cs": CSHARP, ".rs": RUST, ".rb": RUBY,
    ".php": PHP, ".swift": SWIFT + C, **dict.fromkeys((".java", ".kt", ".kts", ".scala"), JVM),
    **dict.fromkeys((".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"), JAVASCRIPT),
}

# Calls whose string argument is an algorithm list, read with the same vocabulary as config values.
LIST_CALLS = [
    ("cipher", re.compile(r"[\"'](AES(?:128|256)-(?:GCM-)?SHA\d*:?|DES-CBC3-SHA:?|EDH-[\w-]+:?)[\"']")),
    ("cipher", re.compile(r"[\"']((?:[!+-]?[A-Za-z0-9]+[+:-])*(?:EC)?DHE?[+:-][\w+:!-]+|RSA\+[\w+:!-]+)[\"']")),
    ("kex", re.compile(r"(?:set1?_(?:groups|curves)(?:_list)?|set_(?:groups|curves)_list|ecdh_curves\s*=|CURLOPT_SSL_EC_CURVES\s*,|ecdhCurve\s*:)"
                       r"[^\"']*[\"']([^\"']+)[\"']")),
    ("cipher", re.compile(r"(?:set_cipher(?:_list|suites)|\bciphers\s*[=:]|CURLOPT_SSL_CIPHER_LIST\s*,|CURLOPT_SSL_CIPHER_LIST\s*=>|['\"]ciphers['\"]\s*=>)"
                          r"[^\"']*[\"']([^\"']+)[\"']")),
]


PROSE = re.compile(r"\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'")
COMPARED = re.compile(r"(?:===?|!==?)\s*\(?\s*(?:\"[^\"]*\"|'[^']*'|[\w:.$]+(?![\w:.$(]))")


_ARGS = r"\((?:[^()]|\([^()]*\))*\)"
_COMPARE = r"\.(?:equals\w*|\w*Equals|equal\?|eql\?|contentEquals|startsWith|StartsWith|endsWith|EndsWith|contains|Contains|includes|has)"
COMPARES = re.compile(rf"(?:\"[^\"]*\"|[\w.]+(?=\.))?{_COMPARE}{_ARGS}")
# What is named in an error or a log line is not used there.
MESSAGE = re.compile(r"(?i)(?:\b|_)(?:err(?:or|msg)?\w*|fail\w*|warn\w*|log(?:ger)?|throw|raise|panic|printf?|println|debug|abort)\b[\w.:!]*[ (]|\b(?:failed|error|err)\w*\(")
COMPARE_HINT = re.compile(r"qual|eql|With\(|ontains|ncludes|has\(")
CASE = re.compile(r"^\s*case\b[^:]*:")
SENTENCE = re.compile(r"[\w).:,] \w")
ARM = re.compile(r"^[^(){}=]*?(?:->|=>)")


def code_only(line: str, suffix: str = "") -> str:
    """Drop what names an algorithm without using it: messages, comparisons and the patterns of a switch."""
    if not line or line.isspace():
        return line
    quoted = '"' in line or "'" in line
    if quoted:
        line = PROSE.sub(lambda m: '""' if SENTENCE.search(m[0]) else m[0], line)
    if "case" in line:
        line = CASE.sub("", line)
    if suffix in {".rs", ".kt", ".scala"} and ("->" in line or "=>" in line):
        line = ARM.sub("", line)
    if "(" in line and COMPARE_HINT.search(line):
        line = COMPARES.sub("", line)
    if quoted and (message := MESSAGE.search(line)):
        line = line[:message.end()] + PROSE.sub('""', line[message.end():])
    return COMPARED.sub("==", line) if "==" in line or "!=" in line else line


# key.sign(...) names no algorithm. If the file mentions only one signature family, it is that one.
GENERIC = re.compile(r"(?i)(?:\b|@|\$|_)\w*(?:key|signer|verifier|crypto|signature|builder)\w*(?:\.|->)(?:sign|verify|try_?sign|create_?signature|verify_?signature)\w*\(")
SIGNERS = {"RSA": re.compile(r"(?i)rsa(?!ge|l\b)"), "ECDSA": re.compile(r"(?i)ecdsa|\bEC\b"), "EDDSA": re.compile(r"(?i)ed25519|eddsa"),
           "ML-DSA": re.compile(r"(?i)ml_?-?dsa")}


def sole_signer(text: str) -> str | None:
    present = [family for family, pattern in SIGNERS.items() if pattern.search(text)]
    return present[0] if len(present) == 1 else None


class Matcher:
    """The language rules for one file. `text` is its comment-free source."""

    def __init__(self, suffix: str, text: str, lines: Lines):
        rules = [rule for rule in [*BY_SUFFIX.get(suffix, ()), *COMMON] if rule[3] is None or rule[3].search(text)]
        self.rules = lines.candidates(rules, lambda rule: rule[2])
        self.lists = lines.candidates(LIST_CALLS, lambda call: call[1])
        self.generic = lines.candidates([GENERIC])
        self.signer = sole_signer(text) if self.generic else None

    def match(self, index: int, line: str) -> list[tuple[str, str, str]]:
        """(family, primitive, matched text) for the line at `index`."""
        hits = [(family, primitive, found[0].strip()) for family, primitive, pattern, _ in self.rules.get(index, ())
                if (found := pattern.search(line))]
        if not hits and self.signer and index in self.generic and (generic := GENERIC.search(line)):
            hits.append((self.signer, "signature", generic[0]))
        return hits

    def list_values(self, index: int, line: str) -> list[tuple[str, str]]:
        """(kind, value) for algorithm lists passed to known calls."""
        return [(kind, value) for kind, call in self.lists.get(index, ()) for value in call.findall(line)]

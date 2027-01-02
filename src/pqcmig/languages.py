"""Per-language crypto API patterns, applied on top of the shared source rules in discover.py.

A rule marks a line that selects, creates or uses an algorithm. Imports and bare type names are
not matched: they would count one use several times. An optional fourth item is a pattern the
file must also contain, for names such as Rust's `SigningKey` that several libraries share.
"""
from __future__ import annotations

import functools
import re

from . import names

IMPORT = re.compile(r"^\s*(?:import|from|use|using|require|require_once|package|namespace|#\s*(?:include|import))\b")


def _r(family, primitive, *patterns, needs=None, flags=0):
    return family, primitive, re.compile("|".join(patterns), flags), re.compile(needs) if needs else None


C = [
    _r("RSA", "signature", r"\bEVP_PKEY_RSA(?:_PSS|2)?\b", r"\bEVP_RSA_gen\(", r"\bEVP_PKEY_CTX_set_rsa_\w+\(",
       r"(?:\b|SSL_)RSA_(?:new|set0_key|generate_key(?:_ex)?|sign|verify|(?:public|private)_(?:en|de)crypt)\w*\(",
       r"\bRSA_(?:PKCS1|NO|X931)_\w*PADDING\b", r"(?:\b|_)use_RSAPrivateKey\w*\(", r"(?:new_from_name|Q_keygen|fetch)\([^;]*\"RSA", r"\bBCRYPT_RSA\w*ALG\w*",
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
       r"\bCKM_ECDH\w*", r"(?:new_from_name|Q_keygen)\([^;]*\"X(?:25519|448)", r"\bECDH<", r"\bsecp256k1_(?:ecdh|ellswift_(?:create|xdh))\(", r"\bcurve25519_donna\(",
       r"(?:\b|_)set1_(?:groups|curves)(?:_list)?\([^\"(]*\)"),   # the list is a variable: assume it holds a classical curve
    _r("DH", "kex", r"\bBN_mod_exp\w*\(", r"_BN_mod_exp\w*\(", needs=r"(?i)diffie-hellman|\bdh_?\d+"),   # textbook DH
    _r("DH", "kex", r"\bDH_(?:new|generate_\w+|compute_key\w*|get_\d+_\d+|check)\(", r"\bEVP_PKEY_DHX?\b",
       r"(?:\b|_)(?:set|use)_(?:tmp_dh|dh_auto|tmp_dh_callback|tmp_dh_from_\w+)\(", r"\bPEM_read_\w*DHparams\(", r"\bmbedtls_dhm_\w+\(", r"\bCKM_DH_\w+"),
    _r("DSA", "signature", r"\bDSA_(?:new|generate_\w+|(?:do_)?(?:sign|verify))\w*\(", r"\bEVP_PKEY_DSA\b"),
    _r("SHA1", "hash", r"\bEVP_sha1\b", r"(?:\b|SSL_)SHA1\s*\(", r"\b\w*SHA1_?(?:Init|Update|Final|Transform|Starts|Finish)\w*\s*\(", r"\bCC_SHA1\(", r"\bmbedtls_sha1\w*\(",
       r"(?:digestbyname|MD_fetch)\([^;]*\"sha-?1\"", r"\bMBEDTLS_MD_SHA1\b", r"\bBCRYPT_SHA1_ALG\w*", r"\bCALG_SHA1?\b", r"\bNID_sha1\b",
       flags=re.I),
    _r("MD5", "hash", r"\bEVP_md5\b", r"\bMD5\s*\(", r"\b\w*MD5_?(?:Init|Update|Final|Transform|Starts|Finish)\w*\s*\(", r"\bCC_MD5\(", r"\bmbedtls_md5\w*\(",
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
       r"(?i:\b\w*rsa\w*)\.(?:Sign|Verify|Encrypt|Decrypt)\w*\(", r"\"[\w/-]*withRSA\w*\"", r"\(RSA(?:CryptoServiceProvider|Cng)?\)\s*\w", r"\bJwsAlgorithm\.[RP]S\d+"),
    _r("ECDSA", "signature", r"\bECDsa(?:Cng|OpenSsl)?\.Create\(", r"\bnew\s+ECDsa(?:Cng|OpenSsl|Signer)\(", r"\bSecurityAlgorithms\.Ecdsa\w+",
       r"\.GetECDsa(?:Private|Public)Key\(", r"(?i:\b\w*ecdsa\w*)\.(?:Sign|Verify)\w*\(", r"\"[\w-]*withECDSA\"", r"\bCngAlgorithm\.ECDsa\w*"),
    _r("ECDH", "kex", r"\bECDiffieHellman(?:Cng|OpenSsl)?\.Create\(", r"\bnew\s+(?:ECDiffieHellman\w+|ECDH\w*Agreement|X25519Agreement)\(",
       r"\.(?:DeriveKey(?:Material|FromHash|FromHmac|Tls)|DeriveRawSecretAgreement)\(", r"\bCngAlgorithm\.ECDiffieHellman\w*",
       r"\.GetECDiffieHellman(?:Private|Public)Key\("),
    _r("EDDSA", "signature", r"\bnew\s+Ed(?:25519|448)\w*\(", r"\bSignatureAlgorithm\.Ed25519"),
    _r("DSA", "signature", r"(?<!EC)\bDSA(?:CryptoServiceProvider|Cng|OpenSsl)?\.Create\(", r"\bnew\s+DSA(?:CryptoServiceProvider|Cng|OpenSsl)\("),
    _r("SHA1", "hash", r"\bSHA1(?:Managed|Cng|CryptoServiceProvider)?\.(?:Create|HashData)\w*\(", r"\bnew\s+(?:HMAC)?SHA1\w*\(",
       r"\bHMACSHA1\.\w+\(", r"\bHashAlgorithmName\.SHA1\b", r"\bnew\s+Sha1Digest\(", r"\bSecurityAlgorithms\.\w*Sha1\b"),
    _r("MD5", "hash", r"\bMD5(?:Cng|CryptoServiceProvider)?\.(?:Create|HashData)\w*\(", r"\bnew\s+(?:HMAC)?MD5\w*\(", r"\bHashAlgorithmName\.MD5\b"),
    _r("3DES", "cipher", r"\bTripleDES\w*\.Create\(", r"\bnew\s+TripleDES\w+\("),
    _r("TLS-LEGACY", "protocol", r"\b(?:SslProtocols|SecurityProtocolType)\.(?:Tls|Tls11|Ssl[23]|Default)\b"),
]

RUST = [
    _r("RSA", "signature", r"\bRsaPrivateKey::(?:new|from)\w*", r"\bRsa::(?:generate|private_key|public_key|from)\w*", r"\bRSA_P(?:KCS1|SS)_\w+",
       r"\bOaep::new\w*", r"\bPkcs1v15(?:Sign|Encrypt)\b(?!\s*[,;}])", r"\bRsaKeyPair::(?:from|generate|new)\w*", r"\bAlgorithm::[RP]S\d+", r"\bPKey::from_rsa\(",
       r"\bPadding::PKCS1\w*", r"\bSignatureScheme::RSA_\w+", r"\bPKCS_RSA_\w+", r"\bSigAlg::Rsa\w*"),
    _r("ECDSA", "signature", r"\bECDSA_P\d+_\w+", r"\bEcdsaKeyPair::(?:from|generate|new)\w*", r"\bEcKey::(?:generate|from|private)\w*", r"\bEcdsaSig::\w+\(",
       r"\bAlgorithm::ES\d+", r"\bPKCS_ECDSA_\w+", r"\bSignatureScheme::ECDSA_\w+", r"\bPKey::from_ec_key\(", r"(?<!use )\b(?:p256|p384|p521|k256)::(?:\w+::)*[A-Z]\w+"),
    _r("ECDSA", "signature", r"\bSigningKey::\w+\(", r"\bVerifyingKey::from_\w+\(", r"\bSignature::from\w*\(",
       needs=r"\b(?:p256|p384|p521|k256)::(?:\w+::)*(?:\{[^}]*)?ecdsa|\becdsa::(?:\{|SigningKey)"),
    _r("EDDSA", "signature", r"\bEd25519KeyPair::\w+\(", r"\bPKey::generate_ed(?:25519|448)\(", r"\bPKCS_ED25519\b", r"(?:\bsignature::|&)ED25519\b",
       r"\bAlgorithm::EdDSA\b", r"\bSignatureScheme::ED\d+"),
    _r("EDDSA", "signature", r"\b(?:SigningKey|Keypair)::\w+\(", r"\bVerifyingKey::from\w*\(", needs=r"\bed25519(?:_dalek)?\b"),
    _r("ECDH", "kex", r"\bEphemeralSecret::\w+\(", r"\b(?:StaticSecret|ReusableSecret)::\w+\(", r"\bagreement::(?:X25519|ECDH_P\d+)\b",
       r"\bEphemeralPrivateKey::generate\(", r"\bPKey::generate_x(?:25519|448)\(", r"\bkx_group::(?:X25519|SECP\d+R1)\b(?!MLKEM)", r"\bx25519\(",
       r"\bdiffie_hellman\(", r"\bMontgomeryPoint::\w+\(", r"\.mul_(?:base_)?clamped\("),
    _r("DH", "kex", r"\bDh::(?:get|params|generate|from)\w*\(", r"\bset_tmp_dh\("),
    _r("SHA1", "hash", r"\bSha1::(?:new|digest|default)\w*", r"\bMessageDigest::sha1\(", r"\bSHA1_FOR_LEGACY\w*", r"\bsha1::\w+\("),
    _r("MD5", "hash", r"\bMd5::(?:new|digest|default)\w*", r"\bMessageDigest::md5\(", r"\bmd5::compute\("),
    _r("TLS-LEGACY", "protocol", r"\bSslVersion::(?:TLS1(?:_1)?|SSL3)\b", r"\bProtocol::(?:Tlsv1[01]|Sslv3)\b(?!\)?\s*=>)", r"\bVersion::TLS_1_[01]\b"),
]

RUBY = [
    _r("RSA", "signature", r"\bPKey::RSA(?:\.(?:new|generate)|\()", r"\.(?:public|private)_(?:en|de)crypt\b", r"generate_key\(\s*['\"]RSA",
       r"\bRSA_(?:PKCS1|NO)_\w*PADDING\b", r"\.sign_pss\b|\.verify_pss\b"),
    _r("ECDSA", "signature", r"\bPKey::EC\.(?:new|generate)", r"\.dsa_(?:sign|verify)_asn1\b", r"generate_key\(\s*['\"]EC['\"]", r"\bEC::(?:Group|Point)\.new"),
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
    _r("RSA", "signature", r"\bkSecAttrKeyTypeRSA\b", r"\.rsa(?:Signature|Encryption)\w*", r"\b_?RSA\.(?:Signing|Encryption)\.\w+(?:\.init)?\(", r"\bkSecPaddingPKCS1\w*"),
    _r("ECDSA", "signature", r"\bP(?:256|384|521)\.Signing\.\w+\s*\(", r"\bkSecAttrKeyTypeEC\w*", r"\.ecdsaSignature\w*"),
    _r("EDDSA", "signature", r"\bCurve25519\.Signing\.\w+\s*\(", r"(?:\breturn\s+|[\[(,=:]\s*)\.ed25519\b(?!\()"),
    _r("ECDH", "kex", r"\b(?:P(?:256|384|521)|Curve25519)\.KeyAgreement\.\w+\s*\(", r"\.sharedSecretFromKeyAgreement\(", r"\.ecdhKeyExchange\w*"),
    _r("SHA1", "hash", r"\bInsecure\.SHA1\b", r"\bCC_SHA1\b"),
    _r("MD5", "hash", r"\bInsecure\.MD5\b", r"\bCC_MD5\b"),
    _r("TLS-LEGACY", "protocol", r"\.(?:TLSv1[01]|tlsv1[01]?|tlsProtocol1[01]?|sslProtocol3)\b", r"\bkCFStreamSocketSecurityLevel(?:TLSv1|SSLv[23])\b", r"\bk(?:TLSProtocol1|TLSProtocol11|SSLProtocol3)\b"),
]

JVM = [
    _r("RSA", "signature", r"\bRSAKeyGenParameterSpec\(", r"getInstance\(\s*(?:\w+\.)*RSA\w*\s*[,)]", r"\bnew\s+RSA(?:Engine|DigestSigner|Key\.Builder)\(", r"\bRSAKeyPairGenerator\(", r"\bnew\s+RSA\w+Spec\(", r"\bgetKey(?:PairGenerator|Factory)\([\w.]*RSA\w*\)", r"\bSSH_RSA\b(?!\s*[.=])", r"\bRSA_SHA\d+_\w+", r"\bJWSAlgorithm\.[RP]S\d+", r"\bJWEAlgorithm\.RSA\w+", r"\bJwtAlgorithm\.[RP]S\d+",
       r"\bAlgorithm\.RSA\d+\("),
    _r("ECDSA", "signature", r"\bJWSAlgorithm\.ES\d+", r"\bJwtAlgorithm\.ES\d+", r"\bAlgorithm\.ECDSA\d+\(", r"getInstance\(\s*\"ECDSA\""),
    _r("EDDSA", "signature", r"getInstance\(\s*\"(?:EdDSA|Ed25519|Ed448)\"", r"\bJWSAlgorithm\.EdDSA\b", r"\bEd25519Signer\("),
    _r("ECDH", "kex", r"getInstance\(\s*\"X448\"", r"\bJWEAlgorithm\.ECDH\w+"),
    _r("ECDH", "kex", r"\bdoPhase\(", r"\bgenerateSecret\(\s*\)", needs=r"KeyAgreement[\s\S]*\"(?:ECDH|XDH|X25519)\""),
    _r("DH", "kex", r"\bdoPhase\(", r"\bgenerateSecret\(\s*\)", needs=r"KeyAgreement[\s\S]*\"(?:DH|DiffieHellman)\""),
    _r("SHA1", "hash", r"getInstance\(\s*\"(?i:sha-?1|sha)\""), _r("MD5", "hash", r"getInstance\(\s*\"(?i:md5)\""),
    _r("DSA", "signature", r"getInstance\(\s*\"(?:DSA|\w+withDSA)\""),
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
_ENUM = r"(?<!case )\b(?:\w*Alg\w*|SIG)(?:\.|::)(?:"   # SignatureAlgorithm.RSA, Jwts.SIG.RS256
_CHOSEN = r"(?:\b(?i:default|\w*(?:algo|hash|digest|checksum)\w*)['\"]?\s*(?:=|:|=>)\s*|\bchoices\s*=\s*\[[^\]]*)['\"](?i:"
COMMON = [
    _r("RSA", "signature", _ENUM + r"RSA|[RP]S(?:256|384|512))\b(?!\s*(?:=>|->|[.(]))", r"(?i:\b\w*rsa_?(?:public|private)_?key)(?:\.|->|::)(?:load|from|import|parse|read|new|decrypt|encrypt|verify|sign)\w*\("),
    _r("ECDSA", "signature", _ENUM + r"ECDSA|ES(?:256K?|384|512))\b(?!\s*(?:=>|->|[.(]))"),
    _r("SHA1", "hash", _ENUM + r"SHA_?1)\b(?!\s*(?:=>|->|[.(]))", _CHOSEN + r"sha-?1)['\"]"),
    _r("MD5", "hash", _ENUM + r"MD5)\b(?!\s*(?:=>|->|[.(]))", _CHOSEN + r"md5)['\"]"),
    _r("RSA", "signature", r"(?i:\b\w*rsa)" + _VERB, r"['\"](?:RSA|RSA-PSS|RSASSA-PSS|[RP]S(?:256|384|512)|(?:SHA-?\d+|MD5)withRSA|ssh-rsa|rsa-sha2-\d+)['\"]",
       _KEYED + r"rsa\b)", r"(?i:\bsha_?\d+_?with_?rsa\w*)", needs=_CRYPTO),
    _r("ECDSA", "signature", r"(?i:\b\w*(?:ecdsa|p256|p384|p521))" + _VERB, r"['\"](?:ECDSA|ES(?:256K?|384|512)|SHA-?\d+withECDSA|ecdsa-sha2-\w+)['\"]",
       r"(?:(?<![=!<>])=|\bor\b|\|\||\?\?)\s*['\"](?:EC|prime256v1|secp\d+[rk]1)['\"]", r"[(,]\s*['\"]EC['\"]\s*[,)]", r"->\s*['\"]EC['\"]", _KEYED + r"(?:ec|ecdsa)\b)", r"(?i:\b(?:sha_?\d+_?with_?ecdsa|ecdsa_?with_?sha_?\d+)\b)", needs=_CRYPTO),
    _r("EDDSA", "signature", r"(?i:\b\w*ed(?:25519|dsa))" + _VERB, r"['\"](?:EdDSA|Ed25519|Ed448|ED25519|ssh-ed25519)['\"]", _KEYED + r"ed25519\b)", needs=_CRYPTO),
    _r("ECDH", "kex", r"(?i:\b\w*(?:ecdh|x25519))" + _VERB, r"['\"](?:ECDH|X25519|X448|ecdh-sha2-\w+|curve25519-sha256(?:@libssh\.org)?)['\"]", needs=_CRYPTO),
    _r("ECDH", "kex", r"[(,]\s*['\"]XDH['\"]\s*[,)]", needs=_CRYPTO),
    _r("DSA", "signature", r"(?:[(,]|->)\s*['\"]DSA['\"]\s*(?:[,)]|$)", needs=_CRYPTO),
    _r("DH", "kex", r"['\"]diffie-hellman-group[\w-]+['\"]"),
    _r("SHA1", "hash", r"['\"](?:SHA-?1|hmac-sha1[\w@.-]*)['\"]", r"(?i:\bsha_?1_?with_?\w+)", needs=_CRYPTO),
    _r("MD5", "hash", r"['\"](?:MD5|hmac-md5[\w@.-]*)['\"]", needs=_CRYPTO + r"|(?i:digest)"),
    _r("TLS-LEGACY", "protocol", r"(?i:(?<!return )['\"](?:TLSv1(?:[._][01])?|TLS1[._][01]|SSLv[23])['\"])"),
]

GO = [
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
    _r("RSA", "signature", r"\bPKCS1v15\(", r"\bPKCS1_(?:OAEP|v1_5|PSS)\.new", r"\bpkcs1_15\.new", r"\bpss\.new\(", r"\bRSA\.(?:import_key|importKey|construct)\("),
    _r("ECDSA", "signature", r"(?<!\.)\bECDSA\(", r"\bec\.SECP\d+\w+\(", r"\bECC\.(?:generate|import_key)\(", r"\bDSS\.new\(", r"\bECDSAKey\b",
       r"\becdsa\.(?:SigningKey|VerifyingKey)\."),
    _r("EDDSA", "signature", r"\bEd25519Key\b", r"\bEd25519PublicKey\.\w+\(", r"\bnacl\.signing\.\w+\(", r"\beddsa\.new\("),
    _r("EDDSA", "signature", r"\b(?:SigningKey|VerifyKey)(?:\.generate)?\(", needs=r"\bnacl\b"),
    _r("ECDH", "kex", r"\bX25519PublicKey\.\w+\(", r"\bnacl\.public\.\w+\(", r"(?<!\.)\bECDH\("),
    _r("SHA1", "hash", r"\bhashlib\.new\(\s*['\"]sha1", r"(?<!\.)\bSHA1\(", r"\bSHA1?\.new\(", r"\w\.sha1\("), _r("MD5", "hash", r"\w\.md5\(", r"\bhashlib\.new\(\s*['\"]md5", r"\bMD5\.new\("),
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
    ("cipher", re.compile(r"[\"']((?:[!+-]?[A-Za-z0-9]+[+:-])*(?:EC)?DHE?[+:-][\w+:!-]+|RSA\+[\w+:!-]+)[\"']")),
    ("kex", re.compile(r"(?:set1?_(?:groups|curves)(?:_list)?|set_(?:groups|curves)_list|ecdh_curves\s*=|CURLOPT_SSL_EC_CURVES\s*,|ecdhCurve\s*:)"
                       r"[^\"']*[\"']([^\"']+)[\"']")),
    ("cipher", re.compile(r"(?:set_cipher(?:_list|suites)|\bciphers\s*[=:]|CURLOPT_SSL_CIPHER_LIST\s*,|CURLOPT_SSL_CIPHER_LIST\s*=>|['\"]ciphers['\"]\s*=>)"
                          r"[^\"']*[\"']([^\"']+)[\"']")),
]


PROSE = re.compile(r"\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'")
COMPARED = re.compile(r"(?:===?|!==?)\s*\(?\s*(?:\"[^\"]*\"|'[^']*'|[\w:.$]+(?![\w:.$(]))")


TYPE_TEST = re.compile(r"\bisinstance\([^()]*\)|\.(?:is_a|kind_of)\?\(?\s*[\w:]+\)?|\binstanceof\s+[\w.]+")
ERROR_TEXT = re.compile(r"""(\b\w*(?:Error|Exception)\b[\w:.]*\()\s*(?:"[^"]*"|'[^']*')""")
ARM = re.compile(r"""^(\s*)(.*?)\s*(?:=>|->)\s*["']([\w.-]+)["'],?\s*$""")   # RSA_KEY => 'RSA'


REGISTRY = re.compile(r"""^\s*\{\s*(?:0x[0-9a-fA-F]+|\d+)\s*,\s*"[^"]*"[^{}]*\}\s*,?\s*$""")   # { 0x0033, "TLS_DHE_...", "DHE-..." },
SELF_NAMED = re.compile(r"""(?i)^\s*case\s+(md5|sha_?1)\s*=\s*["'](?:md5|sha-?1)["']""")   # an enum member, not a choice
TEXT_ARM = re.compile(r"""^\s*(?:"[\w.-]+"\s*,?\s*)+->\s*(.*)$""")


def _names_itself(line: str) -> bool:
    """A table row that only turns an algorithm's constant or type into its name."""
    arm = ARM.match(line)
    return bool(arm) and "(" not in arm[2] and bool(names.families(arm[2]) & names.families(arm[3]))


def code_only(line: str) -> str:
    """Drop what names an algorithm without using it: messages (strings with spaces), comparisons and definitions."""
    if _names_itself(line) or re.match(r"""^\s*(?:["'][\w.-]+["']\s*,?\s*)+=>\s*\d+\s*,?\s*$""", line):   # 'ES256' => 64
        return ""
    if REGISTRY.match(line) or SELF_NAMED.match(line):
        return ""
    arm = TEXT_ARM.match(line)
    if arm and (names.COMPARES.search(arm[1]) or not names.families(arm[1])):   # "RSA" -> compare(...): the text is what is being tested
        line = arm[1]
    found = names.definition(line)
    if found:
        group = "word" if found["word"] else "typed"
        line = line[:found.start(group)] + line[found.end(group):]
    elif prototype := names.PROTOTYPE.match(line):
        line = line[:prototype.start("typed")] + line[prototype.end("typed"):]
    line = TYPE_TEST.sub("", line)
    line = re.sub(r"""\bkty(["']?\s*(?::|=>)\s*)["']\w+["']""", r"kty\1", line)   # a JWK field that describes an existing key
    line = ERROR_TEXT.sub(r'\1""', line)
    line = PROSE.sub(lambda m: m[0] if not re.search(r"[\w).:,] \w", m[0]) else '""', line)
    line = re.sub(r"^\s*case\b(?:.*?=>|[^:]*:)", "", line)
    return COMPARED.sub("==", line)


# key.sign(...) names no algorithm. If the file mentions only one signature family, it is that one.
GENERIC = re.compile(r"(?i)(?:\b|@|\$|_)\w*(?:key|signer|verifier|crypto)\w*(?:\.|->)(?:sign(?!ed)|verify(?!\w*(?:checksum|digest|hash|host|password|cert))|try_?sign|create_?signature)\w*\(")
SIGNERS = {"RSA": re.compile(r"(?i)rsa(?!ge|l\b)|pkcs1_?v1_?5"), "ECDSA": re.compile(r"(?i)ecdsa|\bEC\b"), "EDDSA": re.compile(r"(?i)ed25519|eddsa"),
           "ML-DSA": re.compile(r"(?i)ml_?-?dsa")}


@functools.lru_cache(maxsize=8)   # asked once per line of the same file
def sole_signer(text: str) -> str | None:
    present = [family for family, pattern in SIGNERS.items() if pattern.search(text)]
    return present[0] if len(present) == 1 else None


def match(line: str, suffix: str, text: str, context: names.Names, number: int) -> list[tuple[str, str, str]]:
    """(family, primitive, matched text) for one comment-free source line."""
    hits = [(family, primitive, found[0].strip()) for family, primitive, pattern, needs in [*BY_SUFFIX.get(suffix, ()), *COMMON]
            if (found := pattern.search(line)) and (needs is None or needs.search(text))]
    seen = {family for family, *_ in hits}
    for family, found in context.constant_uses(number, line) + names.oid_families(re.sub(r"^[^=\"']*\bOID_\w+\s*=", "", line)):
        if family not in seen and number not in context.vocabulary:
            hits.append((family, names.PRIMITIVE.get(family, "signature"), found))
    if not hits:
        sole, generic = sole_signer(text), GENERIC.search(line)
        if generic and sole:
            hits.append((sole, "signature", generic[0]))
        elif operation := names.operation(context, number, line, sole):
            hits.append((operation[0], names.PRIMITIVE.get(operation[0], "signature"), operation[1]))
    return hits

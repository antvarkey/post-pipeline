import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

WRAPPING = "RSA-OAEP-256"


def wrap(public_key, dek):
    return public_key.encrypt(dek, padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None))


def seal(dek, nonce, body):
    return AESGCM(dek).encrypt(nonce, body, None)


def etag(body):
    return hashlib.md5(body).hexdigest()


def legacy_index(body):
    return hashlib.sha1(body).hexdigest()

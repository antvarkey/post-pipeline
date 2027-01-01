"""Token checks. The docstring mentions RS256 and hashlib.sha1 on purpose."""
import hashlib
import os

import jwt

RSA_DOCS_URL = "https://docs.example.test/rsa#keys"
TOKEN_ALGORITHM = os.environ.get("TOKEN_ALGORITHM", "RS256")


def verify(token, key):
    return jwt.decode(token, key, algorithms=["RS256"])


def cache_key(prompt):
    return hashlib.sha1(prompt.encode()).hexdigest()


def digest(blob):
    return hashlib.sha256(blob).hexdigest()

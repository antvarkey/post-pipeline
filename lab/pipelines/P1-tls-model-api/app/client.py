import ssl


def context():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_1  # legacy batch clients
    ctx.set_ecdh_curve("prime256v1")
    ctx.set_ciphers("ECDHE+AESGCM")
    return ctx

import paramiko


def rotate(path):
    key = paramiko.RSAKey.generate(3072)
    key.write_private_key_file(path)

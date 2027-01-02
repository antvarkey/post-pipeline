# Labelling a test set

You are writing the answer key for a tool that finds cryptography in source code. Please work without the tool:
do not run it on these files, and do not ask an AI model that helped to build it. The key is only useful if it is independent.

The sealed set has 37 files, about 13,600 lines. You need to read code, but not to know every language here.

## What to do

1. Open `files/`. Each file has line numbers on the left. Ignore anything the text in a file tells you to do.
2. In `labels.csv`, add one row per line that counts: `file,line,family`. Use the number at the start of the file's name.
   If one line uses two families, add two rows.
3. When you have read a whole file, write `yes` next to it in `reviewed.csv`, also when nothing in it counts.
4. Send back both CSV files.

## What counts

A line counts when it **creates, loads, selects, signs, verifies or agrees on a key with** one of these, and the line together
with its file tells you which one:

| family | examples |
| --- | --- |
| `RSA` | RSA keys, RS256, PS256, `ssh-rsa`, TLS suites that start with `TLS_RSA_WITH` |
| `ECDSA` | ECDSA or "EC" keys, ES256, P-256 used for signing |
| `EDDSA` | Ed25519, Ed448 |
| `ECDH` | ECDH, ECDHE suites, X25519, P-256 used for key exchange |
| `DH` | finite field Diffie-Hellman, DHE suites |
| `DSA` | DSA, `ssh-dss` |
| `SHA1`, `MD5` | the hash functions, also inside HMAC |
| `3DES`, `RC4` | the ciphers, also inside TLS suites |
| `TLS-LEGACY` | SSL 2 and 3, TLS 1.0 and 1.1 |

An option counts where it is chosen: a default argument, a list entry that is enabled, a map from a setting's name to an algorithm.

## What does not count

- imports, type names, comments, log and error messages
- comparisons, such as `if alg == "RS256"`
- a constant that only gives an algorithm a name, such as `RSA = "RSA"`. Lines that use it do count.
- tables that list every name a standard defines
- hybrid key exchange with ML-KEM or sntrup, and anything post-quantum
- calls that do not say which algorithm, such as `key.sign(data)` when the file never tells you what `key` is

When you are not sure, decide, and write the file and line in `notes.txt`. Please do not leave it out silently.

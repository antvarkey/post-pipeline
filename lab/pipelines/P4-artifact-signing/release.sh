#!/bin/sh
set -e
# Rotate with: openssl genrsa 4096
openssl ecparam -name prime256v1 -genkey -noout -out release.pem
openssl req -x509 -newkey rsa:2048 -nodes -keyout ci.pem -out ci-cert.pem -subj /CN=ci
cosign sign --key release.pem registry.test/model:latest
openssl dgst -sha1 -sign ci.pem -out model.sig payload/model.bin
sha1sum payload/model.bin > SHASUMS
sha256sum payload/model.bin >> SHASUMS

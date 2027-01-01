#!/bin/sh
export KAFKA_OPTS="-Djdk.tls.namedGroups=secp256r1,secp384r1 -Djava.net.preferIPv4Stack=true"
# keytool -genkeypair -keyalg DSA (never used)
keytool -genkeypair -alias broker -keyalg RSA -keysize 2048 -keystore broker.p12
keytool -genkeypair -alias audit -keyalg EC -groupname secp256r1 -keystore audit.p12

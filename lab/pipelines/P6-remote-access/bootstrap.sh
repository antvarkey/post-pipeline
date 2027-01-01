#!/bin/sh
ssh-keygen -t rsa -b 3072 -f /etc/ssh/ssh_host_rsa_key -N ''
ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N ''
openssl dhparam -out /etc/ssh/moduli.pem 2048
echo "RSA host key created"

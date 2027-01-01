package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
)

// rsa.GenerateKey was removed from this file.
func config() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS11,
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519},
	}
}

func key() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func sign(k *ecdsa.PrivateKey, d []byte) ([]byte, error) {
	return ecdsa.SignASN1(rand.Reader, k, d)
}

func partition(k []byte) [16]byte { return md5.Sum(k) }

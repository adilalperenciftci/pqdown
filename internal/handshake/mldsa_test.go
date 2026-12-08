package handshake

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/wire"
)

func TestVerifyMLDSA87CertificateSignature(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	hash := bytes.Repeat([]byte{7}, 32)
	msg := bytes.Repeat([]byte{0x20}, 64)
	msg = append(msg, []byte("TLS 1.3, server CertificateVerify")...)
	msg = append(msg, 0)
	msg = append(msg, hash...)
	sig, err := key.Sign(rand.Reader, msg, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	body, err := wire.Vec16(wire.Put16(nil, 0x0906), sig)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyCertificateSignature(cert, body, hash); err != nil {
		t.Fatal(err)
	}
}

package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"
)

func main() {
	leaf := flag.String("leaf", "rsa", "leaf key: rsa, p256, p384, ed25519, mldsa87")
	intermediate := flag.String("intermediate", "p256", "intermediate CA key type")
	group := flag.String("group", "x25519mlkem768", "x25519mlkem768 or p384mlkem1024")
	port := flag.Int("port", 8472, "container TCP port")
	rootOut := flag.String("root-out", "", "write root certificate PEM here")
	flag.Parse()
	if *port < 1 || *port > 65535 || *rootOut == "" {
		fmt.Fprintln(os.Stderr, "port and root-out are required")
		os.Exit(2)
	}
	chain, root, err := makeChain(*leaf, *intermediate)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(*rootOut, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root}), 0644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var curves []tls.CurveID
	switch *group {
	case "x25519mlkem768":
		curves = []tls.CurveID{tls.X25519MLKEM768}
	case "p384mlkem1024":
		curves = []tls.CurveID{tls.SecP384r1MLKEM1024}
	default:
		fmt.Fprintln(os.Stderr, "unknown group")
		os.Exit(2)
	}
	listener, err := tls.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", *port), &tls.Config{Certificates: []tls.Certificate{chain}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: curves})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer listener.Close()
	for {
		conn, err := listener.Accept()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			c.SetDeadline(time.Now().Add(7 * time.Second))
			if tlsConn, ok := c.(*tls.Conn); ok {
				_ = tlsConn.Handshake()
			}
		}(conn)
	}
}

func makeChain(leafKind, intermediateKind string) (tls.Certificate, []byte, error) {
	rootKey, err := newKey("rsa")
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	intermediateKey, err := newKey(intermediateKind)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leafKey, err := newKey(leafKind)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	now := time.Now()
	rootT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pqdown lab root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootT, rootT, rootKey.Public(), rootKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	intermediateT := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "pqdown lab intermediate"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(12 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	intermediateDER, err := x509.CreateCertificate(rand.Reader, intermediateT, rootCert, intermediateKey.Public(), rootKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	intermediateCert, err := x509.ParseCertificate(intermediateDER)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leafT := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(6 * time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafT, intermediateCert, leafKey.Public(), intermediateKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{leafDER, intermediateDER}, PrivateKey: leafKey}, rootDER, nil
}

func newKey(kind string) (crypto.Signer, error) {
	switch kind {
	case "rsa":
		return rsa.GenerateKey(rand.Reader, 3072)
	case "p256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "p384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "ed25519":
		_, key, err := ed25519.GenerateKey(rand.Reader)
		return key, err
	case "mldsa87":
		return mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		return nil, fmt.Errorf("unknown key type %q", kind)
	}
}

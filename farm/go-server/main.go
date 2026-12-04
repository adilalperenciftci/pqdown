package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"strings"
	"time"
)

func main() {
	addr := flag.String("addr", "localhost:8443", "listen address")
	groups := flag.String("groups", "X25519MLKEM768,X25519", "comma-separated key exchange groups")
	certOut := flag.String("cert-out", "", "write the generated test root certificate here")
	tls12 := flag.Bool("tls12", false, "allow TLS 1.2")
	resumption := flag.Bool("resumption", true, "issue session tickets")
	alternate := flag.Bool("alternate", false, "alternate configured group by connection")
	flag.Parse()
	cert, der, err := makeCertificate()
	if err != nil {
		log.Fatal(err)
	}
	if *certOut != "" {
		if err = os.WriteFile(*certOut, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
			log.Fatal(err)
		}
	}
	var curves []tls.CurveID
	for _, name := range strings.Split(*groups, ",") {
		switch name {
		case "X25519":
			curves = append(curves, tls.X25519)
		case "P256":
			curves = append(curves, tls.CurveP256)
		case "P384":
			curves = append(curves, tls.CurveP384)
		case "X25519MLKEM768":
			curves = append(curves, tls.X25519MLKEM768)
		case "SecP256r1MLKEM768":
			curves = append(curves, tls.SecP256r1MLKEM768)
		case "SecP384r1MLKEM1024":
			curves = append(curves, tls.SecP384r1MLKEM1024)
		case "MLKEM1024":
			curves = append(curves, tls.MLKEM1024)
		default:
			log.Fatalf("unknown group %q", name)
		}
	}
	if len(curves) == 0 {
		log.Fatal("no groups")
	}
	min := uint16(tls.VersionTLS13)
	if *tls12 {
		min = tls.VersionTLS12
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: min, MaxVersion: tls.VersionTLS13, CurvePreferences: curves, SessionTicketsDisabled: !*resumption}
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	fmt.Printf("READY %s\n", listener.Addr().String())
	connection := 0
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		selected := cfg
		if *alternate {
			selected = cfg.Clone()
			selected.CurvePreferences = []tls.CurveID{curves[connection%len(curves)]}
		}
		connection++
		go func() {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			s := tls.Server(conn, selected)
			if err := s.Handshake(); err != nil {
				log.Printf("handshake: %v", err)
			}
		}()
	}
}

func makeCertificate() (tls.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, der, nil
}

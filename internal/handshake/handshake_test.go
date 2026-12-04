package handshake

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/groups"
)

func TestVerifiedHandshakeWithGoServer(t *testing.T) {
	for _, tc := range []struct {
		group, share uint16
		wantHRR      bool
	}{
		{groups.X25519, groups.X25519, false},
		{groups.SecP256r1, groups.SecP256r1, false},
		{groups.SecP384r1, groups.SecP384r1, false},
		{groups.X25519MLKEM768, groups.X25519MLKEM768, false},
		{groups.SecP256r1MLKEM768, groups.SecP256r1MLKEM768, false},
		{groups.SecP384r1MLKEM1024, groups.SecP384r1MLKEM1024, false},
		{groups.MLKEM1024, groups.MLKEM1024, false},
		{groups.SecP384r1MLKEM1024, groups.X25519, true},
	} {
		name := groups.Name(tc.group)
		if tc.wantHRR {
			name += "-hrr"
		}
		t.Run(name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			roots.AddCert(cert)
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			serverErr := make(chan error, 1)
			go func() {
				conn, e := listener.Accept()
				if e != nil {
					serverErr <- e
					return
				}
				defer conn.Close()
				s := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.CurveID(tc.group)}})
				serverErr <- s.Handshake()
			}()
			offered := []uint16{tc.group}
			if tc.wantHRR {
				offered = append(offered, tc.share)
			}
			result, err := Dial(listener.Addr().String(), Config{ServerName: "localhost", RootCAs: roots, Groups: offered, Shares: []uint16{tc.share}, Timeout: 3 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			if !result.Verified || result.Group != tc.group || result.UsedHRR != tc.wantHRR {
				t.Fatalf("unexpected result: %+v", result)
			}
			if err := <-serverErr; err != nil {
				t.Fatal(err)
			}
		})
	}
}

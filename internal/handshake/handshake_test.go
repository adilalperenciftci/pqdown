package handshake

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/groups"
	"github.com/adilalperenciftci/pqdown/internal/wire"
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
			listener, err := net.Listen("tcp", "localhost:0")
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
			if !result.Verified || !result.EncryptedFlightObserved || result.Group != tc.group || result.UsedHRR != tc.wantHRR {
				t.Fatalf("unexpected result: %+v", result)
			}
			if err := <-serverErr; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCertificateChainSkipKeepsHandshakeAuthentication(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan error, 2)
	go func() {
		for i := 0; i < 2; i++ {
			conn, e := listener.Accept()
			if e != nil {
				serverDone <- e
				return
			}
			s := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}})
			serverDone <- s.Handshake()
			conn.Close()
		}
	}()
	base := Config{ServerName: "localhost", Groups: []uint16{groups.X25519}, Shares: []uint16{groups.X25519}, Timeout: 3 * time.Second}
	if _, err := Dial(listener.Addr().String(), base); err == nil {
		t.Fatal("untrusted certificate was accepted without opt-in")
	}
	base.SkipCertificateChainVerification = true
	result, err := Dial(listener.Addr().String(), base)
	if err != nil || !result.Verified {
		t.Fatalf("handshake authentication failed: result=%+v error=%v", result, err)
	}
	<-serverDone
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestSessionResumptionWithClassicalShare(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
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
	listener, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519, tls.X25519MLKEM768}}
	done := make(chan error, 2)
	go func() {
		for i := 0; i < 2; i++ {
			conn, e := listener.Accept()
			if e != nil {
				done <- e
				return
			}
			s := tls.Server(conn, cfg)
			e = s.Handshake()
			done <- e
			time.Sleep(300 * time.Millisecond)
			_ = conn.Close()
		}
	}()
	first, err := Dial(listener.Addr().String(), Config{ServerName: "localhost", RootCAs: roots, Groups: []uint16{groups.X25519MLKEM768}, Shares: []uint16{groups.X25519MLKEM768}, CaptureTicket: true, TicketWait: time.Second, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if first.Ticket == nil {
		t.Fatal("no session ticket")
	}
	resumed, err := Dial(listener.Addr().String(), Config{ServerName: "localhost", RootCAs: roots, Groups: []uint16{groups.X25519}, Shares: []uint16{groups.X25519}, Session: first.Ticket, PSKMode: 1, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if !resumed.Resumed || !resumed.Verified || resumed.Group != groups.X25519 {
		t.Fatalf("unexpected resumed result: %+v", resumed)
	}
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func TestTLS12VerifiedHandshake(t *testing.T) {
	for _, maxVersion := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(fmt.Sprintf("max-%x", maxVersion), func(t *testing.T) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			tmpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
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
			listener, err := net.Listen("tcp", "localhost:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			done := make(chan error, 1)
			go func() {
				conn, e := listener.Accept()
				if e != nil {
					done <- e
					return
				}
				defer conn.Close()
				server := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12, MaxVersion: maxVersion, CurvePreferences: []tls.CurveID{tls.X25519}, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}})
				done <- server.Handshake()
			}()
			result, err := DialTLS12(listener.Addr().String(), Config{ServerName: "localhost", RootCAs: roots, Timeout: 3 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			if !result.Verified {
				t.Fatal("TLS 1.2 handshake unverified")
			}
			if maxVersion == tls.VersionTLS13 && !result.DowngradeSentinel {
				t.Fatal("missing downgrade sentinel")
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestClientHelloMutationHook(t *testing.T) {
	share, err := groups.Generate(groups.X25519)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{ServerName: "localhost", Groups: []uint16{groups.X25519}, Shares: []uint16{groups.X25519}, EditHello: func(h *wire.ClientHello) error {
		h.Random[0] = 9
		h.Extensions = append(h.Extensions, wire.Extension{Type: 10, Data: []byte{0, 1, 255}})
		h.Extensions[0], h.Extensions[len(h.Extensions)-1] = h.Extensions[len(h.Extensions)-1], h.Extensions[0]
		return nil
	}}
	h, err := buildHello(cfg, [32]byte{}, nil, map[uint16]*groups.Share{groups.X25519: share}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if h.Random[0] != 9 || h.Extensions[0].Type != 10 || wire.CountExtension(h.Extensions, 10) != 2 {
		t.Fatal("ClientHello mutation was not applied")
	}
}

func TestTicketEOFMeansNoTicket(t *testing.T) {
	local, remote := net.Pipe()
	_ = remote.Close()
	defer local.Close()
	s, _ := selectSuite(0x1301)
	c := &client{conn: local}
	ticket, err := c.collectTicket(Config{ServerName: "localhost", TicketWait: time.Second}, s, make([]byte, 32), make([]byte, 32))
	if err != nil || ticket != nil {
		t.Fatalf("ticket=%v err=%v", ticket, err)
	}
}

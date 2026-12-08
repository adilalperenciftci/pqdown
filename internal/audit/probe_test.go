package audit

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProbeTLSRecordsPresentedCertificate(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	inv, err := ProbeTLS(server.Listener.Addr().String(), "127.0.0.1", roots, 3*time.Second, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Certificates) != 1 || inv.Certificates[0].PublicKey == "" {
		t.Fatalf("certificates = %+v", inv.Certificates)
	}
	if inv.CertificateNote != "" {
		t.Fatal(inv.CertificateNote)
	}
}

func TestProbeTLSChecksBelowTLS12(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	inv, err := ProbeTLS(server.Listener.Addr().String(), "127.0.0.1", roots, 3*time.Second, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	if inv.TLS11 != "rejected" || inv.TLS10 != "rejected" {
		t.Fatalf("TLS floor: 1.1=%s 1.0=%s", inv.TLS11, inv.TLS10)
	}
}

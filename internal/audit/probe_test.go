package audit

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/wire"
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
	if inv.TLS12 != "accepted" || inv.TLS12KEX == "" {
		t.Fatalf("TLS 1.2=%s KEX=%q", inv.TLS12, inv.TLS12KEX)
	}
}

func TestRestrictSignatureSchemeKeepsCertificateSchemesBroad(t *testing.T) {
	h := wire.ClientHello{Extensions: []wire.Extension{{Type: 13, Data: []byte{0, 2, 4, 3}}}}
	if err := restrictSignatureScheme(&h, 0x0906); err != nil {
		t.Fatal(err)
	}
	if len(h.Extensions) != 2 || h.Extensions[0].Type != 13 || h.Extensions[1].Type != 50 {
		t.Fatalf("extensions = %+v", h.Extensions)
	}
	if got := h.Extensions[0].Data; len(got) != 4 || got[2] != 0x09 || got[3] != 0x06 {
		t.Fatalf("signature offer = %x", got)
	}
}

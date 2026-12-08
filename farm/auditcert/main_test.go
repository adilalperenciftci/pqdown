package main

import (
	"crypto/x509"
	"testing"
)

func TestMakeChainVerifiesForEveryFixture(t *testing.T) {
	for _, tc := range []struct{ leaf, intermediate string }{
		{"rsa", "p256"}, {"p256", "rsa"}, {"p384", "ed25519"}, {"ed25519", "p384"}, {"mldsa87", "mldsa87"},
	} {
		t.Run(tc.leaf+"-"+tc.intermediate, func(t *testing.T) {
			chain, rootDER, err := makeChain(tc.leaf, tc.intermediate)
			if err != nil {
				t.Fatal(err)
			}
			if len(chain.Certificate) != 2 {
				t.Fatalf("presented chain length %d", len(chain.Certificate))
			}
			root, err := x509.ParseCertificate(rootDER)
			if err != nil {
				t.Fatal(err)
			}
			intermediate, err := x509.ParseCertificate(chain.Certificate[1])
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := x509.ParseCertificate(chain.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			roots.AddCert(root)
			intermediates := x509.NewCertPool()
			intermediates.AddCert(intermediate)
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: "localhost", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

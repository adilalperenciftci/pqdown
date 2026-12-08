package audit

import (
	"strings"
	"testing"
	"time"
)

func TestPageKeepsObservedAndPolicySeparate(t *testing.T) {
	baseline, err := LoadPolicy("baseline")
	if err != nil {
		t.Fatal(err)
	}
	inv := Inventory{AcceptedPQ: []string{"X25519MLKEM768"}, AcceptedClassical: []string{"X25519"}, Preferred: "X25519MLKEM768", Certificates: []Certificate{{Position: 0, PublicKey: "ECDSA P-256", IsCA: false}, {Position: 1, PublicKey: "ECDSA P-256", IsCA: true}}}
	p := NewPage("0.2.0", "localhost:443", "tls", time.Unix(0, 0), baseline, inv, nil)
	if p.Grade != "pass" {
		t.Fatalf("grade=%s", p.Grade)
	}
	chrome := 0
	for _, f := range p.Findings {
		if strings.Contains(f.Observation, "Chrome") {
			chrome++
		}
	}
	if chrome != 1 {
		t.Fatalf("Chrome CA findings=%d", chrome)
	}
	if p.Inventory.AcceptedSignatures != "not enumerated" {
		t.Fatal(p.Inventory.AcceptedSignatures)
	}
}

func TestCNSAProfileRequiresObservedAlgorithms(t *testing.T) {
	policy, err := LoadPolicy("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}
	p := NewPage("0.2.0", "localhost:443", "tls", time.Unix(0, 0), policy, Inventory{AcceptedPQ: []string{"X25519MLKEM768"}, Certificates: []Certificate{{PublicKey: "ECDSA P-384"}}}, nil)
	if p.Grade != "fail" || ExitCode(p) != 1 {
		t.Fatalf("grade=%s exit=%d", p.Grade, ExitCode(p))
	}
}

func TestMLDSAIsNotGenericDSAInventoryHit(t *testing.T) {
	if onInventoryList("ML-DSA-87") {
		t.Fatal("ML-DSA incorrectly listed as DSA")
	}
}

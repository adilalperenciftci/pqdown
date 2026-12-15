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
	if len(p.Remediation) != 1 || p.Remediation[0].Fixture != "mldsa87-leaf-mldsa87-ca" {
		t.Fatalf("recipes=%+v", p.Remediation)
	}
}

func TestMLDSAIsNotGenericDSAInventoryHit(t *testing.T) {
	if onInventoryList("ML-DSA-87") {
		t.Fatal("ML-DSA incorrectly listed as DSA")
	}
}

func TestCurve25519IsInventoryObservation(t *testing.T) {
	if !onInventoryList("curve25519-sha256") {
		t.Fatal("curve25519 missing from inventory observations")
	}
}

func TestCNSAAuthFindingUsesSignatureQuote(t *testing.T) {
	policy, err := LoadPolicy("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}
	p := NewPage("0.2.0", "localhost:443", "tls", time.Unix(0, 0), policy, Inventory{AcceptedPQ: []string{"SecP384r1MLKEM1024"}, Certificates: []Certificate{{PublicKey: "ECDSA P-384"}}}, nil)
	for _, f := range p.Findings {
		if strings.Contains(f.Observation, "authentication key") && !strings.Contains(f.PolicyLine, "ML-DSA-87") {
			t.Fatalf("wrong policy line: %s", f.PolicyLine)
		}
	}
}

func TestPinMismatchIsFailure(t *testing.T) {
	policy, err := LoadPolicy("baseline")
	if err != nil {
		t.Fatal(err)
	}
	p := NewPage("0.2.0", "localhost:22", "ssh", time.Unix(0, 0), policy, Inventory{}, ErrPinMismatch)
	if p.Grade != "fail" || ExitCode(p) != 1 {
		t.Fatalf("grade=%s exit=%d", p.Grade, ExitCode(p))
	}
}

func TestInventoryPatternsComeFromSelectedPolicy(t *testing.T) {
	policy := Policy{Name: "local-test", Date: "2026-12-08", SourceURL: "https://example.invalid/policy", Quotes: []string{"Inventory RSA keys."}, InventoryAlgorithms: []string{"RSA"}}
	p := NewPage("0.2.0", "localhost:443", "tls", time.Unix(0, 0), policy, Inventory{Certificates: []Certificate{{PublicKey: "RSA"}, {PublicKey: "Ed25519"}}}, nil)
	var rsa, ed bool
	for _, f := range p.Findings {
		if strings.Contains(f.Observation, "uses RSA") && f.PolicyLine == "Inventory RSA keys." {
			rsa = true
		}
		if strings.Contains(f.Observation, "uses Ed25519") {
			ed = true
		}
	}
	if !rsa || ed {
		t.Fatalf("RSA=%t Ed25519=%t findings=%+v", rsa, ed, p.Findings)
	}
}

func TestAuditRemediationUsesTestedRecipes(t *testing.T) {
	baseline, err := LoadPolicy("baseline")
	if err != nil {
		t.Fatal(err)
	}
	p := NewPage("0.2.0", "localhost:443", "tls", time.Unix(0, 0), baseline, Inventory{AcceptedPQ: []string{"X25519MLKEM768"}, AcceptedClassical: []string{"x25519"}}, nil)
	if len(p.Remediation) != 6 {
		t.Fatalf("recipes=%+v", p.Remediation)
	}
	for _, recipe := range p.Remediation {
		if recipe.Version == "" || recipe.Config == "" || recipe.Server == "" {
			t.Fatalf("empty recipe: %+v", recipe)
		}
	}
}

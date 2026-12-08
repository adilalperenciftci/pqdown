package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/adilalperenciftci/pqdown/internal/catalog"
)

func TestPolicyInputsKeepsHiddenA1ForSelectedB6(t *testing.T) {
	a1 := catalog.Result{ID: "A1", Attempts: []catalog.Attempt{{Selected: "x25519", Verified: true}}}
	prior := policyInputs([]catalog.Result{a1}, nil)
	r := catalog.RunB6("example.test:443", prior, true)
	if r.Status != catalog.Fail {
		t.Fatalf("B6 = %s", r.Status)
	}
}

func TestHelpListsAllFlags(t *testing.T) {
	var out bytes.Buffer
	usage(&out)
	for _, name := range []string{"--ca-file", "--server-name", "--tests", "--explain", "--require-pq", "--json", "--verbose", "--insecure", "--timeout", "--interval", "--version"} {
		if !strings.Contains(out.String(), name) {
			t.Fatalf("missing %s in help", name)
		}
	}
}

func TestAuditHelpDispatch(t *testing.T) {
	if code := run([]string{"audit", "--help"}); code != 0 {
		t.Fatalf("audit help exit = %d", code)
	}
}

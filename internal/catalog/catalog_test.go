package catalog

import (
	"errors"
	"strings"
	"testing"

	"github.com/adilalperenciftci/pqdown/internal/groups"
	"github.com/adilalperenciftci/pqdown/internal/handshake"
)

func TestGroupAClassicalPolicy(t *testing.T) {
	probe := func(offered, shares []uint16) (handshake.Result, error) {
		for _, id := range shares {
			if id == groups.X25519 {
				return handshake.Result{Group: groups.X25519, Verified: true}, nil
			}
		}
		return handshake.Result{}, handshake.AlertError{Level: 2, Description: 40}
	}
	results := RunA("example.test:443", probe, true)
	if len(results) != 5 {
		t.Fatalf("got %d results", len(results))
	}
	for i, id := range []string{"A1", "A2", "A3", "A4", "A5"} {
		if results[i].ID != id {
			t.Fatalf("id %d = %q", i, results[i].ID)
		}
	}
	if results[0].Status != Fail {
		t.Fatalf("A1 = %s", results[0].Status)
	}
	if results[1].Status != Warn {
		t.Fatalf("A2 = %s", results[1].Status)
	}
	if results[2].Status != Warn {
		t.Fatalf("A3 = %s", results[2].Status)
	}
	if results[3].Status != Pass {
		t.Fatalf("A4 = %s", results[3].Status)
	}
}

func TestUnknownNetworkErrorIsNotNoSupport(t *testing.T) {
	probe := func(_, _ []uint16) (handshake.Result, error) {
		return handshake.Result{}, errors.New("connection reset")
	}
	results := RunA("example.test:443", probe, false)
	if results[0].Status != Error {
		t.Fatalf("A1 = %s", results[0].Status)
	}
}

func TestSelectedTestOnlyMakesRequiredProbe(t *testing.T) {
	calls := 0
	probe := func(_, _ []uint16) (handshake.Result, error) {
		calls++
		return handshake.Result{Group: groups.X25519, Verified: true}, nil
	}
	results := RunASelected("example.test:443", probe, false, []string{"A2"})
	if calls != 1 || len(results) != 1 || results[0].ID != "A2" {
		t.Fatalf("calls=%d results=%v", calls, results)
	}
}

func TestA4DetectsChangedSelection(t *testing.T) {
	calls := 0
	probe := func(_, _ []uint16) (handshake.Result, error) {
		calls++
		id := groups.X25519MLKEM768
		if calls%2 == 0 {
			id = groups.X25519
		}
		return handshake.Result{Group: id, Verified: true}, nil
	}
	results := RunASelected("example.test:443", probe, false, []string{"A4"})
	if calls != 3 || len(results) != 1 || results[0].Status != Fail {
		t.Fatalf("calls=%d results=%v", calls, results)
	}
}

func TestPolicyFailsOnClassicalCompletion(t *testing.T) {
	prior := []Result{{ID: "A1", Attempts: []Attempt{{Selected: "x25519", Verified: true}}}}
	r := RunB6("example.test:443", prior, true)
	if r.Status != Fail {
		t.Fatalf("B6 = %s", r.Status)
	}
	if r.Reproduce != "pqdown tls example.test:443 --tests B6 --require-pq" {
		t.Fatalf("reproduce = %s", r.Reproduce)
	}
}

func TestPolicyCoversResumptionAndTLS12(t *testing.T) {
	prior := []Result{
		{ID: "A1", Attempts: []Attempt{{Selected: groups.Name(groups.X25519MLKEM768), Verified: true}}},
		{ID: "B4", Attempts: []Attempt{{Selected: groups.Name(groups.X25519MLKEM768), Verified: true}, {Selected: groups.Name(0), Verified: true, Resumed: true}}},
		{ID: "B5", Attempts: []Attempt{{Selected: groups.Name(groups.X25519), Verified: true}}},
	}
	r := RunB6("example.test:443", prior, true)
	if r.Status != Fail || !strings.Contains(r.Reason, "resumption path") || !strings.Contains(r.Reason, "TLS 1.2") {
		t.Fatalf("B6 = %#v", r)
	}
}

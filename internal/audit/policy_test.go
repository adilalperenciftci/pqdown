package audit

import "testing"

func TestPolicyProfiles(t *testing.T) {
	for _, name := range []string{"baseline", "nsa-2026-12", "cnsa-2.0"} {
		p, err := LoadPolicy(name)
		if err != nil || p.Name != name || p.SourceURL == "" || len(p.Quotes) == 0 {
			t.Fatalf("load %s: %+v, %v", name, p, err)
		}
	}
	if _, err := LoadPolicy("unknown"); err == nil {
		t.Fatal("unknown policy accepted")
	}
}

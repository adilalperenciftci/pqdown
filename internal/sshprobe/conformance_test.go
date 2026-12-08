package sshprobe

import (
	"crypto/mlkem"
	"testing"
	"time"
)

func TestMalformedHybridSharesAreRejected(t *testing.T) {
	addr := fakeServer{kex: []string{KexMLKEM768X25519, KexCurve25519}, hostKey: "ssh-ed25519"}.start(t)
	results := RunConformanceSSH(SSHConformanceConfig{
		Address: addr, Timeout: 3 * time.Second, Checks: []string{"C1", "C2", "C3"},
	})
	if len(results) != 6 {
		t.Fatalf("got %d variants, want 6", len(results))
	}
	for _, result := range results {
		if result.Status != "pass" {
			t.Errorf("%s/%s = %s: %s", result.ID, result.Variant, result.Status, result.Reason)
		}
		if result.SentInitHex == "" {
			t.Errorf("%s/%s has no sent bytes", result.ID, result.Variant)
		}
		if result.Rule == "" || result.SourceURL == "" {
			t.Errorf("%s/%s has no cited rule", result.ID, result.Variant)
		}
	}
}

func TestMalformedHybridUnsupportedServer(t *testing.T) {
	addr := fakeServer{kex: []string{KexCurve25519}, hostKey: "ssh-ed25519"}.start(t)
	results := RunConformanceSSH(SSHConformanceConfig{
		Address: addr, Timeout: 3 * time.Second, Checks: []string{"C1"},
	})
	for _, result := range results {
		if result.Status != "not-supported" {
			t.Errorf("%s/%s = %s, want not-supported", result.ID, result.Variant, result.Status)
		}
	}
}

func TestP384HybridKexAndOffCurveRejection(t *testing.T) {
	addr := fakeServer{kex: []string{KexMLKEM1024P384}, hostKey: "ssh-ed25519"}.start(t)
	ex, err := Kex(addr, 3*time.Second, []string{KexMLKEM1024P384})
	if err != nil || !ex.Verified {
		t.Fatalf("valid P-384 hybrid exchange: %v, verified=%t", err, ex.Verified)
	}
	results := RunConformanceSSH(SSHConformanceConfig{
		Address: addr, Timeout: 3 * time.Second, Group: KexMLKEM1024P384,
		Checks: []string{"C1", "C2", "C4"},
	})
	if len(results) != 7 {
		t.Fatalf("got %d variants, want 7", len(results))
	}
	for _, result := range results {
		if result.Status != "pass" {
			t.Errorf("%s/%s = %s: %s", result.ID, result.Variant, result.Status, result.Reason)
		}
	}
}

func TestMutateHybridShareKeepsOtherHalf(t *testing.T) {
	base := make([]byte, mlkem.EncapsulationKeySize768+32)
	for i := range base {
		base[i] = 0x55
	}
	for _, tc := range []struct {
		id, variant string
		wantLen     int
	}{
		{"C1", "coefficient-0", len(base)},
		{"C2", "short", len(base) - 1},
		{"C2", "long", len(base) + 1},
		{"C3", "zero", len(base)},
	} {
		got, err := mutateHybridShare(base, tc.id, tc.variant)
		if err != nil {
			t.Fatalf("%s/%s: %v", tc.id, tc.variant, err)
		}
		if len(got) != tc.wantLen {
			t.Errorf("%s/%s length=%d want=%d", tc.id, tc.variant, len(got), tc.wantLen)
		}
		if tc.id == "C3" {
			for _, b := range got[mlkem.EncapsulationKeySize768:] {
				if b != 0 {
					t.Fatal("C3 did not zero the classical half")
				}
			}
		}
		if tc.id == "C1" {
			if _, err := mlkem.NewEncapsulationKey768(got[:mlkem.EncapsulationKeySize768]); err == nil {
				t.Errorf("%s produced a valid ML-KEM key", tc.variant)
			}
			for i, b := range got[mlkem.EncapsulationKeySize768:] {
				if b != 0x55 {
					t.Errorf("%s changed classical byte %d", tc.variant, i)
				}
			}
		}
		if tc.id == "C2" {
			for i, b := range got[len(got)-32:] {
				if b != 0x55 {
					t.Errorf("%s changed classical byte %d", tc.variant, i)
				}
			}
		}
		if base[0] != 0x55 || base[len(base)-1] != 0x55 {
			t.Fatal("input share changed")
		}
	}
}

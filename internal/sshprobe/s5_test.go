package sshprobe

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/catalog"
)

func TestReplaceKexOffer(t *testing.T) {
	original, err := buildKexInit([]string{KexMLKEM768X25519, KexCurve25519}, hostKeyOffer)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := replaceKexOffer(original, []string{KexCurve25519})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original[:17], changed[:17]) {
		t.Fatal("KEXINIT cookie changed")
	}
	parsed, err := parseKexInit(changed)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.Kex) != 1 || parsed.Kex[0] != KexCurve25519 {
		t.Fatalf("KEXINIT methods = %v", parsed.Kex)
	}
	if bytes.Equal(original, changed) {
		t.Fatal("offer was not changed")
	}
}

func TestChangedKexInitSignature(t *testing.T) {
	addr := fakeServer{kex: []string{KexMLKEM768X25519, KexCurve25519}, hostKey: "ssh-ed25519"}.start(t)
	ex, err := KexWithChangedOffer(addr, 3*time.Second)
	if ex.Selected != KexCurve25519 || !errors.Is(err, ErrHostSignature) {
		t.Fatalf("exchange = %+v, err = %v", ex, err)
	}
	results := Run(Config{Address: addr, Timeout: 3 * time.Second}, []string{"S5"})
	if len(results) != 1 || results[0].Status != catalog.Pass || !strings.Contains(results[0].Reason, "not pinned") {
		t.Fatalf("results = %+v", results)
	}
}

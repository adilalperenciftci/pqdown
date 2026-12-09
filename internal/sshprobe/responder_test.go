package sshprobe

import (
	"errors"
	"net"
	"testing"
	"time"
)

func startResponderCase(t *testing.T, testCase string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			serveSSHConnection(conn, testCase)
		}
	}()
	return listener.Addr().String()
}

func TestResponderHybridBaselineAndMutations(t *testing.T) {
	for _, tc := range []struct {
		name string
		ok   bool
	}{
		{"baseline", true},
		{"R1-short", false},
		{"R1-long", false},
		{"R3-zero", false},
		{"R6-other-length", false},
		{"R8-bad-signature", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := startResponderCase(t, tc.name)
			ex, err := Kex(addr, 3*time.Second, []string{KexMLKEM768X25519})
			if tc.ok && (err != nil || !ex.Verified) {
				t.Fatalf("valid exchange: %v, verified=%t", err, ex.Verified)
			}
			if !tc.ok && err == nil {
				t.Fatal("malformed reply accepted")
			}
			if tc.name == "R8-bad-signature" && !errors.Is(err, ErrHostSignature) {
				t.Fatalf("signature error = %v", err)
			}
		})
	}
}

func TestResponderP384Mutations(t *testing.T) {
	for _, testCase := range []string{"R4-off-curve", "R4-infinity"} {
		t.Run(testCase, func(t *testing.T) {
			addr := startResponderCase(t, testCase)
			if _, err := Kex(addr, 3*time.Second, []string{KexMLKEM1024P384}); err == nil {
				t.Fatal("invalid P-384 reply accepted")
			}
		})
	}
}

func TestResponderListenLoopbackOnly(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:2222", "[::1]:2222", "localhost:2222", "192.0.2.1:2222"} {
		if err := validateResponderListen(addr); err == nil {
			t.Errorf("accepted %q", addr)
		}
	}
	if err := validateResponderListen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
}

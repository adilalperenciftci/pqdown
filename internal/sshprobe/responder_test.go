package sshprobe

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestResponderR3UsesZeroClassicalSecret(t *testing.T) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	xk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	init := append(dk.EncapsulationKey().Bytes(), xk.PublicKey().Bytes()...)
	reply, secret, err := responderX25519(init, true)
	if err != nil {
		t.Fatal(err)
	}
	kpq, err := dk.Decapsulate(reply[:mlkem.CiphertextSize768])
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(append(kpq, make([]byte, 32)...))
	if !bytes.Equal(secret, appendString(nil, want[:])) {
		t.Fatal("exchange hash secret did not use zero X25519 half")
	}
	if !bytes.Equal(reply[mlkem.CiphertextSize768:], make([]byte, 32)) {
		t.Fatal("R3 reply has a nonzero X25519 half")
	}
}

func TestResponderR5DetectsUnsharedKeyExchange(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	recorded := &sshRecordedConn{Conn: server}
	result := make(chan SSHResponderTrace, 1)
	go func() {
		result <- observeUnsharedKex(recorded, bufio.NewReader(recorded), KexInit{Kex: []string{KexMLKEM768X25519}}, SSHResponderTrace{})
	}()
	if err := writePacket(client, []byte{msgKexECDH, 0}); err != nil {
		t.Fatal(err)
	}
	select {
	case trace := <-result:
		if trace.Verdict != "fail" {
			t.Fatalf("unsolicited key exchange verdict=%s: %s", trace.Verdict, trace.Observation)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("responder did not classify the client packet")
	}
}

func TestResponderR5EarlyClientClose(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	result := make(chan SSHResponderTrace, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			result <- serveSSHConnection(conn, "R5-unoffered")
		}
	}()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(client, "SSH-2.0-test\r\n"); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(client)
	if _, err := readBanner(r); err != nil {
		t.Fatal(err)
	}
	if _, err := readPacket(r); err != nil {
		t.Fatal(err)
	}
	client.Close()
	select {
	case trace := <-result:
		if trace.Verdict != "pass" || trace.ClientNewKeys {
			t.Fatalf("early close verdict=%s: %s", trace.Verdict, trace.Observation)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("responder did not classify early close")
	}
}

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
	addr := startResponderCase(t, "baseline-p384")
	if ex, err := Kex(addr, 3*time.Second, []string{KexMLKEM1024P384}); err != nil || !ex.Verified {
		t.Fatalf("valid P-384 exchange: %v, verified=%t", err, ex.Verified)
	}
	for _, testCase := range []string{"R4-off-curve", "R4-infinity"} {
		t.Run(testCase, func(t *testing.T) {
			addr := startResponderCase(t, testCase)
			if _, err := Kex(addr, 3*time.Second, []string{KexMLKEM1024P384}); err == nil {
				t.Fatal("invalid P-384 reply accepted")
			}
		})
	}
}

func TestResponderECDSAHostKey(t *testing.T) {
	addr := startResponderCase(t, "baseline")
	ex, err := KexWithHostKey(addr, 3*time.Second, []string{KexMLKEM768X25519}, "ecdsa-sha2-nistp256")
	if err != nil || !ex.Verified || ex.HostKeyType != "ecdsa-sha2-nistp256" {
		t.Fatalf("ECDSA exchange: %v, verified=%t, host key=%s", err, ex.Verified, ex.HostKeyType)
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

func TestResponderR5RejectsUnsharedMethod(t *testing.T) {
	if !validSSHResponderCase("R5-unoffered") {
		t.Fatal("R5 case is unavailable")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	result := make(chan SSHResponderTrace, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			result <- serveSSHConnection(conn, "R5-unoffered")
		}
	}()
	if _, err := Kex(listener.Addr().String(), 3*time.Second, []string{KexMLKEM768X25519}); err == nil {
		t.Fatal("client accepted an unshared method")
	}
	select {
	case trace := <-result:
		if trace.Verdict != "pass" || trace.ClientHex == "" || trace.ServerHex == "" {
			t.Fatalf("R5 verdict=%s observation=%s client_bytes=%d server_bytes=%d", trace.Verdict, trace.Observation, len(trace.ClientHex)/2, len(trace.ServerHex)/2)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("responder did not finish")
	}
}

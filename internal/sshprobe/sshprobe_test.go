package sshprobe

import (
	"bufio"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/catalog"
)

type fakeServer struct {
	kex      []string
	hostKey  string // ssh-ed25519, ecdsa-sha2-nistp256, rsa-sha2-512
	badSig   bool
	silent   bool // close without SSH_MSG_DISCONNECT when nothing matches
	preamble string
}

const fakeBanner = "SSH-2.0-fake_1.0"

func (f fakeServer) start(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(conn, edPub, edPriv, ecPriv, rsaPriv)
		}
	}()
	return ln.Addr().String()
}

func (f fakeServer) serve(conn net.Conn, edPub ed25519.PublicKey, edPriv ed25519.PrivateKey, ecPriv *ecdsa.PrivateKey, rsaPriv *rsa.PrivateKey) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	conn.Write([]byte(f.preamble + fakeBanner + "\r\n"))
	r := bufio.NewReader(conn)
	clientID, err := readBanner(r)
	if err != nil {
		return
	}
	mine, _ := buildKexInit(f.kex, []string{f.hostKey})
	writePacket(conn, []byte{msgIgnore, 0, 0, 0, 0})
	writePacket(conn, mine)
	payload, err := readPacket(r)
	if err != nil {
		return
	}
	theirs, err := parseKexInit(payload)
	if err != nil {
		return
	}
	selected := ""
	for _, k := range theirs.Kex {
		if contains(f.kex, k) {
			selected = k
			break
		}
	}
	if selected == "" && f.silent {
		return
	}
	if selected == "" {
		d := binary.BigEndian.AppendUint32([]byte{msgDisconnect}, 3)
		d = appendString(d, []byte("no matching key exchange method"))
		writePacket(conn, appendString(d, nil))
		return
	}
	payload, err = readPacket(r)
	if err != nil || payload[0] != msgKexECDH {
		return
	}
	p := parser{b: payload[1:]}
	clientInit := p.str()
	xk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	var reply, secret []byte
	switch selected {
	case KexMLKEM768X25519:
		if len(clientInit) != mlkem.EncapsulationKeySize768+32 {
			return
		}
		ek, err := mlkem.NewEncapsulationKey768(clientInit[:mlkem.EncapsulationKeySize768])
		if err != nil {
			return
		}
		kpq, ct := ek.Encapsulate()
		kcl, err := x25519Shared(xk, clientInit[mlkem.EncapsulationKeySize768:])
		if err != nil {
			return
		}
		reply = append(ct, xk.PublicKey().Bytes()...)
		k := sha256.Sum256(append(kpq, kcl...))
		secret = appendString(nil, k[:])
	case KexMLKEM1024P384:
		if len(clientInit) != mlkem.EncapsulationKeySize1024+97 {
			return
		}
		ek, err := mlkem.NewEncapsulationKey1024(clientInit[:mlkem.EncapsulationKeySize1024])
		if err != nil {
			return
		}
		kpq, ct := ek.Encapsulate()
		p384k, err := ecdh.P384().GenerateKey(rand.Reader)
		if err != nil {
			return
		}
		peer, err := ecdh.P384().NewPublicKey(clientInit[mlkem.EncapsulationKeySize1024:])
		if err != nil {
			return
		}
		kcl, err := p384k.ECDH(peer)
		if err != nil {
			return
		}
		reply = append(ct, p384k.PublicKey().Bytes()...)
		k := sha512.Sum384(append(kpq, kcl...))
		secret = appendString(nil, k[:])
	default:
		kcl, err := x25519Shared(xk, clientInit)
		if err != nil {
			return
		}
		reply = xk.PublicKey().Bytes()
		secret = appendMpint(nil, kcl)
	}
	var keyBlob []byte
	switch f.hostKey {
	case "ssh-ed25519":
		keyBlob = appendString(appendString(nil, []byte("ssh-ed25519")), edPub)
	case "ecdsa-sha2-nistp256":
		pub, _ := ecPriv.PublicKey.ECDH()
		keyBlob = appendString(appendString(appendString(nil, []byte(f.hostKey)), []byte("nistp256")), pub.Bytes())
	default:
		keyBlob = appendString(nil, []byte("ssh-rsa"))
		keyBlob = appendMpint(keyBlob, []byte{1, 0, 1})
		keyBlob = appendMpint(keyBlob, rsaPriv.N.Bytes())
	}
	h := sha256.New()
	if selected == KexMLKEM1024P384 {
		h = sha512.New384()
	}
	for _, field := range [][]byte{[]byte(clientID), []byte(fakeBanner), theirs.Raw, mine, keyBlob, clientInit, reply} {
		h.Write(appendString(nil, field))
	}
	h.Write(secret)
	H := h.Sum(nil)
	if f.badSig {
		H[0] ^= 1
	}
	var sig []byte
	switch f.hostKey {
	case "ssh-ed25519":
		sig = ed25519.Sign(edPriv, H)
	case "ecdsa-sha2-nistp256":
		d := sha256.Sum256(H)
		rr, ss, _ := ecdsa.Sign(rand.Reader, ecPriv, d[:])
		sig = appendMpint(appendMpint(nil, rr.Bytes()), ss.Bytes())
	default:
		d := sha512.Sum512(H)
		sig, _ = rsa.SignPKCS1v15(rand.Reader, rsaPriv, crypto.SHA512, d[:])
	}
	out := appendString([]byte{msgKexReply}, keyBlob)
	out = appendString(out, reply)
	out = appendString(out, appendString(appendString(nil, []byte(f.hostKey)), sig))
	writePacket(conn, out)
}

func status(t *testing.T, results []catalog.Result) map[string]catalog.Status {
	t.Helper()
	m := map[string]catalog.Status{}
	for _, r := range results {
		m[r.ID] = r.Status
		t.Logf("%s %s: %s", r.ID, r.Status, r.Reason)
	}
	return m
}

func cfg(addr string) Config { return Config{Address: addr, Timeout: 3 * time.Second} }

func TestHybridServerEveryHostKeyType(t *testing.T) {
	for _, hk := range []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512"} {
		t.Run(hk, func(t *testing.T) {
			addr := fakeServer{kex: []string{KexMLKEM768X25519, KexCurve25519, StrictServer}, hostKey: hk, preamble: "notice line\r\n"}.start(t)
			got := status(t, Run(cfg(addr), nil))
			want := map[string]catalog.Status{"S1": catalog.Pass, "S2": catalog.Pass, "S3": catalog.Warn, "S4": catalog.Pass}
			for id, s := range want {
				if got[id] != s {
					t.Errorf("%s = %s, want %s", id, got[id], s)
				}
			}
		})
	}
}

func TestRequirePQFailsClassicalPath(t *testing.T) {
	addr := fakeServer{kex: []string{KexMLKEM768X25519, KexCurve25519}, hostKey: "ssh-ed25519"}.start(t)
	c := cfg(addr)
	c.RequirePQ = true
	got := status(t, Run(c, nil))
	if got["S3"] != catalog.Fail || got["S4"] != catalog.Warn {
		t.Fatalf("S3=%s S4=%s", got["S3"], got["S4"])
	}
}

func TestPQOnlyServerRefusesClassicalClient(t *testing.T) {
	addr := fakeServer{kex: []string{KexMLKEM768X25519, StrictServer}, hostKey: "ssh-ed25519"}.start(t)
	c := cfg(addr)
	c.RequirePQ = true
	got := status(t, Run(c, nil))
	for _, id := range []string{"S1", "S2", "S3", "S4"} {
		if got[id] != catalog.Pass {
			t.Errorf("%s = %s, want pass", id, got[id])
		}
	}
}

func TestRefusalWithoutDisconnectMessage(t *testing.T) {
	addr := fakeServer{kex: []string{KexMLKEM768X25519}, hostKey: "ssh-ed25519", silent: true}.start(t)
	if got := status(t, Run(cfg(addr), []string{"S3"})); got["S3"] != catalog.Pass {
		t.Fatalf("S3 = %s, want pass", got["S3"])
	}
}

func TestClassicalOnlyServer(t *testing.T) {
	addr := fakeServer{kex: []string{KexCurve25519, "diffie-hellman-group14-sha256"}, hostKey: "ssh-ed25519"}.start(t)
	got := status(t, Run(cfg(addr), nil))
	if got["S1"] != catalog.Warn || got["S2"] != catalog.NotApplicable || got["S3"] != catalog.Warn {
		t.Fatalf("S1=%s S2=%s S3=%s", got["S1"], got["S2"], got["S3"])
	}
}

func TestUnexercisedAlgorithmsAreReported(t *testing.T) {
	addr := fakeServer{kex: []string{"sntrup761x25519-sha512", "diffie-hellman-group14-sha256"}, hostKey: "ssh-ed25519"}.start(t)
	results := Run(cfg(addr), nil)
	got := status(t, results)
	if got["S1"] != catalog.Pass || got["S2"] != catalog.NotApplicable || got["S3"] != catalog.Warn {
		t.Fatalf("S1=%s S2=%s S3=%s", got["S1"], got["S2"], got["S3"])
	}
	if !strings.Contains(results[2].Reason, "not exercised") {
		t.Fatalf("S3 reason %q", results[2].Reason)
	}
}

func TestBadSignatureIsNotVerified(t *testing.T) {
	addr := fakeServer{kex: []string{KexMLKEM768X25519, KexCurve25519}, hostKey: "ssh-ed25519", badSig: true}.start(t)
	got := status(t, Run(cfg(addr), nil))
	if got["S2"] != catalog.Fail || got["S3"] != catalog.Error {
		t.Fatalf("S2=%s S3=%s", got["S2"], got["S3"])
	}
}

func TestHostKeyPin(t *testing.T) {
	addr := fakeServer{kex: []string{KexMLKEM768X25519}, hostKey: "ssh-ed25519"}.start(t)
	ex, err := Kex(addr, 3*time.Second, []string{KexMLKEM768X25519})
	if err != nil || !ex.Verified {
		t.Fatalf("kex: %v", err)
	}
	c := cfg(addr)
	c.Fingerprint = ex.Fingerprint
	if got := status(t, Run(c, []string{"S2"})); got["S2"] != catalog.Pass {
		t.Fatalf("matching pin: %s", got["S2"])
	}
	c.Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if got := status(t, Run(c, []string{"S2"})); got["S2"] != catalog.Fail {
		t.Fatalf("wrong pin: %s", got["S2"])
	}
}

func TestUnreachableTargetIsError(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	for id, s := range status(t, Run(Config{Address: addr, Timeout: time.Second}, nil)) {
		if s != catalog.Error {
			t.Errorf("%s = %s, want error", id, s)
		}
	}
}

func FuzzParseKexInit(f *testing.F) {
	seed, _ := buildKexInit([]string{KexMLKEM768X25519}, hostKeyOffer)
	f.Add(seed)
	f.Add([]byte{msgKexInit})
	f.Fuzz(func(t *testing.T, b []byte) { parseKexInit(b) })
}

func TestSplitIgnoresKexGuessMarker(t *testing.T) {
	pq, classical := split([]string{KexMLKEM768X25519, "kexguess2@matt.ucc.asn.au", KexCurve25519})
	if len(pq) != 1 || pq[0] != KexMLKEM768X25519 {
		t.Fatalf("PQ names = %v", pq)
	}
	if len(classical) != 1 || classical[0] != KexCurve25519 {
		t.Fatalf("classical names = %v", classical)
	}
}

func TestKexWithHostKeyOffer(t *testing.T) {
	for _, tc := range []struct {
		algorithm string
		bits      int
	}{
		{"ssh-ed25519", 256},
		{"ecdsa-sha2-nistp256", 256},
		{"rsa-sha2-512", 2048},
	} {
		t.Run(tc.algorithm, func(t *testing.T) {
			addr := fakeServer{kex: []string{KexCurve25519}, hostKey: tc.algorithm}.start(t)
			ex, err := KexWithHostKey(addr, 3*time.Second, []string{KexCurve25519}, tc.algorithm)
			if err != nil || !ex.Verified || ex.HostKeyBits != tc.bits {
				t.Fatalf("exchange = %+v, err = %v", ex, err)
			}
		})
	}
}

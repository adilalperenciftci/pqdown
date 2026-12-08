package sshprobe

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/catalog"
)

// Key exchange names that include a post-quantum KEM.
var pqKex = []string{
	KexMLKEM768X25519,
	"mlkem768nistp256-sha256",
	"mlkem1024nistp384-sha384",
	"sntrup761x25519-sha512",
	"sntrup761x25519-sha512@openssh.com",
}

var classicalOffer = []string{KexCurve25519, KexCurve25519Libsh}

const (
	specTransport = "RFC 4253 section 7"
	specHybrid    = "draft-ietf-sshm-mlkem-hybrid-kex"
	specStrict    = "OpenSSH PROTOCOL section 1.9"
)

// Config controls one SSH run.
type Config struct {
	Address     string
	Timeout     time.Duration
	Interval    time.Duration
	RequirePQ   bool
	Fingerprint string // optional pin, "SHA256:..."
}

func IsPQ(name string) bool { return contains(pqKex, name) }

func isMarker(name string) bool {
	return strings.HasPrefix(name, "kex-strict-") || name == "ext-info-s" || name == "ext-info-c" || name == "kexguess2@matt.ucc.asn.au"
}

func split(kex []string) (pq, classical []string) {
	for _, k := range kex {
		switch {
		case isMarker(k):
		case IsPQ(k):
			pq = append(pq, k)
		default:
			classical = append(classical, k)
		}
	}
	return
}

func reproduce(c Config, id string) string {
	s := "pqdown ssh " + c.Address + " --tests " + id
	if c.RequirePQ {
		s += " --require-pq"
	}
	if c.Fingerprint != "" {
		s += " --host-key " + c.Fingerprint
	}
	return s
}

func attempt(ex Exchange, err error) catalog.Attempt {
	a := catalog.Attempt{Offered: ex.Offered, Shares: []string{}, Selected: ex.Selected, Verified: ex.Verified, Events: []catalog.WireEvent{}}
	if a.Offered == nil {
		a.Offered = []string{}
	}
	if err != nil {
		a.Error = err.Error()
	}
	return a
}

func pinError(c Config, ex Exchange) error {
	if c.Fingerprint != "" && ex.Verified && ex.Fingerprint != c.Fingerprint {
		return fmt.Errorf("host key %s does not match the pinned %s", ex.Fingerprint, c.Fingerprint)
	}
	return nil
}

// Run executes the selected checks in ID order. An empty selection runs all.
func Run(c Config, selected []string) []catalog.Result {
	want := func(id string) bool { return len(selected) == 0 || contains(selected, id) }
	var out []catalog.Result
	inv, invErr := Inventory(c.Address, c.Timeout)
	if want("S1") {
		out = append(out, s1(c, inv, invErr))
	}
	if want("S2") {
		time.Sleep(c.Interval)
		out = append(out, s2(c, inv, invErr))
	}
	if want("S3") {
		time.Sleep(c.Interval)
		out = append(out, s3(c, inv, invErr))
	}
	if want("S4") {
		out = append(out, s4(c, inv, invErr))
	}
	if want("S5") {
		time.Sleep(c.Interval)
		out = append(out, s5(c, inv, invErr))
	}
	return out
}

func s1(c Config, inv Exchange, err error) catalog.Result {
	r := catalog.Result{ID: "S1", Summary: "Advertised key exchange algorithms", Rule: "The server's KEXINIT lists at least one key exchange with a post-quantum KEM.", Spec: specTransport + "; " + specHybrid, Reproduce: reproduce(c, "S1"), Attempts: []catalog.Attempt{attempt(inv, err)}}
	if err != nil {
		r.Status, r.Reason = catalog.Error, "could not read the server KEXINIT: "+err.Error()
		return r
	}
	pq, classical := split(inv.Server.Kex)
	r.Reason = fmt.Sprintf("%s; PQ: %s; classical: %s", inv.ServerBanner, list(pq), list(classical))
	switch {
	case len(pq) > 0:
		r.Status = catalog.Pass
	case c.RequirePQ:
		r.Status = catalog.Fail
	default:
		r.Status = catalog.Warn
	}
	return r
}

func s2(c Config, inv Exchange, invErr error) catalog.Result {
	r := catalog.Result{ID: "S2", Summary: "Verified PQ key exchange", Rule: "A client that offers only " + KexMLKEM768X25519 + " completes the exchange and the host key signature verifies.", Spec: specHybrid, Reproduce: reproduce(c, "S2"), Attempts: []catalog.Attempt{}}
	if invErr != nil {
		r.Status, r.Reason = catalog.Error, "could not read the server KEXINIT: "+invErr.Error()
		return r
	}
	if !contains(inv.Server.Kex, KexMLKEM768X25519) {
		pq, _ := split(inv.Server.Kex)
		r.Status = catalog.NotApplicable
		r.Reason = "server does not advertise " + KexMLKEM768X25519
		if len(pq) > 0 {
			r.Reason += "; advertised but not exercised: " + list(pq)
		}
		return r
	}
	ex, err := Kex(c.Address, c.Timeout, []string{KexMLKEM768X25519})
	if err == nil {
		err = pinError(c, ex)
	}
	r.Attempts = append(r.Attempts, attempt(ex, err))
	if err != nil {
		r.Status, r.Reason = catalog.Fail, "advertised PQ key exchange did not complete: "+err.Error()
		if ex.ServerBanner == "" {
			r.Status, r.Reason = catalog.Error, "could not reach the server: "+err.Error()
		}
		return r
	}
	r.Status = catalog.Pass
	r.Reason = fmt.Sprintf("%s completed; %s host key %s signed the exchange hash", ex.Selected, ex.HostKeyType, ex.Fingerprint)
	return r
}

func s3(c Config, inv Exchange, invErr error) catalog.Result {
	r := catalog.Result{ID: "S3", Summary: "Classical-only client", Rule: "A client that offers no PQ key exchange is refused when policy requires PQ. SSH itself allows the classical exchange.", Spec: specTransport + "; RFC 8731", Reproduce: reproduce(c, "S3"), Attempts: []catalog.Attempt{}}
	if invErr != nil {
		r.Status, r.Reason = catalog.Error, "could not read the server KEXINIT: "+invErr.Error()
		return r
	}
	_, classical := split(inv.Server.Kex)
	ex, err := Kex(c.Address, c.Timeout, classicalOffer)
	if err == nil {
		err = pinError(c, ex)
	}
	r.Attempts = append(r.Attempts, attempt(ex, err))
	var refused *Refused
	switch {
	case err == nil:
		r.Reason = fmt.Sprintf("%s completed without a PQ KEM; %s host key %s signed the exchange hash", ex.Selected, ex.HostKeyType, ex.Fingerprint)
		r.Status = catalog.Warn
		if c.RequirePQ {
			r.Status = catalog.Fail
		}
	case errors.As(err, &refused):
		if len(classical) == 0 {
			r.Status, r.Reason = catalog.Pass, "server refused a client without PQ key exchange: "+err.Error()
			return r
		}
		// The server has classical algorithms this client does not implement.
		r.Reason = "curve25519 refused, but other classical algorithms are advertised and were not exercised: " + list(classical)
		r.Status = catalog.Warn
		if c.RequirePQ {
			r.Status = catalog.Fail
		}
	default:
		r.Status, r.Reason = catalog.Error, "classical exchange was inconclusive: "+err.Error()
	}
	return r
}

func s4(c Config, inv Exchange, err error) catalog.Result {
	r := catalog.Result{ID: "S4", Summary: "Strict key exchange", Rule: "The server advertises " + StrictServer + ", which resets sequence numbers at NEWKEYS and blocks prefix truncation of the first encrypted messages.", Spec: specStrict + "; CVE-2023-48795", Reproduce: reproduce(c, "S4"), Attempts: []catalog.Attempt{attempt(inv, err)}}
	if err != nil {
		r.Status, r.Reason = catalog.Error, "could not read the server KEXINIT: "+err.Error()
		return r
	}
	if contains(inv.Server.Kex, StrictServer) {
		r.Status, r.Reason = catalog.Pass, "server advertises "+StrictServer
		return r
	}
	r.Status = catalog.Warn
	r.Reason = "server does not advertise " + StrictServer + "; exposure depends on the negotiated cipher and MAC"
	return r
}

func s5(c Config, inv Exchange, invErr error) catalog.Result {
	r := catalog.Result{ID: "S5", Summary: "Changed KEXINIT transcript", Rule: "Changing the client's hybrid KEXINIT to classical-only on the wire must invalidate the server's exchange-hash signature checked against the original client bytes.", Spec: "RFC 4253 section 8", Reproduce: reproduce(c, "S5"), Attempts: []catalog.Attempt{}}
	if invErr != nil {
		r.Status, r.Reason = catalog.Error, "could not read the server KEXINIT: "+invErr.Error()
		return r
	}
	if !contains(inv.Server.Kex, KexMLKEM768X25519) || !contains(inv.Server.Kex, KexCurve25519) {
		r.Status, r.Reason = catalog.NotApplicable, "server needs both mlkem768x25519-sha256 and curve25519-sha256 for this controlled change"
		return r
	}
	baseline, baseErr := Kex(c.Address, c.Timeout, []string{KexCurve25519})
	if baseErr == nil {
		baseErr = pinError(c, baseline)
	}
	r.Attempts = append(r.Attempts, attempt(baseline, baseErr))
	if baseErr != nil || !baseline.Verified {
		r.Status, r.Reason = catalog.Error, "normal classical exchange did not verify: "+fmt.Sprint(baseErr)
		return r
	}
	if c.Interval > 0 {
		time.Sleep(c.Interval)
	}
	ex, err := KexWithChangedOffer(c.Address, c.Timeout)
	r.Attempts = append(r.Attempts, attempt(ex, err))
	if ex.Selected != KexCurve25519 {
		r.Status, r.Reason = catalog.Error, "classical method was not selected after the changed offer"
		return r
	}
	if errors.Is(err, ErrHostSignature) {
		r.Status = catalog.Pass
		r.Reason = "server selected curve25519-sha256; its signature failed against the client's original KEXINIT"
		if c.Fingerprint == "" {
			r.Reason += "; host key identity was not pinned"
		}
		return r
	}
	if err == nil && ex.Verified {
		r.Status, r.Reason = catalog.Fail, "changed KEXINIT still produced a verified exchange-hash signature"
		return r
	}
	r.Status, r.Reason = catalog.Error, "changed KEXINIT exchange was inconclusive: "+fmt.Sprint(err)
	return r
}

func list(v []string) string {
	if len(v) == 0 {
		return "none"
	}
	return strings.Join(v, ", ")
}

// Explain returns the description of one SSH check.
func Explain(id string) (string, bool) {
	text, ok := map[string]string{
		"S1": "Read the server's SSH_MSG_KEXINIT and sort its key exchange list into algorithms with a post-quantum KEM and classical ones. Nothing is negotiated; this is the server's own advertisement.",
		"S2": "Offer only mlkem768x25519-sha256, complete the hybrid exchange, and verify the server's signature over the exchange hash with the host key it presents. The connection closes before NEWKEYS and no user authentication is attempted. Other PQ algorithms are reported as advertised but are not exercised.",
		"S3": "Offer only curve25519-sha256 and complete the exchange if the server allows it. A completed exchange shows that a client without PQ support, or one whose offer was reduced before it left the client, still gets a session key with no PQ protection. In SSH the client's order decides the algorithm, so this is a policy observation unless --require-pq is set.",
		"S4": "Check the server's KEXINIT for kex-strict-s-v00@openssh.com. Strict key exchange is the countermeasure to the Terrapin prefix truncation attack on the SSH handshake.",
		"S5": "Change a client KEXINIT from a hybrid plus classical offer to a classical-only offer on the wire. Check the server's exchange-hash signature against the original client bytes. This detects a transcript change when both methods are supported. A trusted host key pin is still needed to establish server identity.",
	}[id]
	return text, ok
}

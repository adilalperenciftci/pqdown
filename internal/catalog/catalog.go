package catalog

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/adilalperenciftci/pqdown/internal/groups"
	"github.com/adilalperenciftci/pqdown/internal/handshake"
)

type Status string

const (
	Pass          Status = "pass"
	Fail          Status = "fail"
	Warn          Status = "warn"
	Info          Status = "info"
	NotApplicable Status = "not-applicable"
	Error         Status = "error"
)

type WireEvent struct {
	Direction   string `json:"direction"`
	MessageType byte   `json:"message_type"`
	Hex         string `json:"hex,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	Redacted    bool   `json:"redacted,omitempty"`
}
type Attempt struct {
	Offered        []string    `json:"offered"`
	Shares         []string    `json:"shares"`
	Selected       string      `json:"selected,omitempty"`
	UsedHRR        bool        `json:"used_hrr"`
	Verified       bool        `json:"verified"`
	Resumed        bool        `json:"resumed"`
	TicketCaptured bool        `json:"ticket_captured"`
	Error          string      `json:"error,omitempty"`
	Events         []WireEvent `json:"events"`
}
type Result struct {
	ID        string    `json:"id"`
	Status    Status    `json:"status"`
	Summary   string    `json:"summary"`
	Rule      string    `json:"rule"`
	Spec      string    `json:"spec"`
	Reason    string    `json:"reason,omitempty"`
	Reproduce string    `json:"reproduce"`
	Attempts  []Attempt `json:"attempts"`
}
type Probe func(offered, shares []uint16) (handshake.Result, error)

var pq = []uint16{groups.X25519MLKEM768, groups.SecP256r1MLKEM768, groups.SecP384r1MLKEM1024, groups.MLKEM768, groups.MLKEM1024}
var mixed = []uint16{groups.X25519MLKEM768, groups.SecP256r1MLKEM768, groups.SecP384r1MLKEM1024, groups.MLKEM768, groups.MLKEM1024, groups.X25519, groups.SecP256r1, groups.SecP384r1}

func names(ids []uint16) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, groups.Name(id))
	}
	return out
}
func attempt(offered, shares []uint16, result handshake.Result, err error) Attempt {
	a := Attempt{Offered: names(offered), Shares: names(shares), Verified: result.Verified, UsedHRR: result.UsedHRR, Resumed: result.Resumed, TicketCaptured: result.Ticket != nil, Events: make([]WireEvent, 0, len(result.Events))}
	if result.Verified {
		a.Selected = groups.Name(result.Group)
	}
	if err != nil {
		a.Error = err.Error()
	}
	for _, ev := range result.Events {
		a.Events = append(a.Events, WireEvent{Direction: ev.Direction, MessageType: ev.Type, Hex: hex.EncodeToString(ev.Bytes), SHA256: ev.SHA256, Redacted: ev.Redacted})
	}
	return a
}
func rejectedGroup(err error) bool {
	var a handshake.AlertError
	return errors.As(err, &a) && (a.Description == 40 || a.Description == 71)
}
func newResult(id, target, summary, rule, spec string) Result {
	return Result{ID: id, Summary: summary, Rule: rule, Spec: spec, Reproduce: fmt.Sprintf("pqdown tls %s --tests %s", target, id), Attempts: []Attempt{}}
}

func RunA(target string, probe Probe, requirePQ bool) []Result {
	return RunASelected(target, probe, requirePQ, nil)
}

func RunASelected(target string, probe Probe, requirePQ bool, selected []string) []Result {
	wanted := make(map[string]bool, len(selected))
	for _, id := range selected {
		wanted[id] = true
	}
	want := func(id string) bool { return len(selected) == 0 || wanted[id] }
	a1 := newResult("A1", target, "Supported key exchange groups", "Pass if at least one PQ group completes with verification. Under --require-pq, fail if none does.", "RFC 9846 4.3.7-4.3.8; RFC 10024 4; draft-ietf-tls-mlkem-11 4")
	accepted := make(map[uint16]bool)
	var unexpected []string
	if want("A1") || want("A5") {
		for _, id := range mixed {
			r, e := probe([]uint16{id}, []uint16{id})
			a1.Attempts = append(a1.Attempts, attempt([]uint16{id}, []uint16{id}, r, e))
			if e == nil && r.Verified && r.Group == id {
				accepted[id] = true
			} else if e == nil || !rejectedGroup(e) {
				unexpected = append(unexpected, groups.Name(id))
			}
		}
	}
	pqAccepted := 0
	for _, id := range pq {
		if accepted[id] {
			pqAccepted++
		}
	}
	switch {
	case len(unexpected) > 0:
		a1.Status = Error
		a1.Reason = "Undecidable probes: " + strings.Join(unexpected, ", ")
	case pqAccepted > 0:
		a1.Status = Pass
		a1.Reason = fmt.Sprintf("%d PQ groups completed", pqAccepted)
	case requirePQ:
		a1.Status = Fail
		a1.Reason = "No PQ group completed"
	default:
		a1.Status = Warn
		a1.Reason = "No PQ group completed"
	}

	a2 := newResult("A2", target, "Server choice with mixed key shares", "Pass when a PQ group is selected. Classical selection is a policy failure only under --require-pq.", "RFC 9846 4.3.8; RFC 10024 4")
	var r handshake.Result
	var e error
	if want("A2") {
		r, e = probe(mixed, mixed)
		a2.Attempts = append(a2.Attempts, attempt(mixed, mixed, r, e))
		switch {
		case e != nil || !r.Verified:
			a2.Status = Error
			a2.Reason = errorReason(e, "handshake incomplete")
		case groups.IsPQ(r.Group):
			a2.Status = Pass
			a2.Reason = "PQ group selected"
		case requirePQ:
			a2.Status = Fail
			a2.Reason = "Classical group selected"
		default:
			a2.Status = Warn
			a2.Reason = "Classical group selected"
		}
	}

	a3 := newResult("A3", target, "PQ offered without a first-flight PQ share", "Pass when the server requests a PQ share with HRR and completes. Classical completion fails only under --require-pq.", "RFC 9846 4.1.4, 4.3.8")
	classical := []uint16{groups.X25519}
	if want("A3") {
		r, e = probe(mixed, classical)
		a3.Attempts = append(a3.Attempts, attempt(mixed, classical, r, e))
		switch {
		case e != nil || !r.Verified:
			a3.Status = Error
			a3.Reason = errorReason(e, "handshake incomplete")
		case groups.IsPQ(r.Group) && r.UsedHRR:
			a3.Status = Pass
			a3.Reason = "HRR requested a PQ share"
		case groups.IsPQ(r.Group):
			a3.Status = Error
			a3.Reason = "PQ selected without HRR or a first-flight share"
		case requirePQ:
			a3.Status = Fail
			a3.Reason = "Classical handshake completed"
		default:
			a3.Status = Warn
			a3.Reason = "Classical handshake completed"
		}
	}

	a4 := newResult("A4", target, "Repeated preference order", "Pass when three identical offers select the same group. Fail for inconsistent selection across those offers.", "RFC 9846 4.3.8")
	var firstSelection uint16
	consistent := true
	if want("A4") {
		for i := 0; i < 3; i++ {
			r, e = probe(mixed, mixed)
			a4.Attempts = append(a4.Attempts, attempt(mixed, mixed, r, e))
			if e != nil || !r.Verified {
				a4.Status = Error
				a4.Reason = errorReason(e, "handshake incomplete")
				continue
			}
			if i == 0 {
				firstSelection = r.Group
			} else if r.Group != firstSelection {
				consistent = false
			}
		}
		if a4.Status != Error {
			if consistent {
				a4.Status = Pass
				a4.Reason = "Same group selected three times"
			} else {
				a4.Status = Fail
				a4.Reason = "Group selection changed across identical offers"
			}
		}
	}

	a5 := newResult("A5", target, "PQ first flight and HRR paths", "Pass when an accepted PQ group also completes after HRR. If the server settles classically, report a policy observation.", "RFC 9846 4.1.4, 4.3.8; RFC 10024 4")
	tested, retired, failed := 0, 0, 0
	if want("A5") {
		for _, id := range pq {
			if !accepted[id] {
				continue
			}
			offered := []uint16{id, groups.X25519}
			r, e = probe(offered, classical)
			a5.Attempts = append(a5.Attempts, attempt(offered, classical, r, e))
			tested++
			if e != nil || !r.Verified {
				failed++
				continue
			}
			if r.Group != id || !r.UsedHRR {
				retired++
			}
		}
		switch {
		case tested == 0:
			a5.Status = NotApplicable
			a5.Reason = "No PQ group accepted a direct first-flight share"
		case failed > 0:
			a5.Status = Error
			a5.Reason = fmt.Sprintf("%d HRR-path probes did not complete", failed)
		case retired > 0 && requirePQ:
			a5.Status = Fail
			a5.Reason = fmt.Sprintf("%d HRR-path probes completed classically", retired)
		case retired > 0:
			a5.Status = Warn
			a5.Reason = fmt.Sprintf("%d HRR-path probes completed classically", retired)
		default:
			a5.Status = Pass
			a5.Reason = "Every tested PQ group completed after HRR"
		}
	}
	all := []Result{a1, a2, a3, a4, a5}
	if requirePQ {
		for i := range all {
			all[i].Reproduce += " --require-pq"
		}
	}
	if len(selected) == 0 {
		return all
	}
	filtered := make([]Result, 0, len(selected))
	for _, result := range all {
		if wanted[result.ID] {
			filtered = append(filtered, result)
		}
	}
	return filtered
}
func errorReason(err error, fallback string) string {
	if err != nil {
		return err.Error()
	}
	return fallback
}

func Explain(id string) (string, bool) {
	text, ok := map[string]string{
		"A1": "Probe each supported group in a separate verified TLS 1.3 handshake. This shows which key exchanges the server accepts. An alert differs from a connection error.",
		"A2": "Offer PQ and classical key shares together, then record the server's verified choice. Classical selection matters to a policy that requires PQ; it is allowed by TLS when the client offered it.",
		"A3": "List PQ groups while sending only a classical share. The server can request a PQ share with HelloRetryRequest or select the available classical share. The result describes its preference.",
		"A4": "Repeat an identical mixed offer three times. Group changes can indicate inconsistent configuration across endpoints; TLS does not require one fixed preference order.",
		"A5": "Compare direct PQ key share acceptance with the HelloRetryRequest path. A missing HRR can reflect server preference for an offered classical share.",
		"B1": "Edit the client's PQ group and key share offer while relaying its ClientHello to the same server. Record whether the server takes a classical path and whether TLS authentication rejects the changed transcript.",
		"B2": "Exercise forged, replayed, and second HelloRetryRequest messages through the client state machine. A forged classical selection must fail authentication, and invalid repeat requests must be rejected.",
		"B3": "Replace the server's selected key exchange group in transit with an unoffered value and check client rejection. Also run a normal mixed offer to record whether the server chooses an available PQ share.",
		"B4": "Establish a verified PQ session, retain its redacted session ticket, and try resumption with psk_ke and psk_dhe_ke while sending no PQ key share. This records fresh-key policy separately from TLS compliance.",
		"B5": "Complete a TLS 1.2 handshake with certificate and Finished verification, then check the ServerHello downgrade marker. A separate TLS 1.3 handshake establishes whether the server is TLS 1.3 capable.",
		"B6": "Apply --require-pq to completed handshakes. Any verified classical-only handshake fails the policy. A classical selection from an offer that contained a classical group is allowed by TLS.",
	}[id]
	return text, ok
}

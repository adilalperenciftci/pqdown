package catalog

import (
	"strings"

	"github.com/adilalperenciftci/pqdown/internal/groups"
)

func RunB6(target string, prior []Result, requirePQ bool) Result {
	r := newResult("B6", target, "Required PQ policy", "Fail under --require-pq if any classical-only handshake completes with verification.", "RFC 9846 4.3.8; local policy")
	if requirePQ {
		r.Reproduce += " --require-pq"
	}
	var source *Result
	for i := range prior {
		if prior[i].ID == "A1" {
			source = &prior[i]
			break
		}
	}
	if source == nil {
		r.Status = Error
		r.Reason = "A1 capability probes were not available"
		return r
	}
	r.Attempts = append(r.Attempts, source.Attempts...)
	var classical []string
	verified := 0
	for _, a := range source.Attempts {
		if !a.Verified {
			continue
		}
		verified++
		if a.Selected == groups.Name(groups.X25519) || a.Selected == groups.Name(groups.SecP256r1) || a.Selected == groups.Name(groups.SecP384r1) {
			classical = append(classical, a.Selected)
		}
	}
	if verified == 0 {
		r.Status = Error
		r.Reason = "No verified handshake was available"
		return r
	}
	if len(classical) == 0 {
		r.Status = Pass
		r.Reason = "No classical-only handshake completed"
		return r
	}
	r.Reason = "Verified classical groups: " + strings.Join(classical, ", ")
	if requirePQ {
		r.Status = Fail
	} else {
		r.Status = Info
	}
	return r
}

package catalog

import (
	"strings"

	"github.com/adilalperenciftci/pqdown/internal/groups"
)

func RunB6(target string, prior []Result, requirePQ bool) Result {
	r := newResult("B6", target, "Required PQ policy", "Fail under --require-pq if a verified TLS 1.3, TLS 1.2, or resumed connection lacks fresh PQ key exchange.", "RFC 9846 4.3.8; local policy")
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
	seen := make(map[string]bool)
	add := func(path string) {
		if !seen[path] {
			classical = append(classical, path)
			seen[path] = true
		}
	}
	verified := 0
	for _, a := range source.Attempts {
		if !a.Verified {
			continue
		}
		verified++
		if a.Selected == groups.Name(groups.X25519) || a.Selected == groups.Name(groups.SecP256r1) || a.Selected == groups.Name(groups.SecP384r1) {
			add("TLS 1.3 " + a.Selected)
		}
	}
	for _, result := range prior {
		switch result.ID {
		case "B4":
			for _, a := range result.Attempts {
				if !a.Verified || isPQName(a.Selected) {
					continue
				}
				add("resumption path " + a.Selected)
				r.Attempts = append(r.Attempts, a)
			}
		case "B5":
			if len(result.Attempts) > 0 && result.Attempts[0].Verified {
				add("TLS 1.2")
				r.Attempts = append(r.Attempts, result.Attempts[0])
			}
		}
	}
	if verified == 0 {
		r.Status = Error
		r.Reason = "No verified handshake was available"
		return r
	}
	if len(classical) == 0 {
		r.Status = Pass
		r.Reason = "No verified connection without fresh PQ key exchange"
		return r
	}
	r.Reason = "Verified paths without fresh PQ: " + strings.Join(classical, ", ")
	if requirePQ {
		r.Status = Fail
	} else {
		r.Status = Info
	}
	return r
}

func isPQName(name string) bool {
	for _, id := range pq {
		if groups.Name(id) == name {
			return true
		}
	}
	return false
}

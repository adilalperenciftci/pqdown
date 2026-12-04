package catalog

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/groups"
	"github.com/adilalperenciftci/pqdown/internal/handshake"
)

func RunB4(target string, cfg handshake.Config, interval time.Duration, requirePQ bool) Result {
	r := newResult("B4", target, "Resumption without a fresh PQ share", "Pass if neither PSK mode completes without fresh PQ key exchange. Acceptance is an observation, or a failure under --require-pq.", "RFC 9846 4.3.9, 4.3.11, 4.6.1, 7.1")
	if requirePQ {
		r.Reproduce += " --require-pq"
	}
	var ticket *handshake.Session
	for _, id := range pq {
		cfg.Groups = []uint16{id}
		cfg.Shares = []uint16{id}
		cfg.CaptureTicket = true
		cfg.Session = nil
		initial, err := handshake.Dial(target, cfg)
		r.Attempts = append(r.Attempts, attempt(cfg.Groups, cfg.Shares, initial, err))
		if err == nil && initial.Verified && initial.Group == id {
			if initial.Ticket == nil {
				r.Status = NotApplicable
				r.Reason = "PQ handshake completed but no session ticket arrived"
				return r
			}
			ticket = initial.Ticket
			break
		}
		if err != nil && !rejectedGroup(err) {
			r.Status = Error
			r.Reason = "PQ session setup: " + err.Error()
			return r
		}
		if interval > 0 {
			time.Sleep(interval)
		}
	}
	if ticket == nil {
		r.Status = NotApplicable
		r.Reason = "No PQ group completed to establish a ticket"
		return r
	}
	var accepted []string
	for _, mode := range []byte{0, 1} {
		if interval > 0 {
			time.Sleep(interval)
		}
		cfg.Groups = []uint16{groups.X25519}
		cfg.Shares = []uint16{}
		if mode == 1 {
			cfg.Shares = []uint16{groups.X25519}
		}
		cfg.CaptureTicket = false
		cfg.Session = ticket
		cfg.PSKMode = mode
		resumed, err := handshake.Dial(target, cfg)
		r.Attempts = append(r.Attempts, attempt(cfg.Groups, cfg.Shares, resumed, err))
		name := "psk_ke"
		if mode == 1 {
			name = "psk_dhe_ke"
		}
		if err != nil {
			var alert handshake.AlertError
			if errors.As(err, &alert) {
				continue
			}
			r.Status = Error
			r.Reason = name + ": " + err.Error()
			return r
		}
		if !resumed.Verified {
			r.Status = Error
			r.Reason = name + ": handshake did not verify"
			return r
		}
		if resumed.Group == 0 || !groups.IsPQ(resumed.Group) {
			kind := "full handshake"
			if resumed.Resumed {
				kind = "PSK resumption"
			}
			accepted = append(accepted, fmt.Sprintf("%s (%s, %s)", name, kind, groups.Name(resumed.Group)))
		}
	}
	if len(accepted) == 0 {
		r.Status = Pass
		r.Reason = "Neither PSK mode completed without fresh PQ key exchange"
		return r
	}
	r.Reason = "No fresh PQ exchange in: " + strings.Join(accepted, ", ")
	if requirePQ {
		r.Status = Fail
	} else {
		r.Status = Warn
	}
	return r
}

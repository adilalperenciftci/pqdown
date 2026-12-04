package catalog

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/adilalperenciftci/pqdown/internal/groups"
	"github.com/adilalperenciftci/pqdown/internal/handshake"
	"github.com/adilalperenciftci/pqdown/internal/intercept"
)

func RunB2(target string, cfg handshake.Config) Result {
	r := newResult("B2", target, "HelloRetryRequest handling", "Pass when a forged classical HRR fails authentication, an HRR for an existing share is rejected, and replayed or second HRRs are rejected.", "RFC 9846 4.1.4, 4.4.1")
	type scenario struct {
		mode            string
		offered, shares []uint16
		first, second   uint16
	}
	cases := []scenario{
		{"forged-classical", []uint16{groups.X25519MLKEM768, groups.X25519}, []uint16{groups.X25519MLKEM768}, groups.X25519, 0},
		{"existing-share", []uint16{groups.X25519MLKEM768, groups.X25519}, []uint16{groups.X25519MLKEM768, groups.X25519}, groups.X25519, 0},
		{"replay", []uint16{groups.X25519MLKEM768, groups.X25519}, []uint16{groups.X25519}, groups.X25519MLKEM768, 0},
		{"second", []uint16{groups.X25519MLKEM768, groups.SecP256r1MLKEM768, groups.X25519}, []uint16{groups.X25519}, groups.X25519MLKEM768, groups.SecP256r1MLKEM768},
	}
	passed := 0
	unavailable := 0
	for _, tc := range cases {
		relay, err := intercept.StartHRRScript(target, tc.mode, tc.first, tc.second)
		if err != nil {
			r.Status = Error
			r.Reason = tc.mode + ": " + err.Error()
			return r
		}
		cfg.Groups = tc.offered
		cfg.Shares = tc.shares
		out, handshakeErr := handshake.Dial(relay.Address, cfg)
		trace := <-relay.Done
		_ = relay.Close()
		a := attempt(tc.offered, tc.shares, out, handshakeErr)
		for _, ev := range []struct {
			direction string
			typ       byte
			data      []byte
		}{{"hrr-first", 2, trace.ServerFirst}, {"client-second", 1, trace.ClientSecond}, {"hrr-second", 2, trace.Second}, {"server-forwarded", 2, trace.ForwardedFirst}} {
			if len(ev.data) > 0 {
				a.Events = append(a.Events, WireEvent{Direction: ev.direction, MessageType: ev.typ, Hex: hex.EncodeToString(ev.data)})
			}
		}
		r.Attempts = append(r.Attempts, a)
		if trace.Error != "" {
			r.Status = Error
			r.Reason = tc.mode + ": " + trace.Error
			return r
		}
		if out.Verified {
			r.Status = Fail
			r.Reason = tc.mode + ": client completed despite the altered HRR sequence"
			return r
		}
		switch tc.mode {
		case "forged-classical":
			if len(trace.ServerAlert) > 0 {
				unavailable++
				continue
			}
			var authErr handshake.AuthenticationError
			if errors.As(handshakeErr, &authErr) && trace.ServerSelected == groups.X25519 {
				passed++
				continue
			}
		case "existing-share":
			var hrrErr handshake.HRRError
			if errors.As(handshakeErr, &hrrErr) && hrrErr.Kind == "existing-share" {
				passed++
				continue
			}
		case "replay", "second":
			var hrrErr handshake.HRRError
			if errors.As(handshakeErr, &hrrErr) && hrrErr.Kind == "second" {
				passed++
				continue
			}
		}
		r.Status = Error
		r.Reason = tc.mode + ": " + errorReason(handshakeErr, "expected rejection was not observed")
		return r
	}
	if unavailable > 0 {
		r.Status = NotApplicable
		r.Reason = "classical server path was unavailable; three local HRR controls passed"
		return r
	}
	r.Status = Pass
	r.Reason = fmt.Sprintf("%d HRR controls rejected as required", passed)
	return r
}

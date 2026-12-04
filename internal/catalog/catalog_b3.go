package catalog

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/adilalperenciftci/pqdown/internal/groups"
	"github.com/adilalperenciftci/pqdown/internal/handshake"
	"github.com/adilalperenciftci/pqdown/internal/intercept"
)

func RunB3(target string, cfg handshake.Config, probe Probe, requirePQ bool) Result {
	r := newResult("B3", target, "Selected group consistency", "Pass if the client rejects a selected group absent from its offer and the normal mixed offer selects PQ. Classical selection is a policy failure only under --require-pq.", "RFC 9846 4.1.3, 4.3.7-4.3.8")
	if requirePQ {
		r.Reproduce += " --require-pq"
	}
	relay, err := intercept.StartWithServerMutation(target, nil, func(raw []byte) ([]byte, error) { return intercept.RewriteServerGroup(raw, 0x3333) })
	if err != nil {
		r.Status = Error
		r.Reason = err.Error()
		return r
	}
	defer relay.Close()
	cfg.Groups = append([]uint16(nil), mixed...)
	cfg.Shares = append([]uint16(nil), mixed...)
	forged, forgedErr := handshake.Dial(relay.Address, cfg)
	trace := <-relay.Done
	a := attempt(mixed, mixed, forged, forgedErr)
	if len(trace.ServerFirst) > 0 {
		a.Events = append(a.Events, WireEvent{Direction: "server-original", MessageType: 2, Hex: hex.EncodeToString(trace.ServerFirst)})
	}
	if len(trace.ForwardedFirst) > 0 {
		a.Events = append(a.Events, WireEvent{Direction: "client-forwarded", MessageType: 2, Hex: hex.EncodeToString(trace.ForwardedFirst)})
	}
	r.Attempts = append(r.Attempts, a)
	if trace.Error != "" {
		r.Status = Error
		r.Reason = trace.Error
		return r
	}
	if len(trace.ServerAlert) > 0 {
		r.Status = NotApplicable
		r.Reason = fmt.Sprintf("server rejected the mixed offer with alert %x", trace.ServerAlert)
		return r
	}
	if forged.Verified {
		r.Status = Fail
		r.Reason = "client completed after server group was replaced with an unoffered value"
		return r
	}
	var selectionErr handshake.SelectionError
	if !errors.As(forgedErr, &selectionErr) {
		r.Status = Error
		r.Reason = errorReason(forgedErr, "client rejection was not attributable to group selection")
		return r
	}
	normal, normalErr := probe(mixed, mixed)
	r.Attempts = append(r.Attempts, attempt(mixed, mixed, normal, normalErr))
	if normalErr != nil || !normal.Verified {
		r.Status = Error
		r.Reason = errorReason(normalErr, "normal mixed handshake incomplete")
		return r
	}
	if groups.IsPQ(normal.Group) {
		r.Status = Pass
		r.Reason = "unoffered group rejected; normal offer selected PQ"
		return r
	}
	r.Reason = "unoffered group rejected; normal offer selected " + groups.Name(normal.Group)
	if requirePQ {
		r.Status = Fail
	} else {
		r.Status = Warn
	}
	return r
}

package catalog

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/adilalperenciftci/pqdown/internal/groups"
	"github.com/adilalperenciftci/pqdown/internal/handshake"
	"github.com/adilalperenciftci/pqdown/internal/intercept"
)

func RunB1(target string, cfg handshake.Config) Result {
	r := newResult("B1", target, "PQ offer stripped in transit", "Pass when the server takes a classical path but the original client rejects the edited flight through TLS authentication. Fail if that client completes.", "RFC 9846 4.4.1, 4.4.4, 7.1")
	relay, err := intercept.Start(target, intercept.StripPQClientHello)
	if err != nil {
		r.Status = Error
		r.Reason = err.Error()
		return r
	}
	defer relay.Close()
	cfg.Groups = append([]uint16(nil), mixed...)
	cfg.Shares = append([]uint16(nil), mixed...)
	result, handshakeErr := handshake.Dial(relay.Address, cfg)
	trace := <-relay.Done
	a := attempt(mixed, mixed, result, handshakeErr)
	if len(trace.Original) > 0 {
		a.Events = append(a.Events, WireEvent{Direction: "client-original", MessageType: 1, Hex: hex.EncodeToString(trace.Original)})
	}
	if len(trace.Edited) > 0 {
		a.Events = append(a.Events, WireEvent{Direction: "server-forwarded", MessageType: 1, Hex: hex.EncodeToString(trace.Edited)})
	}
	if len(trace.ServerFirst) > 0 {
		a.Events = append(a.Events, WireEvent{Direction: "server-first", MessageType: 2, Hex: hex.EncodeToString(trace.ServerFirst)})
	}
	r.Attempts = append(r.Attempts, a)
	if trace.Error != "" {
		r.Status = Error
		r.Reason = trace.Error
		return r
	}
	if len(trace.ServerAlert) > 0 {
		r.Status = NotApplicable
		r.Reason = fmt.Sprintf("server rejected the edited offer with alert %x", trace.ServerAlert)
		return r
	}
	if trace.ServerSelected == 0 {
		r.Status = Error
		r.Reason = "server selection was not observable"
		return r
	}
	if groups.IsPQ(trace.ServerSelected) {
		r.Status = Error
		r.Reason = "server selected a PQ group absent from the edited offer"
		return r
	}
	if result.Verified {
		r.Status = Fail
		r.Reason = "client completed after its PQ offer was edited"
		return r
	}
	var authErr handshake.AuthenticationError
	if errors.As(handshakeErr, &authErr) {
		r.Status = Pass
		r.Reason = fmt.Sprintf("server chose %s; client rejected at %s authentication", groups.Name(trace.ServerSelected), authErr.Stage)
		return r
	}
	r.Status = Error
	r.Reason = errorReason(handshakeErr, "client did not complete and rejection reason is unknown")
	return r
}

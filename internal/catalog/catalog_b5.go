package catalog

import (
	"encoding/hex"
	"errors"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/groups"
	"github.com/adilalperenciftci/pqdown/internal/handshake"
)

func RunB5(target string, cfg handshake.Config, interval time.Duration, requirePQ bool) Result {
	r := newResult("B5", target, "TLS 1.2 acceptance and downgrade marker", "Pass when TLS 1.2 is rejected. If TLS 1.2 completes, require the downgrade marker from a TLS 1.3-capable server. TLS 1.2 acceptance fails only under --require-pq.", "RFC 9846 4.1.3, Appendix D.1")
	if requirePQ {
		r.Reproduce += " --require-pq"
	}
	legacy, err := handshake.DialTLS12(target, cfg)
	a := Attempt{Offered: []string{"TLS1.2"}, Shares: []string{"x25519", "secp256r1", "secp384r1"}, Selected: groups.Name(legacy.Group), Verified: legacy.Verified, Events: []WireEvent{}}
	if err != nil {
		a.Error = err.Error()
	}
	for _, ev := range legacy.Events {
		a.Events = append(a.Events, WireEvent{Direction: ev.Direction, MessageType: ev.Type, Hex: hex.EncodeToString(ev.Bytes)})
	}
	r.Attempts = append(r.Attempts, a)
	if err != nil {
		var alert handshake.AlertError
		if errors.As(err, &alert) && alert.Description == 70 {
			r.Status = Pass
			r.Reason = "TLS 1.2 rejected with protocol_version alert"
			return r
		}
		if errors.As(err, &alert) && alert.Description == 40 {
			r.Status = Pass
			r.Reason = "TLS 1.2 rejected with handshake_failure alert"
			return r
		}
		r.Status = Error
		r.Reason = "TLS 1.2 probe: " + err.Error()
		return r
	}
	if !legacy.Verified {
		r.Status = Error
		r.Reason = "TLS 1.2 handshake did not verify"
		return r
	}
	if interval > 0 {
		time.Sleep(interval)
	}
	cfg.Groups = []uint16{groups.X25519}
	cfg.Shares = []uint16{groups.X25519}
	cfg.Session = nil
	cfg.CaptureTicket = false
	modern, modernErr := handshake.Dial(target, cfg)
	r.Attempts = append(r.Attempts, attempt(cfg.Groups, cfg.Shares, modern, modernErr))
	if modernErr == nil && modern.Verified && !legacy.DowngradeSentinel {
		r.Status = Fail
		r.Reason = "TLS 1.3-capable server completed TLS 1.2 without the required downgrade marker"
		return r
	}
	if requirePQ {
		r.Status = Fail
		r.Reason = "verified TLS 1.2 handshake completed"
		if legacy.DowngradeSentinel {
			r.Reason += " with downgrade marker"
		}
		return r
	}
	if modernErr == nil && modern.Verified {
		r.Status = Warn
		r.Reason = "TLS 1.2 completed; downgrade marker present"
		return r
	}
	r.Status = Info
	r.Reason = "TLS 1.2 completed; TLS 1.3 capability was not verified"
	if legacy.DowngradeSentinel {
		r.Reason += "; marker present"
	}
	return r
}

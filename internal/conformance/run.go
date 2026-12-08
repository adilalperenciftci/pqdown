package conformance

import (
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/groups"
	"github.com/adilalperenciftci/pqdown/internal/handshake"
	"github.com/adilalperenciftci/pqdown/internal/wire"
)

type Result struct {
	ID                      string `json:"id"`
	Group                   string `json:"group"`
	Variant                 string `json:"variant"`
	Status                  string `json:"status"`
	Rule                    string `json:"rule"`
	SourceURL               string `json:"source_url"`
	Reason                  string `json:"reason"`
	SentClientHelloHex      string `json:"sent_client_hello_hex,omitempty"`
	ReceivedServerHelloHex  string `json:"received_server_hello_hex,omitempty"`
	EncryptedFlightObserved bool   `json:"encrypted_flight_observed"`
}

type Config struct {
	Address    string
	ServerName string
	Roots      *x509.CertPool
	Insecure   bool
	Timeout    time.Duration
	Interval   time.Duration
	Groups     []uint16
	Checks     []string
}

type testCase struct {
	id, variant  string
	value        any
	rule, source string
}

func casesFor(group uint16) []testCase {
	layout, err := shareLayout(group)
	if err != nil {
		return nil
	}
	coefficients := (layout.kemBytes - 32) * 2 / 3
	c := []testCase{
		{"C1", "coefficient-0", 0, "ML-KEM.Encaps shall not be run with an encapsulation key that has not been checked as above.", "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=41"},
		{"C1", "coefficient-middle", coefficients / 2, "ML-KEM.Encaps shall not be run with an encapsulation key that has not been checked as above.", "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=41"},
		{"C1", "coefficient-last", coefficients - 1, "ML-KEM.Encaps shall not be run with an encapsulation key that has not been checked as above.", "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=41"},
		{"C2", "short", "short", "If ek is not an array of bytes of length 384k + 32, then input checking failed.", "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=41"},
		{"C2", "long", "long", "If ek is not an array of bytes of length 384k + 32, then input checking failed.", "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=41"},
		{"C5", "share-not-listed", nil, "Servers MAY check for violations of these rules and abort the handshake with an illegal_parameter alert if one is violated.", "https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.8"},
		{"C6", "duplicate-share", nil, "Servers MAY check for violations of these rules and abort the handshake with an illegal_parameter alert if one is violated.", "https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.8"},
		{"C7", "retry-random-changed", nil, "In that case, the client MUST send the same ClientHello without modification, except as follows:", "https://www.rfc-editor.org/rfc/rfc8446.html#section-4.1.2"},
	}
	if group == groups.X25519MLKEM768 {
		c = append(c, testCase{"C3", "zero", "zero", "Implementations MUST check whether the computed Diffie-Hellman shared secret is the all-zero value and abort if so.", "https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.8.2"})
	}
	if group == groups.SecP256r1MLKEM768 || group == groups.SecP384r1MLKEM1024 {
		rule := "Peers MUST validate each other's public value Q by ensuring that the point is a valid point on the elliptic curve."
		source := "https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.8.2"
		c = append(c, testCase{"C4", "off_curve", "off_curve", rule, source}, testCase{"C4", "infinity", "infinity", rule, source})
	}
	return c
}

func RunTLS(cfg Config) []Result {
	out := []Result{}
	want := func(id string) bool {
		for _, candidate := range cfg.Checks {
			if candidate == id {
				return true
			}
		}
		return false
	}
	for _, group := range cfg.Groups {
		var cases []testCase
		for _, c := range casesFor(group) {
			if want(c.id) {
				cases = append(cases, c)
			}
		}
		if len(cases) == 0 {
			continue
		}
		base := handshake.Config{ServerName: cfg.ServerName, RootCAs: cfg.Roots, SkipCertificateChainVerification: cfg.Insecure, Timeout: cfg.Timeout, Groups: []uint16{group}, Shares: []uint16{group}}
		baseline, baselineErr := handshake.Dial(cfg.Address, base)
		if baselineErr != nil || !baseline.Verified {
			status := "inconclusive"
			var alert handshake.AlertError
			if errors.As(baselineErr, &alert) && alert.Level == 2 {
				status = "not-supported"
			}
			for _, c := range cases {
				out = append(out, Result{ID: c.id, Group: groups.Name(group), Variant: c.variant, Status: status, Rule: c.rule, SourceURL: c.source, Reason: fmt.Sprintf("valid baseline did not complete: %v", baselineErr)})
			}
			continue
		}
		for _, c := range cases {
			if cfg.Interval > 0 {
				time.Sleep(cfg.Interval)
			}
			probe := base
			current := c
			if c.id == "C7" {
				probe.Groups = []uint16{group, groups.X25519}
				probe.Shares = []uint16{groups.X25519}
				retryBase, retryErr := handshake.Dial(cfg.Address, probe)
				if retryErr != nil || !retryBase.Verified || !retryBase.UsedHRR {
					out = append(out, Result{ID: c.id, Group: groups.Name(group), Variant: c.variant, Status: "not-supported", Rule: c.rule, SourceURL: c.source, Reason: fmt.Sprintf("valid HelloRetryRequest baseline unavailable: %v", retryErr)})
					continue
				}
				probe.EditRetryHello = func(h *wire.ClientHello) error { h.Random[0] ^= 1; return nil }
			} else {
				probe.EditHello = func(h *wire.ClientHello) error {
					if current.id == "C5" || current.id == "C6" {
						return mutateOfferRule(h, group, current.id)
					}
					return mutateShare(h, group, current.id, current.value)
				}
			}
			got, err := handshake.Dial(cfg.Address, probe)
			r := Result{ID: c.id, Group: groups.Name(group), Variant: c.variant, Status: classify(got, err), Rule: c.rule, SourceURL: c.source, EncryptedFlightObserved: got.EncryptedFlightObserved}
			if c.id == "C5" || c.id == "C6" {
				r.Status = "unspecified"
			}
			if c.id == "C7" {
				sentHellos := 0
				for _, ev := range got.Events {
					if ev.Direction == "sent" && ev.Type == 1 {
						sentHellos++
					}
				}
				if sentHellos == 2 {
					r.Status = "unspecified"
				} else {
					r.Status = "inconclusive"
				}
			}
			if err != nil {
				r.Reason = err.Error()
			} else {
				r.Reason = "mutated exchange completed"
			}
			for _, ev := range got.Events {
				if ev.Direction == "sent" && ev.Type == 1 {
					r.SentClientHelloHex = hex.EncodeToString(ev.Bytes)
				}
				if ev.Direction == "received" && ev.Type == 2 {
					r.ReceivedServerHelloHex = hex.EncodeToString(ev.Bytes)
				}
			}
			out = append(out, r)
		}
	}
	return out
}

func classify(result handshake.Result, err error) string {
	if result.Verified || result.EncryptedFlightObserved {
		return "fail"
	}
	if err == nil {
		return "inconclusive"
	}
	text := strings.ToLower(err.Error())
	if strings.Contains(text, "timeout") || strings.Contains(text, "deadline exceeded") {
		return "inconclusive"
	}
	for _, ev := range result.Events {
		if ev.Direction == "received" && ev.Type == 2 {
			return "inconclusive"
		}
	}
	var alert handshake.AlertError
	if errors.As(err, &alert) && alert.Level == 2 {
		return "pass"
	}
	if errors.Is(err, io.EOF) || strings.Contains(text, "connection reset") || strings.Contains(text, "closed") {
		return "pass"
	}
	return "inconclusive"
}

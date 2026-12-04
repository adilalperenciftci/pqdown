package report

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/catalog"
)

const ToolVersion = "0.1.0"

type Report struct {
	SchemaVersion string            `json:"schema_version"`
	ToolVersion   string            `json:"tool_version"`
	SpecVersions  map[string]string `json:"spec_versions"`
	Target        string            `json:"target"`
	Time          time.Time         `json:"time"`
	Results       []catalog.Result  `json:"results"`
	Grade         string            `json:"grade"`
}

func New(target string, results []catalog.Result, at time.Time) Report {
	return Report{SchemaVersion: "1", ToolVersion: ToolVersion, SpecVersions: map[string]string{"tls": "RFC 9846", "tls_baseline": "RFC 8446", "hybrid_design": "RFC 9954", "hybrid_groups": "RFC 10024", "mlkem": "FIPS 203", "tls_mlkem": "draft-ietf-tls-mlkem-11"}, Target: target, Time: at.UTC(), Results: results, Grade: Grade(results)}
}
func Grade(results []catalog.Result) string {
	hasWarn, hasFail, hasError := false, false, false
	for _, r := range results {
		switch r.Status {
		case catalog.Warn:
			hasWarn = true
		case catalog.Fail:
			hasFail = true
		case catalog.Error:
			hasError = true
		}
	}
	if hasError {
		return "inconclusive"
	}
	if hasFail {
		return "fail"
	}
	if hasWarn {
		return "mixed"
	}
	return "pass"
}
func ExitCode(results []catalog.Result) int {
	hasFail := false
	for _, r := range results {
		if r.Status == catalog.Error {
			return 2
		}
		if r.Status == catalog.Fail {
			hasFail = true
		}
	}
	if hasFail {
		return 1
	}
	return 0
}
func WriteJSON(w io.Writer, r Report) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(r)
}
func WriteHuman(w io.Writer, r Report) error {
	if _, err := fmt.Fprintln(w, "Authorized systems only. Handshake probes can affect server logs."); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Target: %s\nTime: %s\nVersion: %s\n", r.Target, r.Time.Format(time.RFC3339), r.ToolVersion); err != nil {
		return err
	}
	for _, result := range r.Results {
		if _, err := fmt.Fprintf(w, "%-3s %-14s %s\n", result.ID, result.Status, result.Summary); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "Grade: %s\n", r.Grade); err != nil {
		return err
	}
	for _, result := range r.Results {
		if result.Status == catalog.Pass {
			continue
		}
		if _, err := fmt.Fprintf(w, "\n%s: %s\nRule: %s\nSpec: %s\nReproduce: %s\n", result.ID, result.Reason, result.Rule, result.Spec, result.Reproduce); err != nil {
			return err
		}
		for i, a := range result.Attempts {
			if _, err := fmt.Fprintf(w, "Attempt %d: offered=%v shares=%v selected=%s verified=%t hrr=%t error=%s\n", i+1, a.Offered, a.Shares, a.Selected, a.Verified, a.UsedHRR, a.Error); err != nil {
				return err
			}
			for _, e := range a.Events {
				if e.Redacted {
					if _, err := fmt.Fprintf(w, "  %s type=%d redacted sha256=%s\n", e.Direction, e.MessageType, e.SHA256); err != nil {
						return err
					}
					continue
				}
				if _, err := fmt.Fprintf(w, "  %s type=%d bytes=%s\n", e.Direction, e.MessageType, e.Hex); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

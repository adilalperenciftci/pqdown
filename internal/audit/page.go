package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

type Certificate struct {
	Position           int    `json:"position"`
	Subject            string `json:"subject"`
	PublicKey          string `json:"public_key"`
	Bits               int    `json:"bits,omitempty"`
	KeyBytes           int    `json:"key_bytes,omitempty"`
	SignatureAlgorithm string `json:"signature_algorithm"`
	IsCA               bool   `json:"is_ca"`
}

type HostKey struct {
	Algorithm   string `json:"algorithm"`
	KeyType     string `json:"key_type,omitempty"`
	Bits        int    `json:"bits,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Verified    bool   `json:"verified"`
	Error       string `json:"error,omitempty"`
}

type Inventory struct {
	AcceptedPQ               []string      `json:"accepted_pq"`
	AcceptedClassical        []string      `json:"accepted_classical"`
	AdvertisedKEX            []string      `json:"advertised_kex,omitempty"`
	Preferred                string        `json:"preferred,omitempty"`
	Certificates             []Certificate `json:"presented_certificates,omitempty"`
	HostKeys                 []HostKey     `json:"host_keys,omitempty"`
	HandshakeSignature       string        `json:"handshake_signature,omitempty"`
	AcceptedSignatures       string        `json:"accepted_signature_schemes"`
	SignatureSchemesAccepted []string      `json:"signature_schemes_accepted,omitempty"`
	SignatureSchemesTested   []string      `json:"signature_schemes_tested,omitempty"`
	TLS12                    string        `json:"tls_1_2,omitempty"`
	TLS12KEX                 string        `json:"tls_1_2_key_exchange,omitempty"`
	TLS11                    string        `json:"tls_1_1,omitempty"`
	TLS11KEX                 string        `json:"tls_1_1_key_exchange,omitempty"`
	TLS10                    string        `json:"tls_1_0,omitempty"`
	TLS10KEX                 string        `json:"tls_1_0_key_exchange,omitempty"`
	CertificateNote          string        `json:"certificate_note,omitempty"`
	Notes                    []string      `json:"notes,omitempty"`
}

type Finding struct {
	Level       string `json:"level"`
	Observation string `json:"observation"`
	PolicyLine  string `json:"policy_line"`
	SourceURL   string `json:"source_url"`
	Change      string `json:"change"`
}

type Page struct {
	SchemaVersion string    `json:"schema_version"`
	ToolVersion   string    `json:"tool_version"`
	Target        string    `json:"target"`
	Protocol      string    `json:"protocol"`
	Time          time.Time `json:"time"`
	Policy        Policy    `json:"policy"`
	Inventory     Inventory `json:"inventory"`
	Findings      []Finding `json:"findings"`
	Remediation   []Recipe  `json:"remediation,omitempty"`
	Grade         string    `json:"grade"`
	Error         string    `json:"error,omitempty"`
}

func NewPage(version, target, protocol string, at time.Time, policy Policy, inv Inventory, probeErr error) Page {
	if inv.AcceptedPQ == nil {
		inv.AcceptedPQ = []string{}
	}
	if inv.AcceptedClassical == nil {
		inv.AcceptedClassical = []string{}
	}
	if inv.AcceptedSignatures == "" {
		inv.AcceptedSignatures = "not enumerated"
	}
	p := Page{SchemaVersion: "1", ToolVersion: version, Target: target, Protocol: protocol, Time: at.UTC(), Policy: policy, Inventory: inv, Findings: []Finding{}, Grade: "pass"}
	if probeErr != nil {
		if errors.Is(probeErr, ErrPinMismatch) {
			p.Grade = "fail"
			p.Findings = append(p.Findings, Finding{Level: "fail", Observation: probeErr.Error(), PolicyLine: "user-supplied --host-key pin", Change: "Check the expected fingerprint and the endpoint identity."})
			return p
		}
		p.Error = probeErr.Error()
		p.Grade = "inconclusive"
		return p
	}
	add := func(level, observation, line, source, change string) {
		p.Findings = append(p.Findings, Finding{Level: level, Observation: observation, PolicyLine: line, SourceURL: source, Change: change})
	}
	line := policy.Quotes[0]
	if policy.WarnWithoutPQ && len(inv.AcceptedPQ) == 0 {
		add("warn", "No post-quantum key exchange completed in the supported probe set.", line, policy.SourceURL, "Enable a supported post-quantum key exchange and retest.")
	}
	if policy.WarnClassicalPreferred && inv.Preferred != "" && !isPQ(inv.Preferred) {
		add("warn", "A mixed offer selected "+inv.Preferred+".", line, policy.SourceURL, "Prefer a supported post-quantum group in the server configuration.")
	}
	if len(policy.RequireKEX) != 0 && !containsAny(inv.AcceptedPQ, policy.RequireKEX) {
		add("fail", "No required key exchange completed: "+strings.Join(policy.RequireKEX, ", ")+".", line, policy.SourceURL, "Upgrade the endpoint to a protocol implementation with the required key exchange.")
	}
	if len(policy.RequireAuth) != 0 {
		var auth []string
		for _, c := range inv.Certificates {
			auth = append(auth, c.PublicKey)
		}
		for _, h := range inv.HostKeys {
			if h.Verified {
				auth = append(auth, h.KeyType)
			}
		}
		if !containsAny(auth, policy.RequireAuth) {
			authLine := line
			if len(policy.Quotes) > 1 {
				authLine = policy.Quotes[1]
			}
			add("fail", "No required authentication key was observed: "+strings.Join(policy.RequireAuth, ", ")+".", authLine, policy.SourceURL, "Use an approved certificate or host key when the protocol supports it.")
		}
	}
	if protocol == "tls" && policy.MinTLSVersion == "1.3" && inv.TLS12 == "accepted" {
		quote := line
		if len(policy.Quotes) > 1 {
			quote = policy.Quotes[1]
		}
		add("warn", "A verified TLS 1.2 handshake completed.", quote, policy.SourceURL, "Disable TLS 1.2 after confirming client compatibility.")
	}
	inventoryPolicy := policy
	if policy.Name == "baseline" {
		if nsa, err := LoadPolicy("nsa-2026-12"); err == nil {
			inventoryPolicy = nsa
		}
	}
	if len(inventoryPolicy.InventoryAlgorithms) != 0 {
		for _, name := range inv.AcceptedClassical {
			if inventoryMatch(name, inventoryPolicy.InventoryAlgorithms) {
				add("info", "Classical key exchange "+name+" completed.", inventoryPolicy.Quotes[0], inventoryPolicy.SourceURL, "Inventory this path and prioritize it according to data lifetime and exposure.")
			}
		}
		for _, cert := range inv.Certificates {
			if inventoryMatch(cert.PublicKey, inventoryPolicy.InventoryAlgorithms) {
				add("info", fmt.Sprintf("Presented certificate %d uses %s.", cert.Position, cert.PublicKey), inventoryPolicy.Quotes[0], inventoryPolicy.SourceURL, "Review the certificate chain and reissue it when an approved replacement is available.")
			}
		}
		for _, h := range inv.HostKeys {
			if h.Verified && inventoryMatch(h.KeyType, inventoryPolicy.InventoryAlgorithms) {
				add("info", "Verified SSH host key "+h.Algorithm+" uses "+h.KeyType+".", inventoryPolicy.Quotes[0], inventoryPolicy.SourceURL, "Inventory host keys and plan supported replacements.")
			}
		}
	}
	for _, cert := range inv.Certificates {
		if cert.IsCA && isP256(cert.PublicKey) {
			add("info", fmt.Sprintf("Presented CA certificate %d has a P-256 key; Chrome announced a 2027-03-15 CA-key trust change.", cert.Position), "Chrome intends to stop trusting CA keys using ECDSA P-256 (secp256r1).", "https://blog.google/security/keeping-https-connections-safe-in-chrome/", "Ask the CA for its migration plan; this does not imply the leaf key is affected.")
		}
	}
	sort.SliceStable(p.Findings, func(i, j int) bool { return rank(p.Findings[i].Level) < rank(p.Findings[j].Level) })
	p.Remediation = testedRemediation(policy, protocol, inv)
	for _, f := range p.Findings {
		if f.Level == "fail" {
			p.Grade = "fail"
			break
		}
		if f.Level == "warn" && p.Grade == "pass" {
			p.Grade = "mixed"
		}
	}
	return p
}

func normalize(s string) string {
	s = strings.ToLower(s)
	s = strings.NewReplacer("-", "", "_", "", " ", "").Replace(s)
	return s
}
func containsAny(values, patterns []string) bool {
	for _, v := range values {
		for _, pattern := range patterns {
			if strings.Contains(normalize(v), normalize(pattern)) {
				return true
			}
		}
	}
	return false
}
func isPQ(name string) bool {
	n := normalize(name)
	return strings.Contains(n, "mlkem") || strings.Contains(n, "sntrup")
}
func isP256(name string) bool {
	n := normalize(name)
	return strings.Contains(n, "p256") || strings.Contains(n, "secp256r1") || strings.Contains(n, "nistp256")
}
func onInventoryList(name string) bool {
	nsa, err := LoadPolicy("nsa-2026-12")
	return err == nil && inventoryMatch(name, nsa.InventoryAlgorithms)
}
func inventoryMatch(name string, patterns []string) bool {
	n := normalize(name)
	for _, pattern := range patterns {
		p := normalize(pattern)
		switch p {
		case "x25519":
			if strings.Contains(n, "x25519") || strings.Contains(n, "curve25519") {
				return true
			}
		case "p256":
			if isP256(name) {
				return true
			}
		case "dsa":
			if n == "dsa" || n == "sshdss" {
				return true
			}
		case "deprecateddiffiehellman":
			if strings.Contains(n, "diffiehellmangroup1") || strings.Contains(n, "diffiehellmangroup14") {
				return true
			}
		default:
			if p != "" && strings.Contains(n, p) {
				return true
			}
		}
	}
	return false
}
func rank(level string) int {
	switch level {
	case "fail":
		return 0
	case "warn":
		return 1
	default:
		return 2
	}
}
func ExitCode(p Page) int {
	switch p.Grade {
	case "inconclusive":
		return 2
	case "fail":
		return 1
	default:
		return 0
	}
}
func WriteJSON(w io.Writer, p Page) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(p)
}
func WriteHuman(w io.Writer, p Page) error {
	if _, err := fmt.Fprintln(w, "Authorized systems only. Handshake probes can affect server logs."); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Target: %s (%s)\nPolicy: %s (%s) %s\nVersion: %s\n", p.Target, p.Protocol, p.Policy.Name, p.Policy.Date, p.Policy.SourceURL, p.ToolVersion); err != nil {
		return err
	}
	if p.Policy.Name == "baseline" {
		if _, err := fmt.Fprintln(w, "NSA December 2026 inventory observations are informational; affected algorithms are not confirmed."); err != nil {
			return err
		}
	}
	if p.Error != "" {
		_, err := fmt.Fprintf(w, "Grade: inconclusive\nReason: %s\n", p.Error)
		return err
	}
	if _, err := fmt.Fprintf(w, "Key exchange: PQ completed %s; classical completed %s\n", list(p.Inventory.AcceptedPQ), list(p.Inventory.AcceptedClassical)); err != nil {
		return err
	}
	if p.Inventory.Preferred != "" {
		if _, err := fmt.Fprintf(w, "Mixed-offer choice: %s\n", p.Inventory.Preferred); err != nil {
			return err
		}
	}
	for _, c := range p.Inventory.Certificates {
		size := fmt.Sprintf("%d bits", c.Bits)
		if c.KeyBytes != 0 {
			size = fmt.Sprintf("%d-byte public key", c.KeyBytes)
		}
		if _, err := fmt.Fprintf(w, "Certificate %d: %s, %s %s, signed with %s, CA=%t\n", c.Position, c.Subject, c.PublicKey, size, c.SignatureAlgorithm, c.IsCA); err != nil {
			return err
		}
	}
	for _, h := range p.Inventory.HostKeys {
		if _, err := fmt.Fprintf(w, "Host key %s: %s %d bits, verified=%t\n", h.Algorithm, h.KeyType, h.Bits, h.Verified); err != nil {
			return err
		}
	}
	if p.Protocol == "tls" {
		if _, err := fmt.Fprintf(w, "TLS 1.2: %s; TLS 1.1: %s; TLS 1.0: %s\n", p.Inventory.TLS12, p.Inventory.TLS11, p.Inventory.TLS10); err != nil {
			return err
		}
		for _, legacy := range []struct{ version, kex string }{{"1.2", p.Inventory.TLS12KEX}, {"1.1", p.Inventory.TLS11KEX}, {"1.0", p.Inventory.TLS10KEX}} {
			if legacy.kex != "" {
				if _, err := fmt.Fprintf(w, "TLS %s key exchange: %s\n", legacy.version, legacy.kex); err != nil {
					return err
				}
			}
		}
	}
	if p.Inventory.HandshakeSignature != "" {
		if _, err := fmt.Fprintf(w, "Handshake signature: %s\n", p.Inventory.HandshakeSignature); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "Accepted signature schemes: %s\n", p.Inventory.AcceptedSignatures); err != nil {
		return err
	}
	for _, note := range p.Inventory.Notes {
		if _, err := fmt.Fprintf(w, "Note: %s\n", note); err != nil {
			return err
		}
	}
	if p.Inventory.CertificateNote != "" {
		if _, err := fmt.Fprintf(w, "Certificate: %s\n", p.Inventory.CertificateNote); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "Grade: %s\n", p.Grade); err != nil {
		return err
	}
	for _, f := range p.Findings {
		if _, err := fmt.Fprintf(w, "%s: %s\n  Policy: %s (%s)\n  Change: %s\n", f.Level, f.Observation, f.PolicyLine, f.SourceURL, f.Change); err != nil {
			return err
		}
	}
	if len(p.Remediation) != 0 {
		if _, err := fmt.Fprintln(w, "Remediation examples tested in the farm (adapt to your deployment):"); err != nil {
			return err
		}
		for _, recipe := range p.Remediation {
			if _, err := fmt.Fprintf(w, "%s %s (%s):\n%s\n", recipe.Server, recipe.Version, recipe.Fixture, recipe.Config); err != nil {
				return err
			}
		}
	}
	return nil
}
func list(values []string) string {
	if len(values) == 0 {
		return "none"
	}
	return strings.Join(values, ", ")
}

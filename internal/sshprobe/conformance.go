package sshprobe

import (
	"bufio"
	"crypto/mlkem"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// SSHConformanceConfig limits malformed key-share checks to the first SSH
// transport exchange. No NEWKEYS or user authentication is sent.
type SSHConformanceConfig struct {
	Address  string
	Timeout  time.Duration
	Interval time.Duration
	Group    string // empty selects mlkem768x25519-sha256
	Checks   []string
	HostKey  string // SHA256 fingerprint of the valid baseline, if pinned
}

type SSHConformanceResult struct {
	ID               string `json:"id"`
	Group            string `json:"group"`
	Variant          string `json:"variant"`
	Status           string `json:"status"`
	Rule             string `json:"rule"`
	SourceURL        string `json:"source_url"`
	Reason           string `json:"reason"`
	HostKey          string `json:"host_key,omitempty"`
	SentInitHex      string `json:"sent_kex_init_hex,omitempty"`
	ReceivedReplyHex string `json:"received_reply_hex,omitempty"`
}

func RunConformanceSSH(c SSHConformanceConfig) []SSHConformanceResult {
	group := c.Group
	if group == "" {
		group = KexMLKEM768X25519
	}
	variants := map[string][]string{
		"C1": {"coefficient-0", "coefficient-middle", "coefficient-last"},
		"C2": {"short", "long"},
	}
	if group == KexMLKEM768X25519 {
		variants["C3"] = []string{"zero"}
	} else if group == KexMLKEM1024P384 {
		variants["C4"] = []string{"off-curve", "infinity"}
	}
	rules := map[string]struct{ text, url string }{
		"C1": {"ML-KEM.Encaps shall not be run with an encapsulation key that has not been checked as above.", "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=41"},
		"C2": {"The server MUST check that the length of C_INIT is the sum of the two public-key lengths.", "https://www.rfc-editor.org/rfc/rfc10042.html#section-2.1"},
		"C3": {"Implementations MUST check whether the computed Diffie-Hellman shared secret is the all-zero value and abort if so.", "https://www.rfc-editor.org/rfc/rfc8731.html#section-3"},
		"C4": {"All elliptic curve public keys MUST be validated after they are received.", "https://www.rfc-editor.org/rfc/rfc5656.html#section-4"},
	}
	var results []SSHConformanceResult
	for _, id := range c.Checks {
		for _, variant := range variants[id] {
			rule := rules[id]
			results = append(results, SSHConformanceResult{ID: id, Group: group, Variant: variant, Rule: rule.text, SourceURL: rule.url})
		}
	}
	if len(results) == 0 {
		return nil
	}
	baseline, err := Kex(c.Address, c.Timeout, []string{group})
	if err != nil || !baseline.Verified {
		status, reason := "inconclusive", fmt.Sprintf("valid hybrid baseline failed: %v", err)
		if baseline.Selected == "" && err != nil {
			var refused *Refused
			if errors.As(err, &refused) {
				status, reason = "not-supported", "server did not negotiate the hybrid group"
			}
		}
		for i := range results {
			results[i].Status, results[i].Reason = status, reason
		}
		return results
	}
	if c.HostKey != "" && c.HostKey != baseline.Fingerprint {
		for i := range results {
			results[i].Status, results[i].Reason = "inconclusive", "valid baseline host key did not match the pin"
		}
		return results
	}
	for i := range results {
		if c.Interval > 0 {
			time.Sleep(c.Interval)
		}
		r := &results[i]
		r.HostKey = baseline.Fingerprint
		r.Status, r.Reason, r.SentInitHex, r.ReceivedReplyHex = probeMalformedHybrid(c.Address, c.Timeout, group, r.ID, r.Variant)
		if c.HostKey == "" {
			r.Reason += "; baseline host key verified cryptographically but not pinned"
		}
	}
	return results
}

func probeMalformedHybrid(address string, timeout time.Duration, group, id, variant string) (status, reason, sent, received string) {
	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return "inconclusive", err.Error(), "", ""
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err = io.WriteString(conn, clientBanner+"\r\n"); err != nil {
		return "inconclusive", err.Error(), "", ""
	}
	r := bufio.NewReader(conn)
	if _, err = readBanner(r); err != nil {
		return "inconclusive", err.Error(), "", ""
	}
	payload, err := readPacket(r)
	if err != nil {
		return "inconclusive", err.Error(), "", ""
	}
	server, err := parseKexInit(payload)
	if err != nil || server.Follows || !contains(server.Kex, group) {
		return "inconclusive", "server KEXINIT changed or unsupported", "", ""
	}
	mine, err := buildKexInit([]string{group}, hostKeyOffer)
	if err != nil {
		return "inconclusive", err.Error(), "", ""
	}
	if err = writePacket(conn, mine); err != nil {
		return "inconclusive", err.Error(), "", ""
	}
	var share []byte
	if group == KexMLKEM1024P384 {
		share, _, err = hybridP384Init()
	} else {
		share, _, err = hybridInit()
	}
	if err != nil {
		return "inconclusive", err.Error(), "", ""
	}
	share, err = mutateHybridShareForGroup(share, group, id, variant)
	if err != nil {
		return "inconclusive", err.Error(), "", ""
	}
	init := appendString([]byte{msgKexECDH}, share)
	sent = hex.EncodeToString(init)
	if err = writePacket(conn, init); err != nil {
		return "inconclusive", err.Error(), sent, ""
	}
	payload, err = readPacket(r)
	if err == nil {
		received = hex.EncodeToString(payload)
		if payload[0] == msgKexReply {
			return "fail", "server sent a key exchange reply to a malformed share", sent, received
		}
		return "inconclusive", fmt.Sprintf("unexpected SSH message %d", payload[0]), sent, received
	}
	var disconnect *Disconnect
	if errors.As(err, &disconnect) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || isConnectionReset(err) {
		return "pass", "server closed before a key exchange reply: " + err.Error(), sent, ""
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "inconclusive", "server did not reply before deadline", sent, ""
	}
	return "inconclusive", err.Error(), sent, ""
}

func isConnectionReset(err error) bool {
	return strings.Contains(strings.ToLower(err.Error()), "connection reset")
}

func mutateHybridShare(base []byte, id, variant string) ([]byte, error) {
	return mutateHybridShareForGroup(base, KexMLKEM768X25519, id, variant)
}

func mutateHybridShareForGroup(base []byte, group, id, variant string) ([]byte, error) {
	kemBytes, classicalBytes, coefficients := mlkem.EncapsulationKeySize768, 32, 768
	if group == KexMLKEM1024P384 {
		kemBytes, classicalBytes, coefficients = mlkem.EncapsulationKeySize1024, 97, 1024
	} else if group != KexMLKEM768X25519 {
		return nil, errors.New("unsupported hybrid group")
	}
	if len(base) != kemBytes+classicalBytes {
		return nil, errors.New("invalid hybrid share length")
	}
	out := append([]byte(nil), base...)
	switch id {
	case "C1":
		indices := map[string]int{"coefficient-0": 0, "coefficient-middle": coefficients / 2, "coefficient-last": coefficients - 1}
		i, ok := indices[variant]
		if !ok {
			return nil, errors.New("unknown C1 variant")
		}
		p := 3 * (i / 2)
		if i%2 == 0 {
			out[p], out[p+1] = 0x01, (out[p+1]&0xf0)|0x0d
		} else {
			out[p+1], out[p+2] = (out[p+1]&0x0f)|0x10, 0xd0
		}
	case "C2":
		switch variant {
		case "short":
			out = append(out[:kemBytes-1], out[kemBytes:]...)
		case "long":
			out = append(out[:kemBytes], append([]byte{0}, out[kemBytes:]...)...)
		default:
			return nil, errors.New("unknown C2 variant")
		}
	case "C3":
		if group != KexMLKEM768X25519 || variant != "zero" {
			return nil, errors.New("unknown C3 variant")
		}
		clear(out[kemBytes:])
	case "C4":
		if group != KexMLKEM1024P384 {
			return nil, errors.New("C4 needs the P-384 hybrid")
		}
		switch variant {
		case "off-curve":
			clear(out[kemBytes:])
			out[kemBytes] = 4
		case "infinity":
			out = append(out[:kemBytes], 0)
		default:
			return nil, errors.New("unknown C4 variant")
		}
	default:
		return nil, errors.New("unknown conformance check")
	}
	return out, nil
}

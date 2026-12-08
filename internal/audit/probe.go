package audit

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/catalog"
	"github.com/adilalperenciftci/pqdown/internal/groups"
	"github.com/adilalperenciftci/pqdown/internal/handshake"
	"github.com/adilalperenciftci/pqdown/internal/sshprobe"
	"github.com/adilalperenciftci/pqdown/internal/target"
	"github.com/adilalperenciftci/pqdown/internal/wire"
)

var ErrPinMismatch = errors.New("supplied host key pin did not match any verified key")

func ProbeSSH(address string, timeout, interval time.Duration, fingerprint string) (Inventory, error) {
	inv := Inventory{AcceptedPQ: []string{}, AcceptedClassical: []string{}, HostKeys: []HostKey{}, AcceptedSignatures: "not applicable; SSH host key algorithms are listed separately"}
	advertised, err := sshprobe.Inventory(address, timeout)
	if err != nil {
		return inv, fmt.Errorf("SSH KEXINIT: %w", err)
	}
	inv.AdvertisedKEX = append([]string(nil), advertised.Server.Kex...)
	inv.Notes = append(inv.Notes, "KEXINIT names are advertisements; completed exchanges are listed separately.")
	var selected string
	for _, name := range []string{sshprobe.KexMLKEM768X25519, sshprobe.KexCurve25519, sshprobe.KexCurve25519Libsh} {
		if !has(advertised.Server.Kex, name) {
			continue
		}
		if interval > 0 {
			time.Sleep(interval)
		}
		ex, err := sshprobe.Kex(address, timeout, []string{name})
		if err != nil {
			if LooksLikeRateLimit(err) {
				return inv, fmt.Errorf("SSH key exchange %s: %w", name, err)
			}
			inv.Notes = append(inv.Notes, name+" did not complete: "+err.Error())
			continue
		}
		if !ex.Verified {
			continue
		}
		if selected == "" {
			selected = name
		}
		if sshprobe.IsPQ(name) {
			inv.AcceptedPQ = append(inv.AcceptedPQ, name)
		} else {
			inv.AcceptedClassical = append(inv.AcceptedClassical, name)
		}
	}
	for _, name := range advertised.Server.Kex {
		if sshprobe.IsPQ(name) && !has(inv.AcceptedPQ, name) {
			inv.Notes = append(inv.Notes, name+" was advertised but not verified by this client")
		}
	}
	if selected == "" {
		return inv, errors.New("no supported SSH key exchange completed; host keys could not be verified")
	}
	pinMatched := false
	for _, algorithm := range advertised.Server.HostKey {
		if !supportedHostKey(algorithm) {
			inv.Notes = append(inv.Notes, "host key algorithm "+algorithm+" was advertised but is not supported by this client")
			continue
		}
		if interval > 0 {
			time.Sleep(interval)
		}
		ex, err := sshprobe.KexWithHostKey(address, timeout, []string{selected}, algorithm)
		h := HostKey{Algorithm: algorithm}
		if err != nil {
			if LooksLikeRateLimit(err) {
				return inv, fmt.Errorf("SSH host key %s: %w", algorithm, err)
			}
			h.Error = err.Error()
		} else {
			h.KeyType, h.Bits, h.Fingerprint, h.Verified = ex.HostKeyType, ex.HostKeyBits, ex.Fingerprint, ex.Verified
			if fingerprint != "" && ex.Fingerprint == fingerprint {
				pinMatched = true
			}
		}
		inv.HostKeys = append(inv.HostKeys, h)
	}
	if fingerprint == "" {
		inv.Notes = append(inv.Notes, "host keys were verified cryptographically but not pinned to a trusted identity")
	}
	if fingerprint != "" && !pinMatched {
		return inv, ErrPinMismatch
	}
	if fingerprint != "" {
		inv.Notes = append(inv.Notes, "one observed host key matched the pin; other verified key types were not identity-pinned")
	}
	return inv, nil
}

func supportedHostKey(name string) bool {
	switch name {
	case "ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-256", "rsa-sha2-512":
		return true
	}
	return false
}
func has(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

func ProbeTLS(address, serverName string, roots *x509.CertPool, timeout, interval time.Duration, insecure bool) (Inventory, error) {
	inv := Inventory{AcceptedPQ: []string{}, AcceptedClassical: []string{}, AcceptedSignatures: "not enumerated; one verified handshake signature is reported when available", TLS12: "undecidable", TLS11: "undecidable", TLS10: "undecidable"}
	adapter, err := target.New(address, serverName, roots, timeout, interval, insecure)
	if err != nil {
		return inv, err
	}
	checks := catalog.RunASelected(adapter.Address, adapter.Probe, false, []string{"A1", "A2", "A3"})
	for _, check := range checks {
		switch check.ID {
		case "A1":
			for _, attempt := range check.Attempts {
				if !attempt.Verified || attempt.Selected == "" {
					continue
				}
				if isPQ(attempt.Selected) {
					if !has(inv.AcceptedPQ, attempt.Selected) {
						inv.AcceptedPQ = append(inv.AcceptedPQ, attempt.Selected)
					}
				} else if !has(inv.AcceptedClassical, attempt.Selected) {
					inv.AcceptedClassical = append(inv.AcceptedClassical, attempt.Selected)
				}
			}
		case "A2":
			for _, attempt := range check.Attempts {
				if attempt.Verified {
					inv.Preferred = attempt.Selected
					break
				}
			}
		}
		if check.Status == catalog.Error {
			if LooksLikeRateLimit(errors.New(check.Reason)) {
				return inv, fmt.Errorf("TLS %s: %s", check.ID, check.Reason)
			}
			inv.Notes = append(inv.Notes, check.ID+" could not decide: "+check.Reason)
		}
	}
	base := handshake.Config{ServerName: adapter.ServerName, RootCAs: roots, Timeout: timeout, SkipCertificateChainVerification: insecure}
	if interval > 0 {
		time.Sleep(interval)
	}
	floor := catalog.RunB5(address, base, interval, false)
	if floor.Status == catalog.Error && LooksLikeRateLimit(errors.New(floor.Reason)) {
		return inv, fmt.Errorf("TLS B5: %s", floor.Reason)
	}
	switch floor.Status {
	case catalog.Pass:
		inv.TLS12 = "rejected"
	case catalog.Warn, catalog.Info, catalog.Fail:
		inv.TLS12 = "accepted"
	default:
		inv.Notes = append(inv.Notes, "TLS 1.2 probe was inconclusive: "+floor.Reason)
	}
	if floor.Status == catalog.Fail {
		inv.Notes = append(inv.Notes, "TLS 1.2 downgrade marker check failed: "+floor.Reason)
	}
	if inv.TLS12 == "accepted" && len(floor.Attempts) > 0 && floor.Attempts[0].Verified {
		inv.TLS12KEX = floor.Attempts[0].Selected
	}
	if interval > 0 {
		time.Sleep(interval)
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", address, &tls.Config{ServerName: adapter.ServerName, RootCAs: roots, InsecureSkipVerify: insecure, MinVersion: tls.VersionTLS12})
	if err != nil {
		return inv, fmt.Errorf("certificate inventory handshake: %w", err)
	}
	state := conn.ConnectionState()
	conn.Close()
	if state.Version == tls.VersionTLS13 && state.CurveID != 0 {
		name := state.CurveID.String()
		if isPQ(name) {
			if !has(inv.AcceptedPQ, name) {
				inv.AcceptedPQ = append(inv.AcceptedPQ, name)
			}
		} else if !has(inv.AcceptedClassical, name) {
			inv.AcceptedClassical = append(inv.AcceptedClassical, name)
		}
		inv.Notes = append(inv.Notes, "The inventory TLS 1.3 handshake completed with "+name+".")
	}
	for i, cert := range state.PeerCertificates {
		inv.Certificates = append(inv.Certificates, certificateInfo(i, cert))
	}
	inv.Notes = append(inv.Notes, "Only certificates sent in this connection are listed; the trust root may be omitted by the server.")
	if insecure {
		inv.CertificateNote = "certificate chain not verified; handshake signatures still checked"
	}
	if interval > 0 {
		time.Sleep(interval)
	}
	proof, proofErr := handshake.Dial(address, base)
	if proofErr == nil && proof.Verified {
		for _, ev := range proof.Events {
			if ev.Direction == "received" && ev.Type == 15 && len(ev.Bytes) >= 6 {
				inv.HandshakeSignature = signatureScheme(binary.BigEndian.Uint16(ev.Bytes[4:6]))
				break
			}
		}
	} else if proofErr != nil {
		if LooksLikeRateLimit(proofErr) {
			return inv, fmt.Errorf("TLS handshake signature: %w", proofErr)
		}
		inv.Notes = append(inv.Notes, "handshake signature scheme not observed: "+proofErr.Error())
	}
	if inv.HandshakeSignature == "" {
		inv.HandshakeSignature = "not observed"
	}
	if state.Version == tls.VersionTLS13 && groups.Name(uint16(state.CurveID)) != fmt.Sprintf("0x%04x", uint16(state.CurveID)) {
		accepted, tested, notes, probeErr := probeSignatureSchemes(address, base, uint16(state.CurveID), interval)
		if probeErr != nil {
			return inv, probeErr
		}
		inv.SignatureSchemesAccepted = accepted
		inv.SignatureSchemesTested = tested
		inv.Notes = append(inv.Notes, notes...)
		if len(accepted) != 0 {
			inv.AcceptedSignatures = strings.Join(accepted, ", ") + " (verified single-scheme probes)"
		}
		if inv.HandshakeSignature == "not observed" && len(accepted) == 1 {
			inv.HandshakeSignature = accepted[0] + " (verified single-scheme probe)"
		}
	}
	if interval > 0 {
		time.Sleep(interval)
	}
	inv.TLS11, inv.TLS11KEX, err = probeLegacy(address, adapter.ServerName, roots, timeout, insecure, tls.VersionTLS11)
	if err != nil {
		return inv, fmt.Errorf("TLS 1.1: %w", err)
	}
	if interval > 0 {
		time.Sleep(interval)
	}
	inv.TLS10, inv.TLS10KEX, err = probeLegacy(address, adapter.ServerName, roots, timeout, insecure, tls.VersionTLS10)
	if err != nil {
		return inv, fmt.Errorf("TLS 1.0: %w", err)
	}
	return inv, nil
}

var signatureCandidates = []uint16{0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0807, 0x0809, 0x080a, 0x080b, 0x0904, 0x0905, 0x0906}

func probeSignatureSchemes(address string, base handshake.Config, group uint16, interval time.Duration) (accepted, tested, notes []string, stopErr error) {
	for _, scheme := range signatureCandidates {
		if interval > 0 {
			time.Sleep(interval)
		}
		name := signatureScheme(scheme)
		tested = append(tested, name)
		cfg := base
		cfg.Groups = []uint16{group}
		cfg.Shares = []uint16{group}
		cfg.EditHello = func(h *wire.ClientHello) error { return restrictSignatureScheme(h, scheme) }
		result, err := handshake.Dial(address, cfg)
		if err == nil && result.Verified {
			selected := uint16(0)
			for _, ev := range result.Events {
				if ev.Direction == "received" && ev.Type == 15 && len(ev.Bytes) >= 6 {
					selected = binary.BigEndian.Uint16(ev.Bytes[4:6])
					break
				}
			}
			if selected == scheme {
				accepted = append(accepted, name)
			} else {
				notes = append(notes, "single-scheme probe for "+name+" observed "+signatureScheme(selected))
			}
			continue
		}
		if err != nil {
			if LooksLikeRateLimit(err) {
				return accepted, tested, notes, fmt.Errorf("TLS signature scheme %s: %w", name, err)
			}
			var alert handshake.AlertError
			if !errors.As(err, &alert) {
				notes = append(notes, "signature probe "+name+" undecidable: "+err.Error())
			}
		}
	}
	return
}

func restrictSignatureScheme(h *wire.ClientHello, scheme uint16) error {
	var certList []byte
	for _, id := range signatureCandidates {
		certList = wire.Put16(certList, id)
	}
	certData, err := wire.Vec16(nil, certList)
	if err != nil {
		return err
	}
	for i := range h.Extensions {
		if h.Extensions[i].Type == 13 {
			h.Extensions[i].Data = []byte{0, 2, byte(scheme >> 8), byte(scheme)}
			h.Extensions = append(h.Extensions, wire.Extension{Type: 50, Data: certData})
			return nil
		}
	}
	return errors.New("signature_algorithms extension missing")
}

func probeLegacy(address, serverName string, roots *x509.CertPool, timeout time.Duration, insecure bool, version uint16) (string, string, error) {
	config := &tls.Config{ServerName: serverName, RootCAs: roots, InsecureSkipVerify: insecure, MinVersion: version, MaxVersion: version}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", address, config)
	if err == nil {
		state := conn.ConnectionState()
		conn.Close()
		if state.CurveID != 0 {
			return "accepted", state.CurveID.String(), nil
		}
		return "accepted", tls.CipherSuiteName(state.CipherSuite) + " (group not exposed)", nil
	}
	if LooksLikeRateLimit(err) {
		return "undecidable", "", err
	}
	return classifyLegacyError(err), "", nil
}

func classifyLegacyError(err error) string {
	var alert tls.AlertError
	if errors.As(err, &alert) && (alert == 70 || alert == 40) {
		return "rejected"
	}
	text := strings.ToLower(err.Error())
	if strings.Contains(text, "remote error: tls: protocol version not supported") || strings.Contains(text, "remote error: tls: handshake failure") {
		return "rejected"
	}
	return "undecidable"
}

func certificateInfo(position int, cert *x509.Certificate) Certificate {
	out := Certificate{Position: position, Subject: cert.Subject.String(), SignatureAlgorithm: cert.SignatureAlgorithm.String(), IsCA: cert.IsCA}
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		out.PublicKey, out.Bits = "RSA", key.N.BitLen()
	case *ecdsa.PublicKey:
		out.PublicKey, out.Bits = "ECDSA "+key.Curve.Params().Name, key.Curve.Params().BitSize
	case ed25519.PublicKey:
		out.PublicKey, out.Bits = "Ed25519", 256
	case *mldsa.PublicKey:
		out.PublicKey, out.KeyBytes = key.Parameters().String(), len(key.Bytes())
	default:
		out.PublicKey = cert.PublicKeyAlgorithm.String()
	}
	return out
}

func signatureScheme(id uint16) string {
	switch id {
	case 0x0403:
		return "ecdsa_secp256r1_sha256"
	case 0x0503:
		return "ecdsa_secp384r1_sha384"
	case 0x0804:
		return "rsa_pss_rsae_sha256"
	case 0x0805:
		return "rsa_pss_rsae_sha384"
	case 0x0806:
		return "rsa_pss_rsae_sha512"
	case 0x0807:
		return "ed25519"
	case 0x0809:
		return "rsa_pss_pss_sha256"
	case 0x080a:
		return "rsa_pss_pss_sha384"
	case 0x080b:
		return "rsa_pss_pss_sha512"
	case 0x0904:
		return "mldsa44"
	case 0x0905:
		return "mldsa65"
	case 0x0906:
		return "mldsa87"
	default:
		return fmt.Sprintf("unknown(0x%04x)", id)
	}
}

func LooksLikeRateLimit(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "rate limit") || strings.Contains(s, "too many") || strings.Contains(s, "connection reset")
}

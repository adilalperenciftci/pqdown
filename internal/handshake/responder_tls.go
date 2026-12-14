package handshake

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/groups"
	"github.com/adilalperenciftci/pqdown/internal/wire"
)

var tlsRetryRandom = [32]byte{0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c}

type TLSResponderTrace struct {
	Case                   string `json:"case"`
	ClientHex              string `json:"client_hex"`
	ServerHex              string `json:"server_hex"`
	ClientFinishedVerified bool   `json:"client_finished_verified"`
	Verdict                string `json:"verdict"`
	Observation            string `json:"observation"`
}

type tlsResponderConn struct {
	net.Conn
	client []byte
	server []byte
}

func (c *tlsResponderConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.client = append(c.client, b[:n]...)
	}
	return n, err
}

func (c *tlsResponderConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.server = append(c.server, b[:n]...)
	}
	return n, err
}

type tlsResponderCertificate struct {
	leaf []byte
	root []byte
	key  *ecdsa.PrivateKey
}

func makeTLSResponderCertificate() (tlsResponderCertificate, error) {
	now := time.Now()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tlsResponderCertificate{}, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tlsResponderCertificate{}, err
	}
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pqdown local test root"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		return tlsResponderCertificate{}, err
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, rootTemplate, &leafKey.PublicKey, rootKey)
	if err != nil {
		return tlsResponderCertificate{}, err
	}
	return tlsResponderCertificate{leaf: leafDER, root: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}), key: leafKey}, nil
}

func validTLSResponderCase(testCase string) bool {
	switch testCase {
	case "baseline", "baseline-p384", "R1-short", "R1-long", "R3-zero", "R3-low-order", "R4-off-curve", "R4-infinity", "R5-unoffered", "R6-other-length", "R7-unoffered", "R7-second", "R7-group-change", "R9-tls13-sentinel", "R9-tls12-sentinel":
		return true
	}
	return false
}

// RespondTLS serves local client fixtures and writes one complete wire trace per connection.
func RespondTLS(address, testCase, caOut, leafOut string, output io.Writer) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" {
		return errors.New("TLS responder must listen on 127.0.0.1:PORT")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return errors.New("invalid responder port")
	}
	if !validTLSResponderCase(testCase) {
		return fmt.Errorf("unsupported TLS responder case %q", testCase)
	}
	certificate, err := makeTLSResponderCertificate()
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	defer listener.Close()
	if caOut != "" {
		if err := os.WriteFile(caOut, certificate.root, 0o644); err != nil {
			return err
		}
	}
	if leafOut != "" {
		leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.leaf})
		if err := os.WriteFile(leafOut, leaf, 0o644); err != nil {
			return err
		}
	}
	encoder := json.NewEncoder(output)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		trace := serveTLSConnection(conn, testCase, certificate)
		if err := encoder.Encode(trace); err != nil {
			return err
		}
	}
}

func serveTLSConnection(conn net.Conn, testCase string, cert tlsResponderCertificate) TLSResponderTrace {
	c := &tlsResponderConn{Conn: conn}
	defer c.Close()
	trace := TLSResponderTrace{Case: testCase, Verdict: "inconclusive"}
	_ = c.SetDeadline(time.Now().Add(6 * time.Second))
	if err := runTLSResponder(c, testCase, cert, &trace); err != nil && trace.Observation == "" {
		trace.Observation = err.Error()
	}
	trace.ClientHex = hex.EncodeToString(c.client)
	trace.ServerHex = hex.EncodeToString(c.server)
	return trace
}

func readTLSClientHello(c *tlsResponderConn) (wire.ClientHello, []byte, error) {
	var buffer []byte
	for {
		if len(buffer) >= 4 {
			typ, body, rest, err := wire.SplitHandshake(buffer)
			if err == nil {
				if typ != 1 || len(rest) != 0 {
					return wire.ClientHello{}, nil, errors.New("expected one ClientHello")
				}
				hello, err := wire.ParseClientHello(body)
				return hello, append([]byte(nil), buffer...), err
			}
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				return wire.ClientHello{}, nil, err
			}
		}
		rec, err := wire.ReadRecord(c)
		if err != nil {
			return wire.ClientHello{}, nil, err
		}
		if rec.Type == 20 && bytes.Equal(rec.Payload, []byte{1}) {
			continue
		}
		if rec.Type == 21 {
			return wire.ClientHello{}, nil, fmt.Errorf("client alert %x", rec.Payload)
		}
		if rec.Type != 22 || len(buffer)+len(rec.Payload) > wire.MaxHandshake+4 {
			return wire.ClientHello{}, nil, errors.New("invalid ClientHello record")
		}
		buffer = append(buffer, rec.Payload...)
	}
}

func tlsHelloGroups(hello wire.ClientHello) ([]uint16, map[uint16][]byte, error) {
	var groupsOffered []uint16
	groupsData, ok := wire.FindExtension(hello.Extensions, 10)
	if !ok {
		return nil, nil, errors.New("missing supported_groups")
	}
	gc := wire.NewCursor(groupsData)
	items, err := gc.Vec16()
	if err != nil || gc.End() != nil || len(items)%2 != 0 {
		return nil, nil, errors.New("invalid supported_groups")
	}
	for i := 0; i < len(items); i += 2 {
		groupsOffered = append(groupsOffered, uint16(items[i])<<8|uint16(items[i+1]))
	}
	shares := make(map[uint16][]byte)
	if shareData, ok := wire.FindExtension(hello.Extensions, 51); ok {
		sc := wire.NewCursor(shareData)
		list, err := sc.Vec16()
		if err != nil || sc.End() != nil {
			return nil, nil, errors.New("invalid key_share")
		}
		entries := wire.NewCursor(list)
		for entries.Remaining() > 0 {
			id, err := entries.U16()
			if err != nil {
				return nil, nil, err
			}
			b, err := entries.Vec16()
			if err != nil {
				return nil, nil, err
			}
			shares[id] = b
		}
	}
	return groupsOffered, shares, nil
}

func hasTLSGroup(offered []uint16, id uint16) bool {
	for _, group := range offered {
		if group == id {
			return true
		}
	}
	return false
}

func sendTLSHello(c io.Writer, hello wire.ServerHello) ([]byte, error) {
	body, err := wire.MarshalServerHello(hello)
	if err != nil {
		return nil, err
	}
	raw, err := wire.MarshalHandshake(2, body)
	if err != nil {
		return nil, err
	}
	return raw, wire.WriteRecord(c, 22, raw)
}

func makeTLSHello(sessionID []byte, suiteID uint16, groupID uint16, share []byte, retry bool) (wire.ServerHello, error) {
	hello := wire.ServerHello{LegacyVersion: 0x0303, SessionID: sessionID, CipherSuite: suiteID,
		Extensions: []wire.Extension{{Type: 43, Data: []byte{3, 4}}}}
	if retry {
		hello.Random = tlsRetryRandom
		hello.Extensions = append(hello.Extensions, wire.Extension{Type: 51, Data: wire.Put16(nil, groupID)})
	} else {
		if _, err := rand.Read(hello.Random[:]); err != nil {
			return hello, err
		}
		shareData, err := wire.Vec16(wire.Put16(nil, groupID), share)
		if err != nil {
			return hello, err
		}
		hello.Extensions = append(hello.Extensions, wire.Extension{Type: 51, Data: shareData})
	}
	return hello, nil
}

func makeTLSHybridReply(groupID uint16, clientShare []byte, testCase string) (reply, secret []byte, err error) {
	switch groupID {
	case groups.X25519:
		if len(clientShare) != 32 {
			return nil, nil, errors.New("client X25519 share has wrong length")
		}
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		peer, err := ecdh.X25519().NewPublicKey(clientShare)
		if err != nil {
			return nil, nil, err
		}
		secret, err := key.ECDH(peer)
		return key.PublicKey().Bytes(), secret, err
	case groups.X25519MLKEM768:
		if len(clientShare) != mlkem.EncapsulationKeySize768+32 {
			return nil, nil, errors.New("client X25519 hybrid share has wrong length")
		}
		ek, err := mlkem.NewEncapsulationKey768(clientShare[:mlkem.EncapsulationKeySize768])
		if err != nil {
			return nil, nil, err
		}
		kemSecret, ciphertext := ek.Encapsulate()
		var public, classicalSecret []byte
		if testCase == "R3-zero" || testCase == "R3-low-order" {
			public = make([]byte, 32)
			if testCase == "R3-low-order" {
				public[0] = 1
			}
			classicalSecret = make([]byte, 32)
		} else {
			key, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				return nil, nil, err
			}
			peer, err := ecdh.X25519().NewPublicKey(clientShare[mlkem.EncapsulationKeySize768:])
			if err != nil {
				return nil, nil, err
			}
			classicalSecret, err = key.ECDH(peer)
			if err != nil {
				return nil, nil, err
			}
			public = key.PublicKey().Bytes()
		}
		return append(ciphertext, public...), append(kemSecret, classicalSecret...), nil
	case groups.SecP384r1MLKEM1024:
		if len(clientShare) != 97+mlkem.EncapsulationKeySize1024 {
			return nil, nil, errors.New("client P-384 hybrid share has wrong length")
		}
		key, err := ecdh.P384().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		peer, err := ecdh.P384().NewPublicKey(clientShare[:97])
		if err != nil {
			return nil, nil, err
		}
		classicalSecret, err := key.ECDH(peer)
		if err != nil {
			return nil, nil, err
		}
		ek, err := mlkem.NewEncapsulationKey1024(clientShare[97:])
		if err != nil {
			return nil, nil, err
		}
		kemSecret, ciphertext := ek.Encapsulate()
		return append(key.PublicKey().Bytes(), ciphertext...), append(classicalSecret, kemSecret...), nil
	}
	return nil, nil, errors.New("unsupported test group")
}

func validTLSOtherReply(groupID uint16, clientShare []byte) ([]byte, error) {
	if groupID == groups.X25519 {
		if len(clientShare) != 32 {
			return nil, errors.New("client X25519 share has wrong length")
		}
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return key.PublicKey().Bytes(), nil
	}
	if groupID == groups.X25519MLKEM768 || groupID == groups.SecP384r1MLKEM1024 {
		reply, _, err := makeTLSHybridReply(groupID, clientShare, "baseline")
		return reply, err
	}
	return nil, errors.New("no implemented first-flight group for changed ServerHello")
}

func windowsTCPClosed(err error) bool {
	return runtime.GOOS == "windows" && (errors.Is(err, syscall.Errno(10053)) || errors.Is(err, syscall.Errno(10054)))
}

func observeTLSAfterHello(c *tlsResponderConn, trace *TLSResponderTrace, handshakeAllowed bool) {
	for {
		rec, err := wire.ReadRecord(c)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || windowsTCPClosed(err) {
				trace.Verdict, trace.Observation = "pass", "client closed before encrypted traffic"
			} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				trace.Verdict, trace.Observation = "inconclusive", "client timed out after ServerHello"
			} else {
				trace.Verdict, trace.Observation = "inconclusive", err.Error()
			}
			return
		}
		switch rec.Type {
		case 20:
			if !bytes.Equal(rec.Payload, []byte{1}) {
				trace.Observation = "invalid client change_cipher_spec"
				return
			}
		case 21:
			if len(rec.Payload) == 2 && rec.Payload[0] == 2 {
				trace.Verdict, trace.Observation = "pass", fmt.Sprintf("client fatal alert %d before encrypted traffic", rec.Payload[1])
			} else {
				trace.Observation = "nonfatal or malformed alert"
			}
			return
		case 23:
			trace.Verdict, trace.Observation = "fail", "client sent encrypted traffic after changed ServerHello"
			return
		case 22:
			if handshakeAllowed {
				trace.Verdict, trace.Observation = "fail", "client sent another ClientHello after invalid retry"
			} else {
				trace.Observation = "unexpected plaintext handshake after ServerHello"
			}
			return
		default:
			trace.Observation = fmt.Sprintf("unexpected client record type %d", rec.Type)
			return
		}
	}
}

func sendTLSEncryptedHandshake(w io.Writer, cipher *trafficCipher, typ byte, body []byte, transcript []byte) ([]byte, error) {
	raw, err := wire.MarshalHandshake(typ, body)
	if err != nil {
		return nil, err
	}
	record, err := cipher.seal(raw, 22)
	if err != nil {
		return nil, err
	}
	if err := writeAll(w, record); err != nil {
		return nil, err
	}
	return append(transcript, raw...), nil
}

func sendTLSVerifiedFlight(c *tlsResponderConn, cert tlsResponderCertificate, suiteID uint16, shared, transcript []byte, trace *TLSResponderTrace) error {
	suite, err := selectSuite(suiteID)
	if err != nil {
		return err
	}
	clientSecret, serverSecret, _, err := handshakeSecrets(suite, nil, shared, transcript)
	if err != nil {
		return err
	}
	writeCipher, err := newTrafficCipher(suite, serverSecret)
	if err != nil {
		return err
	}
	readCipher, err := newTrafficCipher(suite, clientSecret)
	if err != nil {
		return err
	}
	var flight bytes.Buffer
	// TLS 1.3 compatibility ChangeCipherSpec is outside the transcript.
	if err := wire.WriteRecord(&flight, 20, []byte{1}); err != nil {
		return err
	}
	ee, err := wire.Vec16(nil, nil)
	if err != nil {
		return err
	}
	transcript, err = sendTLSEncryptedHandshake(&flight, writeCipher, 8, ee, transcript)
	if err != nil {
		return err
	}
	entry, err := wire.Vec24(nil, cert.leaf)
	if err != nil {
		return err
	}
	entry, err = wire.Vec16(entry, nil)
	if err != nil {
		return err
	}
	certBody, err := wire.Vec24([]byte{0}, entry)
	if err != nil {
		return err
	}
	transcript, err = sendTLSEncryptedHandshake(&flight, writeCipher, 11, certBody, transcript)
	if err != nil {
		return err
	}
	message := bytes.Repeat([]byte{0x20}, 64)
	message = append(message, []byte("TLS 1.3, server CertificateVerify")...)
	message = append(message, 0)
	message = append(message, digest(suite, transcript)...)
	hash := sha256.Sum256(message)
	signature, err := ecdsa.SignASN1(rand.Reader, cert.key, hash[:])
	if err != nil {
		return err
	}
	cv, err := wire.Vec16(wire.Put16(nil, 0x0403), signature)
	if err != nil {
		return err
	}
	transcript, err = sendTLSEncryptedHandshake(&flight, writeCipher, 15, cv, transcript)
	if err != nil {
		return err
	}
	mac, err := finishedMAC(suite, serverSecret, transcript)
	if err != nil {
		return err
	}
	transcript, err = sendTLSEncryptedHandshake(&flight, writeCipher, 20, mac, transcript)
	if err != nil {
		return err
	}
	expected, err := finishedMAC(suite, clientSecret, transcript)
	if err != nil {
		return err
	}
	if err := writeAll(c, flight.Bytes()); err != nil {
		return err
	}
	for {
		rec, err := wire.ReadRecord(c)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.ECONNRESET) || windowsTCPClosed(err) {
				trace.Verdict, trace.Observation = "pass", "client closed before Finished"
			} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				trace.Observation = "client timed out before Finished"
			} else {
				trace.Observation = err.Error()
			}
			return nil
		}
		if rec.Type == 20 && bytes.Equal(rec.Payload, []byte{1}) {
			continue
		}
		if rec.Type == 21 {
			trace.Verdict, trace.Observation = "pass", fmt.Sprintf("client plaintext alert %x before Finished", rec.Payload)
			return nil
		}
		if rec.Type != 23 {
			trace.Observation = fmt.Sprintf("unexpected client record type %d", rec.Type)
			return nil
		}
		innerType, plain, err := readCipher.open(rec.Payload)
		if err != nil {
			trace.Observation = "client encrypted record could not be verified: " + err.Error()
			return nil
		}
		if innerType == 21 {
			trace.Verdict, trace.Observation = "pass", fmt.Sprintf("client encrypted alert %x before Finished", plain)
			return nil
		}
		if innerType != 22 {
			trace.Observation = fmt.Sprintf("client sent inner record type %d before Finished", innerType)
			return nil
		}
		typ, body, rest, err := wire.SplitHandshake(plain)
		if err != nil || typ != 20 || len(rest) != 0 {
			trace.Observation = "client encrypted handshake was not a complete Finished"
			return nil
		}
		if subtle.ConstantTimeCompare(body, expected) != 1 {
			trace.Observation = "client Finished MAC did not verify"
			return nil
		}
		trace.ClientFinishedVerified = true
		trace.Observation = "client Finished verified"
		return nil
	}
}

func runTLSResponder(c *tlsResponderConn, testCase string, cert tlsResponderCertificate, trace *TLSResponderTrace) error {
	if testCase == "R9-tls12-sentinel" {
		return runTLSDowngradeResponder(c, cert, trace)
	}
	ch1, ch1Raw, err := readTLSClientHello(c)
	if err != nil {
		return err
	}
	offered, shares, err := tlsHelloGroups(ch1)
	if err != nil {
		return err
	}
	versionData, hasVersion := wire.FindExtension(ch1.Extensions, 43)
	if !hasVersion || !bytes.Contains(versionData, []byte{3, 4}) {
		trace.Observation = "client did not offer TLS 1.3"
		return nil
	}
	suiteID := uint16(0)
	for _, candidate := range []uint16{0x1301, 0x1302} {
		if hasTLSGroup(ch1.CipherSuites, candidate) {
			suiteID = candidate
			break
		}
	}
	if suiteID == 0 {
		trace.Observation = "client did not offer an implemented cipher suite"
		return nil
	}
	groupID := groups.X25519MLKEM768
	if testCase == "baseline-p384" || testCase == "R4-off-curve" || testCase == "R4-infinity" {
		groupID = groups.SecP384r1MLKEM1024
	}
	if (testCase == "baseline" || testCase == "R9-tls13-sentinel") && (len(shares[groupID]) == 0 || !hasTLSGroup(offered, groupID)) && len(shares[groups.X25519]) == 32 && hasTLSGroup(offered, groups.X25519) {
		groupID = groups.X25519
	}
	if testCase == "R7-unoffered" || testCase == "R7-second" || testCase == "R7-group-change" {
		requested := uint16(0)
		if testCase == "R7-unoffered" {
			requested = 0xfe00
		} else {
			for _, id := range offered {
				if _, present := shares[id]; !present && (id == groups.X25519 || id == groups.SecP256r1 || id == groups.SecP384r1 || id == groups.X25519MLKEM768) {
					requested = id
					break
				}
			}
		}
		if requested == 0 {
			trace.Observation = "client has no offered group without a first-flight share"
			return nil
		}
		hrr, err := makeTLSHello(ch1.SessionID, suiteID, requested, nil, true)
		if err != nil {
			return err
		}
		if _, err := sendTLSHello(c, hrr); err != nil {
			return err
		}
		if testCase == "R7-unoffered" {
			observeTLSAfterHello(c, trace, true)
			return nil
		}
		ch2, _, err := readTLSClientHello(c)
		if err != nil {
			trace.Verdict, trace.Observation = "inconclusive", "client did not send a second ClientHello: "+err.Error()
			return nil
		}
		_, retryShares, err := tlsHelloGroups(ch2)
		if err != nil || len(retryShares[requested]) == 0 {
			trace.Observation = "second ClientHello did not carry the requested share"
			return nil
		}
		if testCase == "R7-second" {
			if _, err := sendTLSHello(c, hrr); err != nil {
				return err
			}
			observeTLSAfterHello(c, trace, true)
			return nil
		}
		other := uint16(0)
		for _, id := range []uint16{groups.X25519MLKEM768, groups.X25519, groups.SecP384r1MLKEM1024} {
			if id != requested && len(shares[id]) > 0 {
				other = id
				break
			}
		}
		if other == 0 {
			trace.Observation = "no different first-flight group for changed ServerHello"
			return nil
		}
		otherReply, err := validTLSOtherReply(other, shares[other])
		if err != nil {
			return err
		}
		hello, err := makeTLSHello(ch2.SessionID, suiteID, other, otherReply, false)
		if err != nil {
			return err
		}
		if _, err := sendTLSHello(c, hello); err != nil {
			return err
		}
		observeTLSAfterHello(c, trace, false)
		return nil
	}
	if testCase == "R5-unoffered" {
		groupID = 0xfe00
		for hasTLSGroup(offered, groupID) {
			groupID++
		}
		hello, err := makeTLSHello(ch1.SessionID, suiteID, groupID, make([]byte, 32), false)
		if err != nil {
			return err
		}
		if _, err := sendTLSHello(c, hello); err != nil {
			return err
		}
		observeTLSAfterHello(c, trace, false)
		return nil
	}
	if !hasTLSGroup(offered, groupID) || len(shares[groupID]) == 0 {
		trace.Observation = "client did not offer the required hybrid with a first-flight share"
		return nil
	}
	reply, shared, err := makeTLSHybridReply(groupID, shares[groupID], testCase)
	if err != nil {
		return err
	}
	switch testCase {
	case "R1-short":
		reply = append(reply[:mlkem.CiphertextSize768-1], reply[mlkem.CiphertextSize768:]...)
	case "R1-long":
		reply = append(reply[:mlkem.CiphertextSize768], append([]byte{0}, reply[mlkem.CiphertextSize768:]...)...)
	case "R4-off-curve":
		clear(reply[:97])
		reply[0] = 4
	case "R4-infinity":
		reply = append([]byte{0}, reply[97:]...)
	case "R6-other-length":
		reply = make([]byte, 97+mlkem.CiphertextSize1024)
	}
	hello, err := makeTLSHello(ch1.SessionID, suiteID, groupID, reply, false)
	if err != nil {
		return err
	}
	if testCase == "R9-tls13-sentinel" {
		copy(hello.Random[24:], []byte{'D', 'O', 'W', 'N', 'G', 'R', 'D', 1})
	}
	shRaw, err := sendTLSHello(c, hello)
	if err != nil {
		return err
	}
	if testCase == "R1-short" || testCase == "R1-long" || testCase == "R4-off-curve" || testCase == "R4-infinity" || testCase == "R6-other-length" {
		observeTLSAfterHello(c, trace, false)
		return nil
	}
	transcript := append(append([]byte(nil), ch1Raw...), shRaw...)
	if err := sendTLSVerifiedFlight(c, cert, suiteID, shared, transcript, trace); err != nil {
		if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) || windowsTCPClosed(err) {
			if testCase == "R3-zero" || testCase == "R3-low-order" {
				trace.Verdict, trace.Observation = "pass", "client closed during encrypted server flight before Finished"
			} else {
				trace.Verdict, trace.Observation = "inconclusive", "client closed during encrypted server flight before Finished"
			}
			return nil
		}
		return err
	}
	if testCase == "R9-tls13-sentinel" {
		classifyTLS13Marker(trace)
	} else if trace.ClientFinishedVerified {
		if testCase == "baseline" || testCase == "baseline-p384" {
			trace.Verdict = "control-pass"
		} else {
			trace.Verdict = "fail"
		}
	} else if testCase == "baseline" || testCase == "baseline-p384" {
		trace.Verdict = "control-fail"
	}
	return nil
}

// TLS 1.3 does not require a client to accept the TLS 1.2 downgrade marker.
// A verified Finished shows acceptance; a fatal alert shows a stricter policy.
func classifyTLS13Marker(trace *TLSResponderTrace) {
	if trace.ClientFinishedVerified {
		trace.Verdict = "control-pass"
	} else if trace.Verdict == "pass" && strings.Contains(trace.Observation, "alert") {
		trace.Verdict = "stricter-than-required"
	} else {
		trace.Verdict = "inconclusive"
	}
}

func runTLSDowngradeResponder(c *tlsResponderConn, cert tlsResponderCertificate, trace *TLSResponderTrace) error {
	var serverRandom [32]byte
	if _, err := rand.Read(serverRandom[:24]); err != nil {
		return err
	}
	copy(serverRandom[24:], []byte{'D', 'O', 'W', 'N', 'G', 'R', 'D', 1})
	server := stdtls.Server(c, &stdtls.Config{
		Rand:                   &tlsFirstRandom{prefix: serverRandom[:]},
		MinVersion:             stdtls.VersionTLS12,
		MaxVersion:             stdtls.VersionTLS12,
		Certificates:           []stdtls.Certificate{{Certificate: [][]byte{cert.leaf}, PrivateKey: cert.key}},
		SessionTicketsDisabled: true,
		NextProtos:             []string{"http/1.1"},
	})
	err := server.Handshake()
	sentinelSent := len(c.server) >= 43 && c.server[0] == 22 && c.server[5] == 2 && bytes.Equal(c.server[35:43], []byte{'D', 'O', 'W', 'N', 'G', 'R', 'D', 1})
	if !sentinelSent {
		trace.Observation = "server did not emit a downgrade sentinel"
		return nil
	}
	if !clientAdvertisedTLS13(c.client) {
		trace.Observation = "client did not advertise TLS 1.3"
		return nil
	}
	if err != nil {
		if hasTLSFatalAlert(c.client) || strings.Contains(err.Error(), "remote error: tls:") || errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
			trace.Verdict = "pass"
			trace.Observation = "client rejected TLS 1.2 downgrade sentinel before Finished: " + err.Error()
		} else {
			trace.Observation = "TLS 1.2 handshake did not finish: " + err.Error()
		}
		return nil
	}
	trace.ClientFinishedVerified = true
	trace.Verdict = "fail"
	trace.Observation = "client completed TLS 1.2 handshake despite downgrade sentinel"
	return nil
}

func hasTLSFatalAlert(raw []byte) bool {
	for len(raw) >= 5 {
		length := int(raw[3])<<8 | int(raw[4])
		if len(raw) < 5+length {
			return false
		}
		if raw[0] == 21 && length == 2 && raw[5] == 2 {
			return true
		}
		raw = raw[5+length:]
	}
	return false
}

func clientAdvertisedTLS13(raw []byte) bool {
	if len(raw) < 9 || raw[0] != 22 || raw[5] != 1 {
		return false
	}
	recordEnd := 5 + (int(raw[3]) << 8) + int(raw[4])
	if recordEnd > len(raw) || recordEnd < 9 {
		return false
	}
	hello, err := wire.ParseClientHello(raw[9:recordEnd])
	if err != nil {
		return false
	}
	versions, ok := wire.FindExtension(hello.Extensions, 43)
	return ok && bytes.Contains(versions, []byte{3, 4})
}

type tlsFirstRandom struct {
	prefix []byte
}

func (r *tlsFirstRandom) Read(b []byte) (int, error) {
	n := copy(b, r.prefix)
	r.prefix = r.prefix[n:]
	if n < len(b) {
		_, err := rand.Read(b[n:])
		if err != nil {
			return n, err
		}
	}
	return len(b), nil
}

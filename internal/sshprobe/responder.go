package sshprobe

import (
	"bufio"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

const responderBanner = "SSH-2.0-pqdown-responder"
const unofferedKex = "pqdown-unoffered@localhost"

// SSHResponderTrace records the complete cleartext exchange in both directions.
type SSHResponderTrace struct {
	Case          string `json:"case"`
	ClientHex     string `json:"client_hex"`
	ServerHex     string `json:"server_hex"`
	ClientNewKeys bool   `json:"client_newkeys"`
	Verdict       string `json:"verdict,omitempty"`
	Observation   string `json:"observation"`
}

type sshRecordedConn struct {
	net.Conn
	client []byte
	server []byte
}

func (c *sshRecordedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.client = append(c.client, b[:n]...)
	}
	return n, err
}

func (c *sshRecordedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.server = append(c.server, b[:n]...)
	}
	return n, err
}

func validateResponderListen(address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" {
		return errors.New("SSH responder must listen on 127.0.0.1:PORT")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return errors.New("invalid responder port")
	}
	return nil
}

func validSSHResponderCase(testCase string) bool {
	switch testCase {
	case "baseline", "baseline-p384", "R1-short", "R1-long", "R3-zero", "R4-off-curve", "R4-infinity", "R5-unoffered", "R6-other-length", "R8-bad-signature":
		return true
	}
	return false
}

// RespondSSH serves one local client at a time. A trace is written after each connection.
func RespondSSH(address, testCase string, output io.Writer) error {
	if err := validateResponderListen(address); err != nil {
		return err
	}
	if !validSSHResponderCase(testCase) {
		return fmt.Errorf("unsupported SSH responder case %q", testCase)
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	defer listener.Close()
	encoder := json.NewEncoder(output)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		trace := serveSSHConnection(conn, testCase)
		if err := encoder.Encode(trace); err != nil {
			return err
		}
	}
}

func serveSSHConnection(conn net.Conn, testCase string) SSHResponderTrace {
	c := &sshRecordedConn{Conn: conn}
	defer c.Close()
	return serveSSHRecorded(c, testCase)
}

func serveSSHRecorded(c *sshRecordedConn, testCase string) (trace SSHResponderTrace) {
	trace.Case = testCase
	defer func() {
		trace.ClientHex = hex.EncodeToString(c.client)
		trace.ServerHex = hex.EncodeToString(c.server)
	}()
	c.SetDeadline(time.Now().Add(6 * time.Second))
	r := bufio.NewReader(c)
	clientBanner, err := readBanner(r)
	if err != nil {
		trace.Observation = "client identification: " + err.Error()
		return
	}
	if _, err = io.WriteString(c, responderBanner+"\r\n"); err != nil {
		trace.Observation = err.Error()
		return
	}
	group := KexMLKEM768X25519
	if testCase == "baseline-p384" || testCase == "R4-off-curve" || testCase == "R4-infinity" {
		group = KexMLKEM1024P384
	}
	advertised := group
	if testCase == "R5-unoffered" {
		advertised = unofferedKex
	}
	mine, err := buildKexInit([]string{advertised}, []string{"ssh-ed25519", "ecdsa-sha2-nistp256"})
	if err != nil || writePacket(c, mine) != nil {
		trace.Observation = "server KEXINIT failed"
		return
	}
	message, err := readPacket(r)
	if err != nil {
		if testCase == "R5-unoffered" && errors.Is(err, io.EOF) {
			trace.Verdict = "pass"
			trace.Observation = "client closed after server KEXINIT without key exchange"
			return
		}
		trace.Observation = "client KEXINIT: " + err.Error()
		return
	}
	theirs, err := parseKexInit(message)
	if err == nil && testCase == "R5-unoffered" {
		return observeUnsharedKex(c, r, theirs, trace)
	}
	if err != nil || !contains(theirs.Kex, group) || (!contains(theirs.HostKey, "ssh-ed25519") && !contains(theirs.HostKey, "ecdsa-sha2-nistp256")) {
		trace.Observation = "client did not offer the required hybrid and host key"
		return
	}
	if theirs.Follows && len(theirs.Kex) > 0 && theirs.Kex[0] != group {
		if _, err = readPacket(r); err != nil {
			trace.Observation = "guessed client init: " + err.Error()
			return
		}
	}
	message, err = readPacket(r)
	if err != nil || len(message) == 0 || message[0] != msgKexECDH {
		trace.Observation = "client hybrid init not received"
		return
	}
	p := parser{b: message[1:]}
	clientInit := p.str()
	if p.err != nil || len(p.b) != 0 {
		trace.Observation = "malformed client hybrid init"
		return
	}
	var reply, secret []byte
	if group == KexMLKEM1024P384 {
		reply, secret, err = responderP384(clientInit)
	} else {
		reply, secret, err = responderX25519(clientInit, testCase == "R3-zero")
	}
	if err != nil {
		trace.Observation = "client hybrid init: " + err.Error()
		return
	}
	switch testCase {
	case "R1-short":
		reply = append(reply[:mlkem.CiphertextSize768-1], reply[mlkem.CiphertextSize768:]...)
	case "R1-long":
		reply = append(reply[:mlkem.CiphertextSize768], append([]byte{0}, reply[mlkem.CiphertextSize768:]...)...)
	case "R3-zero":
		clear(reply[mlkem.CiphertextSize768:])
	case "R4-off-curve":
		clear(reply[mlkem.CiphertextSize1024:])
		reply[mlkem.CiphertextSize1024] = 4
	case "R4-infinity":
		reply = append(reply[:mlkem.CiphertextSize1024], 0)
	case "R6-other-length":
		reply = append(reply, make([]byte, mlkem.CiphertextSize1024+97-len(reply))...)
	}
	hostKeyType := ""
	for _, candidate := range theirs.HostKey {
		if candidate == "ssh-ed25519" || candidate == "ecdsa-sha2-nistp256" {
			hostKeyType = candidate
			break
		}
	}
	var keyBlob []byte
	var sign func([]byte) ([]byte, error)
	if hostKeyType == "ssh-ed25519" {
		public, private, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			trace.Observation = keyErr.Error()
			return
		}
		keyBlob = appendString(appendString(nil, []byte(hostKeyType)), public)
		sign = func(hash []byte) ([]byte, error) { return ed25519.Sign(private, hash), nil }
	} else {
		private, keyErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if keyErr != nil {
			trace.Observation = keyErr.Error()
			return
		}
		public, keyErr := private.PublicKey.ECDH()
		if keyErr != nil {
			trace.Observation = keyErr.Error()
			return
		}
		keyBlob = appendString(appendString(appendString(nil, []byte(hostKeyType)), []byte("nistp256")), public.Bytes())
		sign = func(hash []byte) ([]byte, error) {
			digest := sha256.Sum256(hash)
			r, s, signErr := ecdsa.Sign(rand.Reader, private, digest[:])
			if signErr != nil {
				return nil, signErr
			}
			return appendMpint(appendMpint(nil, r.Bytes()), s.Bytes()), nil
		}
	}
	var h = sha256.New()
	if group == KexMLKEM1024P384 {
		h = sha512.New384()
	}
	for _, field := range [][]byte{[]byte(clientBanner), []byte(responderBanner), theirs.Raw, mine, keyBlob, clientInit, reply} {
		h.Write(appendString(nil, field))
	}
	h.Write(secret)
	exchangeHash := h.Sum(nil)
	if testCase == "R8-bad-signature" {
		exchangeHash[0] ^= 1
	}
	signature, err := sign(exchangeHash)
	if err != nil {
		trace.Observation = err.Error()
		return
	}
	sig := appendString(appendString(nil, []byte(hostKeyType)), signature)
	out := appendString([]byte{msgKexReply}, keyBlob)
	out = appendString(out, reply)
	out = appendString(out, sig)
	if err = writePacket(c, out); err != nil {
		trace.Observation = "server reply: " + err.Error()
		return
	}
	if err = writePacket(c, []byte{21}); err != nil {
		trace.Observation = "server NEWKEYS: " + err.Error()
		return
	}
	c.SetReadDeadline(time.Now().Add(800 * time.Millisecond))
	message, err = readPacket(r)
	if err != nil {
		trace.Observation = "client closed before NEWKEYS: " + err.Error()
		return
	}
	trace.ClientNewKeys = len(message) > 0 && message[0] == 21
	if trace.ClientNewKeys {
		trace.Observation = "client sent NEWKEYS"
	} else {
		trace.Observation = fmt.Sprintf("client sent SSH message %d before NEWKEYS", message[0])
	}
	return
}

func observeUnsharedKex(c *sshRecordedConn, r *bufio.Reader, theirs KexInit, trace SSHResponderTrace) SSHResponderTrace {
	if contains(theirs.Kex, unofferedKex) {
		trace.Verdict = "inconclusive"
		trace.Observation = "client offered the test-only method"
		return trace
	}
	c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	for guessed := theirs.Follows; ; guessed = false {
		message, err := readPacket(r)
		if err != nil {
			var disconnect *Disconnect
			if errors.As(err, &disconnect) || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				trace.Verdict = "pass"
				trace.Observation = "client stopped without a negotiated method"
			} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				out := binary.BigEndian.AppendUint32([]byte{msgDisconnect}, 3)
				out = appendString(appendString(out, []byte("no common key exchange")), nil)
				if writePacket(c, out) != nil {
					trace.Verdict = "inconclusive"
					trace.Observation = "server disconnect could not be sent"
				} else {
					trace.Verdict = "pass"
					trace.Observation = "client sent no key exchange before server disconnect"
				}
			} else {
				trace.Verdict = "inconclusive"
				trace.Observation = "client read ended: " + err.Error()
			}
			return trace
		}
		if len(message) == 0 {
			trace.Verdict = "inconclusive"
			trace.Observation = "empty SSH message"
			return trace
		}
		if guessed && message[0] == msgKexECDH {
			continue
		}
		if message[0] == 1 {
			trace.Verdict = "pass"
			trace.Observation = "client disconnected without a negotiated method"
		} else {
			trace.Verdict = "fail"
			trace.ClientNewKeys = message[0] == 21
			trace.Observation = fmt.Sprintf("client sent SSH message %d without a negotiated method", message[0])
		}
		return trace
	}
}

func responderX25519(init []byte, zeroClassical bool) ([]byte, []byte, error) {
	if len(init) != mlkem.EncapsulationKeySize768+32 {
		return nil, nil, errors.New("wrong client hybrid length")
	}
	ek, err := mlkem.NewEncapsulationKey768(init[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return nil, nil, err
	}
	kpq, ciphertext := ek.Encapsulate()
	xk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	var kcl []byte
	if zeroClassical {
		kcl = make([]byte, 32)
	} else {
		kcl, err = x25519Shared(xk, init[mlkem.EncapsulationKeySize768:])
		if err != nil {
			return nil, nil, err
		}
	}
	sum := sha256.Sum256(append(kpq, kcl...))
	point := xk.PublicKey().Bytes()
	if zeroClassical {
		point = make([]byte, 32)
	}
	return append(ciphertext, point...), appendString(nil, sum[:]), nil
}

func responderP384(init []byte) ([]byte, []byte, error) {
	if len(init) != mlkem.EncapsulationKeySize1024+97 {
		return nil, nil, errors.New("wrong P-384 client hybrid length")
	}
	ek, err := mlkem.NewEncapsulationKey1024(init[:mlkem.EncapsulationKeySize1024])
	if err != nil {
		return nil, nil, err
	}
	kpq, ciphertext := ek.Encapsulate()
	xk, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	peer, err := ecdh.P384().NewPublicKey(init[mlkem.EncapsulationKeySize1024:])
	if err != nil {
		return nil, nil, err
	}
	kcl, err := xk.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	sum := sha512.Sum384(append(kpq, kcl...))
	return append(ciphertext, xk.PublicKey().Bytes()...), appendString(nil, sum[:]), nil
}

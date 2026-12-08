package sshprobe

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"
)

const (
	KexMLKEM768X25519  = "mlkem768x25519-sha256"
	KexMLKEM1024P384   = "mlkem1024nistp384-sha384"
	KexCurve25519      = "curve25519-sha256"
	KexCurve25519Libsh = "curve25519-sha256@libssh.org"
	StrictServer       = "kex-strict-s-v00@openssh.com"

	clientBanner = "SSH-2.0-pqdown"
)

var ErrHostSignature = errors.New("host key signature did not verify")

var hostKeyOffer = []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256"}

// Exchange is the outcome of one connection.
type Exchange struct {
	ServerBanner string
	Server       KexInit
	Offered      []string
	Selected     string
	// Verified is true when the server's signature over the exchange hash
	// checked out against the host key it presented.
	Verified    bool
	HostKeyType string
	Fingerprint string
	HostKeyBits int
}

// Refused means the offer had no algorithm in common with the server's
// KEXINIT and the server ended the connection. OpenSSH and Go close without
// sending SSH_MSG_DISCONNECT, so a plain EOF counts.
type Refused struct{ Cause error }

func (r *Refused) Error() string {
	return "no common key exchange algorithm; server closed: " + r.Cause.Error()
}
func (r *Refused) Unwrap() error { return r.Cause }

// Inventory connects, reads the server's KEXINIT, and closes.
func Inventory(address string, timeout time.Duration) (Exchange, error) {
	return run(address, timeout, nil, hostKeyOffer)
}

// Kex offers exactly the given key exchange algorithms and completes the
// first round of whichever one the server accepts.
func Kex(address string, timeout time.Duration, offer []string) (Exchange, error) {
	if len(offer) == 0 {
		return Exchange{}, errors.New("empty key exchange offer")
	}
	return run(address, timeout, offer, hostKeyOffer)
}

// KexWithHostKey offers one host key algorithm for an inventory probe.
func KexWithHostKey(address string, timeout time.Duration, offer []string, hostKey string) (Exchange, error) {
	if len(offer) == 0 || hostKey == "" {
		return Exchange{}, errors.New("empty key exchange or host key offer")
	}
	return run(address, timeout, offer, []string{hostKey})
}

// KexWithChangedOffer sends a hybrid offer through a loopback relay that
// forwards a classical-only KEXINIT to the server. The client retains its
// original bytes for the exchange hash.
func KexWithChangedOffer(address string, timeout time.Duration) (Exchange, error) {
	return runWithChangedKexRelay(address, timeout)
}

func run(address string, timeout time.Duration, offer, hostKeys []string) (Exchange, error) {
	return runWithWireOffer(address, timeout, offer, hostKeys, nil)
}

func runWithWireOffer(address string, timeout time.Duration, offer, hostKeys, wireOffer []string) (Exchange, error) {
	ex := Exchange{Offered: offer}
	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return ex, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return ex, err
	}
	if _, err := conn.Write([]byte(clientBanner + "\r\n")); err != nil {
		return ex, err
	}
	r := bufio.NewReader(conn)
	if ex.ServerBanner, err = readBanner(r); err != nil {
		return ex, err
	}
	payload, err := readPacket(r)
	if err != nil {
		return ex, err
	}
	if ex.Server, err = parseKexInit(payload); err != nil {
		return ex, err
	}
	if offer == nil {
		return ex, nil
	}
	if ex.Server.Follows {
		return ex, errors.New("server sent a guessed key exchange packet; not supported")
	}
	mine, err := buildKexInit(offer, hostKeys)
	if err != nil {
		return ex, err
	}
	selectionOffer := offer
	if wireOffer != nil {
		selectionOffer = wireOffer
	}
	if err := writePacket(conn, mine); err != nil {
		return ex, err
	}
	for _, name := range selectionOffer {
		if contains(ex.Server.Kex, name) {
			ex.Selected = name
			break
		}
	}
	if ex.Selected == "" {
		// No common algorithm. A conforming server disconnects; wait for it.
		_, err := readPacket(r)
		var timeout net.Error
		if err == nil || (errors.As(err, &timeout) && timeout.Timeout()) {
			return ex, errors.New("server kept the connection open without a common key exchange algorithm")
		}
		return ex, &Refused{Cause: err}
	}
	var clientInit, secret []byte
	var finish func(reply []byte) ([]byte, error)
	switch ex.Selected {
	case KexMLKEM768X25519:
		clientInit, finish, err = hybridInit()
	case KexMLKEM1024P384:
		clientInit, finish, err = hybridP384Init()
	case KexCurve25519, KexCurve25519Libsh:
		clientInit, finish, err = x25519Init()
	default:
		return ex, fmt.Errorf("key exchange %s is not implemented", ex.Selected)
	}
	if err != nil {
		return ex, err
	}
	if err := writePacket(conn, appendString([]byte{msgKexECDH}, clientInit)); err != nil {
		return ex, err
	}
	payload, err = readPacket(r)
	if err != nil {
		return ex, err
	}
	if payload[0] != msgKexReply {
		return ex, fmt.Errorf("expected key exchange reply, got message %d", payload[0])
	}
	p := parser{b: payload[1:]}
	hostKey, serverReply, sig := p.str(), p.str(), p.str()
	if p.err != nil || len(p.b) != 0 {
		return ex, errors.New("malformed key exchange reply")
	}
	if secret, err = finish(serverReply); err != nil {
		return ex, err
	}
	h := sha256.New()
	if ex.Selected == KexMLKEM1024P384 {
		h = sha512.New384()
	}
	for _, field := range [][]byte{[]byte(clientBanner), []byte(ex.ServerBanner), mine, ex.Server.Raw, hostKey, clientInit, serverReply} {
		h.Write(appendString(nil, field))
	}
	h.Write(secret)
	sum := sha256.Sum256(hostKey)
	ex.Fingerprint = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	if ex.HostKeyType, err = verifyHostSignature(hostKey, sig, h.Sum(nil)); err != nil {
		return ex, fmt.Errorf("host key signature: %w", err)
	}
	ex.Verified = true
	ex.HostKeyBits = hostKeyBits(hostKey)
	return ex, nil
}

func replaceKexOffer(original []byte, names []string) ([]byte, error) {
	if len(original) < 21 || original[0] != msgKexInit {
		return nil, errors.New("invalid client KEXINIT")
	}
	length := int(binary.BigEndian.Uint32(original[17:21]))
	if length > len(original)-21 {
		return nil, errors.New("truncated client KEXINIT")
	}
	changed := append([]byte(nil), original[:17]...)
	changed = appendString(changed, []byte(strings.Join(names, ",")))
	changed = append(changed, original[21+length:]...)
	return changed, nil
}

// hybridInit implements mlkem768x25519-sha256. The shared secret enters the
// exchange hash as a string holding SHA-256(K_PQ || K_CL).
func hybridInit() ([]byte, func([]byte) ([]byte, error), error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	xk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	init := append(dk.EncapsulationKey().Bytes(), xk.PublicKey().Bytes()...)
	return init, func(reply []byte) ([]byte, error) {
		if len(reply) != mlkem.CiphertextSize768+32 {
			return nil, fmt.Errorf("hybrid reply is %d bytes, want %d", len(reply), mlkem.CiphertextSize768+32)
		}
		kpq, err := dk.Decapsulate(reply[:mlkem.CiphertextSize768])
		if err != nil {
			return nil, err
		}
		kcl, err := x25519Shared(xk, reply[mlkem.CiphertextSize768:])
		if err != nil {
			return nil, err
		}
		k := sha256.Sum256(append(kpq, kcl...))
		return appendString(nil, k[:]), nil
	}, nil
}

// hybridP384Init implements mlkem1024nistp384-sha384. RFC 10042 permits
// compressed P-384 points, so the peer point is normalized before ECDH.
func hybridP384Init() ([]byte, func([]byte) ([]byte, error), error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, nil, err
	}
	ec, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	init := append(dk.EncapsulationKey().Bytes(), ec.PublicKey().Bytes()...)
	return init, func(reply []byte) ([]byte, error) {
		if len(reply) < mlkem.CiphertextSize1024+1 {
			return nil, fmt.Errorf("short P-384 hybrid reply: %d bytes", len(reply))
		}
		kpq, err := dk.Decapsulate(reply[:mlkem.CiphertextSize1024])
		if err != nil {
			return nil, err
		}
		point := reply[mlkem.CiphertextSize1024:]
		if len(point) == 49 && (point[0] == 2 || point[0] == 3) {
			x, y := elliptic.UnmarshalCompressed(elliptic.P384(), point)
			if x == nil {
				return nil, errors.New("invalid compressed P-384 point")
			}
			point = elliptic.Marshal(elliptic.P384(), x, y)
		}
		peer, err := ecdh.P384().NewPublicKey(point)
		if err != nil {
			return nil, err
		}
		kcl, err := ec.ECDH(peer)
		if err != nil {
			return nil, err
		}
		k := sha512.Sum384(append(kpq, kcl...))
		return appendString(nil, k[:]), nil
	}, nil
}

// x25519Init implements curve25519-sha256. The shared secret is an mpint.
func x25519Init() ([]byte, func([]byte) ([]byte, error), error) {
	xk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return xk.PublicKey().Bytes(), func(reply []byte) ([]byte, error) {
		k, err := x25519Shared(xk, reply)
		if err != nil {
			return nil, err
		}
		return appendMpint(nil, k), nil
	}, nil
}

func x25519Shared(priv *ecdh.PrivateKey, peer []byte) ([]byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(peer)
	if err != nil {
		return nil, err
	}
	return priv.ECDH(pub)
}

func verifyHostSignature(keyBlob, sigBlob, exchangeHash []byte) (string, error) {
	kp := parser{b: keyBlob}
	keyType := string(kp.str())
	sp := parser{b: sigBlob}
	sigType, sig := string(sp.str()), sp.str()
	if kp.err != nil || sp.err != nil || len(sp.b) != 0 {
		return "", errors.New("malformed key or signature blob")
	}
	switch keyType {
	case "ssh-ed25519":
		pub := kp.str()
		if kp.err != nil || len(kp.b) != 0 || len(pub) != ed25519.PublicKeySize || sigType != keyType {
			return "", errors.New("malformed ed25519 host key")
		}
		if !ed25519.Verify(pub, exchangeHash, sig) {
			return "", fmt.Errorf("%w: ed25519", ErrHostSignature)
		}
	case "ecdsa-sha2-nistp256":
		curve, point := string(kp.str()), kp.str()
		if kp.err != nil || len(kp.b) != 0 || curve != "nistp256" || sigType != keyType {
			return "", errors.New("malformed ecdsa host key")
		}
		if _, err := ecdh.P256().NewPublicKey(point); err != nil {
			return "", err
		}
		x, y := new(big.Int).SetBytes(point[1:33]), new(big.Int).SetBytes(point[33:65])
		rs := parser{b: sig}
		r, s := new(big.Int).SetBytes(rs.str()), new(big.Int).SetBytes(rs.str())
		if rs.err != nil || len(rs.b) != 0 {
			return "", errors.New("malformed ecdsa signature")
		}
		digest := sha256.Sum256(exchangeHash)
		if !ecdsa.Verify(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, digest[:], r, s) {
			return "", fmt.Errorf("%w: ecdsa", ErrHostSignature)
		}
	case "ssh-rsa":
		e, n := new(big.Int).SetBytes(kp.str()), new(big.Int).SetBytes(kp.str())
		if kp.err != nil || len(kp.b) != 0 || !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 || n.BitLen() < 2048 {
			return "", errors.New("malformed or undersized rsa host key")
		}
		pub := &rsa.PublicKey{N: n, E: int(e.Int64())}
		// RFC 8332 allows a signature shorter than the modulus.
		if len(sig) < pub.Size() {
			sig = append(bytes.Repeat([]byte{0}, pub.Size()-len(sig)), sig...)
		}
		var err error
		switch sigType {
		case "rsa-sha2-256":
			d := sha256.Sum256(exchangeHash)
			err = rsa.VerifyPKCS1v15(pub, crypto.SHA256, d[:], sig)
		case "rsa-sha2-512":
			d := sha512.Sum512(exchangeHash)
			err = rsa.VerifyPKCS1v15(pub, crypto.SHA512, d[:], sig)
		default:
			err = fmt.Errorf("unexpected rsa signature type %q", sigType)
		}
		if err != nil {
			return "", fmt.Errorf("%w: rsa: %v", ErrHostSignature, err)
		}
	default:
		return "", fmt.Errorf("host key type %q is not implemented", keyType)
	}
	return keyType, nil
}

func hostKeyBits(keyBlob []byte) int {
	p := parser{b: keyBlob}
	switch string(p.str()) {
	case "ssh-ed25519":
		if len(p.str()) == ed25519.PublicKeySize && p.err == nil && len(p.b) == 0 {
			return 256
		}
	case "ecdsa-sha2-nistp256":
		if string(p.str()) == "nistp256" && len(p.str()) == 65 && p.err == nil && len(p.b) == 0 {
			return 256
		}
	case "ssh-rsa":
		p.str()
		n := p.str()
		if p.err == nil && len(p.b) == 0 {
			return new(big.Int).SetBytes(n).BitLen()
		}
	}
	return 0
}

func contains(list []string, name string) bool {
	for _, v := range list {
		if v == name {
			return true
		}
	}
	return false
}

package handshake

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/groups"
	"github.com/adilalperenciftci/pqdown/internal/wire"
)

type TLS12Result struct {
	Verified          bool
	DowngradeSentinel bool
	CipherSuite       uint16
	Group             uint16
	Events            []Event
}
type tls12Client struct {
	conn    net.Conn
	pending []byte
	events  []Event
}

func DialTLS12(addr string, cfg Config) (TLS12Result, error) {
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.Timeout < 0 || cfg.ServerName == "" {
		return TLS12Result{}, errors.New("invalid TLS 1.2 configuration")
	}
	conn, err := net.DialTimeout("tcp", addr, cfg.Timeout)
	if err != nil {
		return TLS12Result{}, err
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(cfg.Timeout)); err != nil {
		return TLS12Result{}, err
	}
	c := &tls12Client{conn: conn}
	result, err := c.run(cfg)
	result.Events = c.events
	return result, err
}

func (c *tls12Client) run(cfg Config) (TLS12Result, error) {
	var result TLS12Result
	var clientRandom [32]byte
	if _, err := rand.Read(clientRandom[:]); err != nil {
		return result, err
	}
	ext := []wire.Extension{}
	if net.ParseIP(cfg.ServerName) == nil {
		name, err := wire.Vec16([]byte{0}, []byte(cfg.ServerName))
		if err != nil {
			return result, err
		}
		sni, err := wire.Vec16(nil, name)
		if err != nil {
			return result, err
		}
		ext = append(ext, wire.Extension{Type: 0, Data: sni})
	}
	ext = append(ext, clientALPN())
	groupData, err := wire.Vec16(nil, wire.Put16(wire.Put16(wire.Put16(nil, groups.X25519), groups.SecP256r1), groups.SecP384r1))
	if err != nil {
		return result, err
	}
	ext = append(ext, wire.Extension{Type: 10, Data: groupData})
	ext = append(ext, wire.Extension{Type: 11, Data: []byte{1, 0}})
	sigs := []uint16{0x0403, 0x0503, 0x0401, 0x0501, 0x0804, 0x0805}
	var sigBytes []byte
	for _, scheme := range sigs {
		sigBytes = wire.Put16(sigBytes, scheme)
	}
	sigData, err := wire.Vec16(nil, sigBytes)
	if err != nil {
		return result, err
	}
	ext = append(ext, wire.Extension{Type: 13, Data: sigData}, wire.Extension{Type: 23, Data: nil})
	hello := wire.ClientHello{LegacyVersion: 0x0303, Random: clientRandom, CipherSuites: []uint16{0xc02b, 0xc02f}, Extensions: ext}
	body, err := wire.MarshalClientHello(hello)
	if err != nil {
		return result, err
	}
	transcript, err := c.sendPlain(1, body)
	if err != nil {
		return result, err
	}
	typ, body, raw, err := c.nextPlain()
	if err != nil {
		return result, err
	}
	if typ != 2 {
		return result, fmt.Errorf("expected TLS 1.2 ServerHello; got %d", typ)
	}
	sh, err := wire.ParseServerHello(body)
	if err != nil {
		return result, err
	}
	if sh.LegacyVersion != 0x0303 || sh.CompressionMethod != 0 {
		return result, errors.New("invalid TLS 1.2 ServerHello")
	}
	if sh.CipherSuite != 0xc02b && sh.CipherSuite != 0xc02f {
		return result, fmt.Errorf("unsupported TLS 1.2 cipher suite 0x%04x", sh.CipherSuite)
	}
	result.CipherSuite = sh.CipherSuite
	result.DowngradeSentinel = bytes.Equal(sh.Random[24:], []byte{0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01})
	transcript = append(transcript, raw...)
	typ, body, raw, err = c.nextPlain()
	if err != nil {
		return result, err
	}
	if typ != 11 {
		return result, fmt.Errorf("expected TLS 1.2 Certificate; got %d", typ)
	}
	cert, err := verifyTLS12Certificate(body, cfg)
	if err != nil {
		return result, AuthenticationError{Stage: "certificate", Cause: err}
	}
	transcript = append(transcript, raw...)
	typ, body, raw, err = c.nextPlain()
	if err != nil {
		return result, err
	}
	if typ != 12 {
		return result, fmt.Errorf("expected ServerKeyExchange; got %d", typ)
	}
	group, serverPublic, err := verifyTLS12ServerKeyExchange(cert, body, clientRandom[:], sh.Random[:])
	if err != nil {
		return result, AuthenticationError{Stage: "server-key-exchange", Cause: err}
	}
	result.Group = group
	transcript = append(transcript, raw...)
	typ, body, raw, err = c.nextPlain()
	if err != nil {
		return result, err
	}
	if typ != 14 || len(body) != 0 {
		return result, errors.New("missing ServerHelloDone")
	}
	transcript = append(transcript, raw...)
	share, err := groups.Generate(group)
	if err != nil {
		return result, err
	}
	preMaster, err := share.Shared(serverPublic)
	if err != nil {
		return result, err
	}
	clientKeyExchange, err := wire.Vec8(nil, share.Public)
	if err != nil {
		return result, err
	}
	raw, err = c.sendPlain(16, clientKeyExchange)
	if err != nil {
		return result, err
	}
	transcript = append(transcript, raw...)
	var master []byte
	if wire.CountExtension(sh.Extensions, 23) == 1 {
		h := sha256.Sum256(transcript)
		master = tls12PRF(preMaster, "extended master secret", h[:], 48)
	} else {
		master = tls12PRF(preMaster, "master secret", append(append([]byte(nil), clientRandom[:]...), sh.Random[:]...), 48)
	}
	seed := append(append([]byte(nil), sh.Random[:]...), clientRandom[:]...)
	keys := tls12PRF(master, "key expansion", seed, 40)
	clientCipher, err := newTLS12Cipher(keys[:16], keys[32:36])
	if err != nil {
		return result, err
	}
	serverCipher, err := newTLS12Cipher(keys[16:32], keys[36:40])
	if err != nil {
		return result, err
	}
	if err = wire.WriteRecord(c.conn, 20, []byte{1}); err != nil {
		return result, err
	}
	h := sha256.Sum256(transcript)
	clientVerify := tls12PRF(master, "client finished", h[:], 12)
	finished, err := wire.MarshalHandshake(20, clientVerify)
	if err != nil {
		return result, err
	}
	encrypted, err := clientCipher.seal(22, finished)
	if err != nil {
		return result, err
	}
	if err = wire.WriteRecord(c.conn, 22, encrypted); err != nil {
		return result, err
	}
	c.events = append(c.events, Event{Direction: "sent", Type: 20, Bytes: finished})
	transcript = append(transcript, finished...)
	for {
		if len(c.pending) > 0 {
			typ, _, rest, e := wire.SplitHandshake(c.pending)
			if e != nil {
				return result, e
			}
			raw := append([]byte(nil), c.pending[:len(c.pending)-len(rest)]...)
			c.pending = rest
			if typ != 4 {
				return result, fmt.Errorf("unexpected TLS 1.2 post-server message %d", typ)
			}
			transcript = append(transcript, raw...)
			c.events = append(c.events, Event{Direction: "received", Type: typ, Bytes: raw})
			continue
		}
		rec, e := wire.ReadRecord(c.conn)
		if e != nil {
			return result, e
		}
		if rec.Type == 20 {
			if !bytes.Equal(rec.Payload, []byte{1}) {
				return result, errors.New("invalid TLS 1.2 change_cipher_spec")
			}
			break
		}
		if rec.Type == 21 {
			if len(rec.Payload) != 2 {
				return result, errors.New("malformed TLS 1.2 alert")
			}
			return result, AlertError{Level: rec.Payload[0], Description: rec.Payload[1]}
		}
		if rec.Type != 22 {
			return result, fmt.Errorf("unexpected TLS 1.2 record %d", rec.Type)
		}
		c.pending = append(c.pending, rec.Payload...)
	}
	rec, err := wire.ReadRecord(c.conn)
	if err != nil {
		return result, err
	}
	if rec.Type != 22 {
		return result, fmt.Errorf("expected encrypted TLS 1.2 Finished; got record %d", rec.Type)
	}
	plain, err := serverCipher.open(22, rec.Payload)
	if err != nil {
		return result, AuthenticationError{Stage: "tls12-record", Cause: err}
	}
	typ, body, rest, err := wire.SplitHandshake(plain)
	if err != nil {
		return result, err
	}
	if typ != 20 || len(rest) != 0 {
		return result, errors.New("missing TLS 1.2 server Finished")
	}
	h = sha256.Sum256(transcript)
	expected := tls12PRF(master, "server finished", h[:], 12)
	if !bytes.Equal(body, expected) {
		return result, AuthenticationError{Stage: "tls12-finished"}
	}
	c.events = append(c.events, Event{Direction: "received", Type: 20, Bytes: plain})
	result.Verified = true
	return result, nil
}

func (c *tls12Client) sendPlain(typ byte, body []byte) ([]byte, error) {
	raw, err := wire.MarshalHandshake(typ, body)
	if err != nil {
		return nil, err
	}
	if err = wire.WriteRecord(c.conn, 22, raw); err != nil {
		return nil, err
	}
	c.events = append(c.events, Event{Direction: "sent", Type: typ, Bytes: append([]byte(nil), raw...)})
	return raw, nil
}
func (c *tls12Client) nextPlain() (byte, []byte, []byte, error) {
	for {
		if len(c.pending) >= 4 {
			typ, body, rest, err := wire.SplitHandshake(c.pending)
			if err == nil {
				raw := append([]byte(nil), c.pending[:len(c.pending)-len(rest)]...)
				c.pending = rest
				c.events = append(c.events, Event{Direction: "received", Type: typ, Bytes: raw})
				return typ, body, raw, nil
			}
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				return 0, nil, nil, err
			}
		}
		rec, err := wire.ReadRecord(c.conn)
		if err != nil {
			return 0, nil, nil, err
		}
		if rec.Type == 21 {
			if len(rec.Payload) != 2 {
				return 0, nil, nil, errors.New("malformed TLS 1.2 alert")
			}
			return 0, nil, nil, AlertError{Level: rec.Payload[0], Description: rec.Payload[1]}
		}
		if rec.Type != 22 {
			return 0, nil, nil, fmt.Errorf("expected TLS 1.2 handshake record; got %d", rec.Type)
		}
		if len(c.pending)+len(rec.Payload) > wire.MaxHandshake+4 {
			return 0, nil, nil, errors.New("TLS 1.2 flight too large")
		}
		c.pending = append(c.pending, rec.Payload...)
	}
}

func verifyTLS12Certificate(body []byte, cfg Config) (*x509.Certificate, error) {
	c := wire.NewCursor(body)
	list, err := c.Vec24()
	if err != nil {
		return nil, err
	}
	if err = c.End(); err != nil {
		return nil, err
	}
	entries := wire.NewCursor(list)
	var chain []*x509.Certificate
	for entries.Remaining() > 0 {
		if len(chain) >= 32 {
			return nil, errors.New("certificate chain too long")
		}
		der, e := entries.Vec24()
		if e != nil {
			return nil, e
		}
		cert, e := x509.ParseCertificate(der)
		if e != nil {
			return nil, e
		}
		chain = append(chain, cert)
	}
	if len(chain) == 0 {
		return nil, errors.New("empty certificate chain")
	}
	if cfg.SkipCertificateChainVerification {
		return chain[0], nil
	}
	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		intermediates.AddCert(cert)
	}
	_, err = chain[0].Verify(x509.VerifyOptions{DNSName: cfg.ServerName, Roots: cfg.RootCAs, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return chain[0], err
}

func verifyTLS12ServerKeyExchange(cert *x509.Certificate, body, clientRandom, serverRandom []byte) (uint16, []byte, error) {
	c := wire.NewCursor(body)
	curveType, err := c.U8()
	if err != nil {
		return 0, nil, err
	}
	if curveType != 3 {
		return 0, nil, errors.New("unsupported ECDHE curve type")
	}
	group, err := c.U16()
	if err != nil {
		return 0, nil, err
	}
	if group != groups.X25519 && group != groups.SecP256r1 && group != groups.SecP384r1 {
		return 0, nil, errors.New("unsupported TLS 1.2 ECDHE group")
	}
	share, err := c.Vec8()
	if err != nil {
		return 0, nil, err
	}
	paramsLen := len(body) - c.Remaining()
	scheme, err := c.U16()
	if err != nil {
		return 0, nil, err
	}
	signature, err := c.Vec16()
	if err != nil {
		return 0, nil, err
	}
	if err = c.End(); err != nil {
		return 0, nil, err
	}
	var algorithm x509.SignatureAlgorithm
	switch scheme {
	case 0x0403:
		algorithm = x509.ECDSAWithSHA256
	case 0x0503:
		algorithm = x509.ECDSAWithSHA384
	case 0x0401:
		algorithm = x509.SHA256WithRSA
	case 0x0501:
		algorithm = x509.SHA384WithRSA
	case 0x0804:
		algorithm = x509.SHA256WithRSAPSS
	case 0x0805:
		algorithm = x509.SHA384WithRSAPSS
	default:
		return 0, nil, fmt.Errorf("unsupported TLS 1.2 signature scheme 0x%04x", scheme)
	}
	signed := make([]byte, 0, 64+paramsLen)
	signed = append(signed, clientRandom...)
	signed = append(signed, serverRandom...)
	signed = append(signed, body[:paramsLen]...)
	if err = cert.CheckSignature(algorithm, signed, signature); err != nil {
		return 0, nil, err
	}
	return group, share, nil
}

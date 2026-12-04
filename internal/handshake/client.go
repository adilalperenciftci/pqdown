package handshake

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/groups"
	"github.com/adilalperenciftci/pqdown/internal/wire"
)

var hrrRandom = [32]byte{0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c}

type Config struct {
	ServerName string
	RootCAs    *x509.CertPool
	Groups     []uint16
	Shares     []uint16
	Timeout    time.Duration
}

type Event struct {
	Direction string
	Type      byte
	Bytes     []byte
}
type Result struct {
	Group       uint16
	CipherSuite uint16
	Verified    bool
	UsedHRR     bool
	Events      []Event
}
type AlertError struct{ Level, Description byte }

func (e AlertError) Error() string {
	return fmt.Sprintf("TLS alert level=%d description=%d", e.Level, e.Description)
}

type client struct {
	conn        net.Conn
	buf         []byte
	readCipher  *trafficCipher
	writeCipher *trafficCipher
	events      []Event
}

func Dial(addr string, cfg Config) (Result, error) {
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.Timeout < 0 {
		return Result{}, errors.New("negative timeout")
	}
	if cfg.ServerName == "" {
		return Result{}, errors.New("server name required for certificate verification")
	}
	if len(cfg.Groups) == 0 {
		cfg.Groups = append([]uint16(nil), groups.All...)
	}
	if len(cfg.Shares) == 0 {
		cfg.Shares = []uint16{cfg.Groups[0]}
	}
	for _, id := range cfg.Shares {
		if !contains(cfg.Groups, id) {
			return Result{}, fmt.Errorf("share %s absent from supported groups", groups.Name(id))
		}
	}
	conn, err := net.DialTimeout("tcp", addr, cfg.Timeout)
	if err != nil {
		return Result{}, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(cfg.Timeout)); err != nil {
		return Result{}, err
	}
	c := &client{conn: conn}
	result, err := c.run(cfg)
	result.Events = c.events
	return result, err
}

func contains(hay []uint16, needle uint16) bool {
	for _, v := range hay {
		if v == needle {
			return true
		}
	}
	return false
}

func (c *client) run(cfg Config) (Result, error) {
	var out Result
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return out, err
	}
	sid := make([]byte, 32)
	if _, err := rand.Read(sid); err != nil {
		return out, err
	}
	shares := make(map[uint16]*groups.Share, len(cfg.Shares))
	for _, id := range cfg.Shares {
		if _, exists := shares[id]; exists {
			return out, errors.New("duplicate client key share")
		}
		s, err := groups.Generate(id)
		if err != nil {
			return out, err
		}
		shares[id] = s
	}
	hello, err := buildHello(cfg, random, sid, shares, nil)
	if err != nil {
		return out, err
	}
	ch1, err := wire.MarshalClientHello(hello)
	if err != nil {
		return out, err
	}
	transcript, err := c.sendHandshake(1, ch1, nil)
	if err != nil {
		return out, err
	}
	var sh wire.ServerHello
	var shRaw []byte
	var selectedShare *groups.Share
	for {
		typ, body, raw, e := c.nextHandshake()
		if e != nil {
			return out, e
		}
		if typ != 2 {
			return out, fmt.Errorf("expected ServerHello; got handshake type %d", typ)
		}
		sh, e = wire.ParseServerHello(body)
		if e != nil {
			return out, e
		}
		if e = validateServerHello(sh, sid); e != nil {
			return out, e
		}
		shRaw = raw
		if sh.Random != hrrRandom {
			break
		}
		if out.UsedHRR {
			return out, errors.New("second HelloRetryRequest")
		}
		out.UsedHRR = true
		selected, e := hrrGroup(sh.Extensions)
		if e != nil {
			return out, e
		}
		if !contains(cfg.Groups, selected) {
			return out, errors.New("HelloRetryRequest selected unoffered group")
		}
		if _, exists := shares[selected]; exists {
			return out, errors.New("HelloRetryRequest selected an existing key share")
		}
		s, err := groups.Generate(selected)
		if err != nil {
			return out, err
		}
		shares = map[uint16]*groups.Share{selected: s}
		cookie, _ := wire.FindExtension(sh.Extensions, 44)
		hello, err = buildHello(cfg, random, sid, shares, cookie)
		if err != nil {
			return out, err
		}
		ch2, e := wire.MarshalClientHello(hello)
		if e != nil {
			return out, e
		}
		suite, e := selectSuite(sh.CipherSuite)
		if e != nil {
			return out, e
		}
		h := digest(suite, transcript)
		transcript, e = wire.MarshalHandshake(254, h)
		if e != nil {
			return out, e
		}
		transcript = append(transcript, raw...)
		transcript, e = c.sendHandshake(1, ch2, transcript)
		if e != nil {
			return out, e
		}
	}
	transcript = append(transcript, shRaw...)
	out.CipherSuite = sh.CipherSuite
	suite, err := selectSuite(sh.CipherSuite)
	if err != nil {
		return out, err
	}
	group, serverShare, err := serverKeyShare(sh.Extensions)
	if err != nil {
		return out, err
	}
	selectedShare = shares[group]
	if selectedShare == nil {
		return out, fmt.Errorf("server selected unoffered key share %s", groups.Name(group))
	}
	out.Group = group
	shared, err := selectedShare.Shared(serverShare)
	if err != nil {
		return out, err
	}
	clientSecret, serverSecret, err := handshakeSecrets(suite, shared, transcript)
	if err != nil {
		return out, err
	}
	c.readCipher, err = newTrafficCipher(suite, serverSecret)
	if err != nil {
		return out, err
	}
	c.writeCipher, err = newTrafficCipher(suite, clientSecret)
	if err != nil {
		return out, err
	}
	if transcript, err = c.expect(8, transcript); err != nil {
		return out, err
	}
	var cert *x509.Certificate
	typ, body, raw, err := c.nextHandshake()
	if err != nil {
		return out, err
	}
	if typ != 11 {
		return out, fmt.Errorf("expected Certificate; got handshake type %d", typ)
	}
	cert, err = verifyCertificate(body, cfg)
	if err != nil {
		return out, err
	}
	transcript = append(transcript, raw...)
	typ, body, raw, err = c.nextHandshake()
	if err != nil {
		return out, err
	}
	if typ != 15 {
		return out, fmt.Errorf("expected CertificateVerify; got handshake type %d", typ)
	}
	if err = verifyCertificateSignature(cert, body, digest(suite, transcript)); err != nil {
		return out, err
	}
	transcript = append(transcript, raw...)
	typ, body, raw, err = c.nextHandshake()
	if err != nil {
		return out, err
	}
	if typ != 20 {
		return out, fmt.Errorf("expected Finished; got handshake type %d", typ)
	}
	expected, err := finishedMAC(suite, serverSecret, transcript)
	if err != nil {
		return out, err
	}
	if subtle.ConstantTimeCompare(expected, body) != 1 {
		return out, errors.New("server Finished mismatch")
	}
	transcript = append(transcript, raw...)
	clientFinished, err := finishedMAC(suite, clientSecret, transcript)
	if err != nil {
		return out, err
	}
	if _, err = c.sendHandshake(20, clientFinished, transcript); err != nil {
		return out, err
	}
	out.Verified = true
	return out, nil
}

func buildHello(cfg Config, random [32]byte, sid []byte, shares map[uint16]*groups.Share, cookie []byte) (wire.ClientHello, error) {
	h := wire.ClientHello{LegacyVersion: 0x0303, Random: random, SessionID: sid, CipherSuites: []uint16{0x1301, 0x1302}}
	if net.ParseIP(cfg.ServerName) == nil {
		name := []byte(cfg.ServerName)
		entry, err := wire.Vec16([]byte{0}, name)
		if err != nil {
			return h, err
		}
		sni, err := wire.Vec16(nil, entry)
		if err != nil {
			return h, err
		}
		h.Extensions = append(h.Extensions, wire.Extension{Type: 0, Data: sni})
	}
	var gs []byte
	for _, id := range cfg.Groups {
		gs = wire.Put16(gs, id)
	}
	groupData, err := wire.Vec16(nil, gs)
	if err != nil {
		return h, err
	}
	h.Extensions = append(h.Extensions, wire.Extension{Type: 10, Data: groupData})
	var sigs []byte
	for _, id := range []uint16{0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0807, 0x0809, 0x080a, 0x080b} {
		sigs = wire.Put16(sigs, id)
	}
	sigData, err := wire.Vec16(nil, sigs)
	if err != nil {
		return h, err
	}
	h.Extensions = append(h.Extensions, wire.Extension{Type: 13, Data: sigData})
	h.Extensions = append(h.Extensions, wire.Extension{Type: 43, Data: []byte{2, 3, 4}})
	if cookie != nil {
		h.Extensions = append(h.Extensions, wire.Extension{Type: 44, Data: cookie})
	}
	var ks []byte
	for _, id := range cfg.Groups {
		if s, ok := shares[id]; ok {
			ks = wire.Put16(ks, id)
			ks, err = wire.Vec16(ks, s.Public)
			if err != nil {
				return h, err
			}
		}
	}
	shareData, err := wire.Vec16(nil, ks)
	if err != nil {
		return h, err
	}
	h.Extensions = append(h.Extensions, wire.Extension{Type: 51, Data: shareData})
	return h, nil
}

func validateServerHello(sh wire.ServerHello, sid []byte) error {
	if sh.LegacyVersion != 0x0303 || sh.CompressionMethod != 0 || !bytes.Equal(sh.SessionID, sid) {
		return errors.New("invalid ServerHello legacy fields")
	}
	for _, typ := range []uint16{43, 51} {
		if wire.CountExtension(sh.Extensions, typ) != 1 {
			return fmt.Errorf("ServerHello extension %d count is not one", typ)
		}
	}
	v, _ := wire.FindExtension(sh.Extensions, 43)
	if !bytes.Equal(v, []byte{3, 4}) {
		return errors.New("ServerHello did not select TLS 1.3")
	}
	return nil
}

func hrrGroup(ext []wire.Extension) (uint16, error) {
	b, _ := wire.FindExtension(ext, 51)
	if len(b) != 2 {
		return 0, errors.New("invalid HelloRetryRequest key share")
	}
	return binary.BigEndian.Uint16(b), nil
}
func serverKeyShare(ext []wire.Extension) (uint16, []byte, error) {
	b, _ := wire.FindExtension(ext, 51)
	c := wire.NewCursor(b)
	id, e := c.U16()
	if e != nil {
		return 0, nil, e
	}
	share, e := c.Vec16()
	if e != nil {
		return 0, nil, e
	}
	if e = c.End(); e != nil {
		return 0, nil, e
	}
	return id, share, nil
}

func (c *client) sendHandshake(typ byte, body, transcript []byte) ([]byte, error) {
	raw, err := wire.MarshalHandshake(typ, body)
	if err != nil {
		return nil, err
	}
	var record []byte
	if c.writeCipher == nil {
		if len(raw) > wire.MaxRecord {
			return nil, errors.New("ClientHello exceeds record limit")
		}
		record = []byte{22, 3, 3, byte(len(raw) >> 8), byte(len(raw))}
		record = append(record, raw...)
	} else {
		record, err = c.writeCipher.seal(raw, 22)
		if err != nil {
			return nil, err
		}
	}
	if err = writeAll(c.conn, record); err != nil {
		return nil, err
	}
	c.events = append(c.events, Event{Direction: "sent", Type: typ, Bytes: append([]byte(nil), raw...)})
	return append(transcript, raw...), nil
}
func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, e := w.Write(b)
		if e != nil {
			return e
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func (c *client) nextHandshake() (byte, []byte, []byte, error) {
	for {
		if len(c.buf) >= 4 {
			typ, body, rest, err := wire.SplitHandshake(c.buf)
			if err == nil {
				raw := append([]byte(nil), c.buf[:len(c.buf)-len(rest)]...)
				c.buf = rest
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
		if rec.Type == 20 {
			if !bytes.Equal(rec.Payload, []byte{1}) {
				return 0, nil, nil, errors.New("invalid change_cipher_spec")
			}
			continue
		}
		if rec.Type == 21 {
			if len(rec.Payload) != 2 {
				return 0, nil, nil, errors.New("malformed TLS alert")
			}
			return 0, nil, nil, AlertError{rec.Payload[0], rec.Payload[1]}
		}
		var fragment []byte
		if c.readCipher == nil {
			if rec.Type != 22 {
				return 0, nil, nil, fmt.Errorf("expected plaintext handshake record; got %d", rec.Type)
			}
			fragment = rec.Payload
		} else {
			if rec.Type != 23 {
				return 0, nil, nil, fmt.Errorf("expected encrypted record; got %d", rec.Type)
			}
			innerType, plain, e := c.readCipher.open(rec.Payload)
			if e != nil {
				return 0, nil, nil, fmt.Errorf("record authentication: %w", e)
			}
			if innerType == 21 {
				if len(plain) != 2 {
					return 0, nil, nil, errors.New("malformed encrypted TLS alert")
				}
				return 0, nil, nil, AlertError{plain[0], plain[1]}
			}
			if innerType != 22 {
				return 0, nil, nil, fmt.Errorf("expected encrypted handshake; got %d", innerType)
			}
			fragment = plain
		}
		if len(c.buf)+len(fragment) > wire.MaxHandshake+4 {
			return 0, nil, nil, errors.New("handshake flight too large")
		}
		c.buf = append(c.buf, fragment...)
	}
}
func (c *client) expect(expected byte, transcript []byte) ([]byte, error) {
	typ, _, raw, err := c.nextHandshake()
	if err != nil {
		return nil, err
	}
	if typ != expected {
		return nil, fmt.Errorf("expected handshake type %d; got %d", expected, typ)
	}
	return append(transcript, raw...), nil
}

func verifyCertificate(body []byte, cfg Config) (*x509.Certificate, error) {
	c := wire.NewCursor(body)
	ctx, e := c.Vec8()
	if e != nil {
		return nil, e
	}
	if len(ctx) != 0 {
		return nil, errors.New("unexpected certificate request context")
	}
	list, e := c.Vec24()
	if e != nil {
		return nil, e
	}
	if e = c.End(); e != nil {
		return nil, e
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
		if _, e = entries.Vec16(); e != nil {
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
	intermediate := x509.NewCertPool()
	for _, cert := range chain[1:] {
		intermediate.AddCert(cert)
	}
	_, e = chain[0].Verify(x509.VerifyOptions{DNSName: cfg.ServerName, Roots: cfg.RootCAs, Intermediates: intermediate, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	if e != nil {
		return nil, fmt.Errorf("certificate verification: %w", e)
	}
	return chain[0], nil
}

func verifyCertificateSignature(cert *x509.Certificate, body, transcriptHash []byte) error {
	c := wire.NewCursor(body)
	scheme, e := c.U16()
	if e != nil {
		return e
	}
	sig, e := c.Vec16()
	if e != nil {
		return e
	}
	if e = c.End(); e != nil {
		return e
	}
	var algorithm x509.SignatureAlgorithm
	switch scheme {
	case 0x0403:
		algorithm = x509.ECDSAWithSHA256
	case 0x0503:
		algorithm = x509.ECDSAWithSHA384
	case 0x0804, 0x0809:
		algorithm = x509.SHA256WithRSAPSS
	case 0x0805, 0x080a:
		algorithm = x509.SHA384WithRSAPSS
	case 0x0806, 0x080b:
		algorithm = x509.SHA512WithRSAPSS
	case 0x0807:
		algorithm = x509.PureEd25519
	default:
		return fmt.Errorf("unsupported certificate signature scheme 0x%04x", scheme)
	}
	msg := bytes.Repeat([]byte{0x20}, 64)
	msg = append(msg, []byte("TLS 1.3, server CertificateVerify")...)
	msg = append(msg, 0)
	msg = append(msg, transcriptHash...)
	return cert.CheckSignature(algorithm, msg, sig)
}

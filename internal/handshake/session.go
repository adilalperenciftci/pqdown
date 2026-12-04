package handshake

import (
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/wire"
)

type Session struct {
	Ticket      []byte
	PSK         []byte
	CipherSuite uint16
	AgeAdd      uint32
	Lifetime    uint32
	Received    time.Time
	ServerName  string
}

func (s *Session) valid(name string) error {
	if s == nil {
		return errors.New("missing session")
	}
	if s.ServerName != name {
		return errors.New("session belongs to another server name")
	}
	if s.Lifetime == 0 || s.Lifetime > 604800 {
		return errors.New("invalid ticket lifetime")
	}
	if time.Since(s.Received) > time.Duration(s.Lifetime)*time.Second {
		return errors.New("session ticket expired")
	}
	if len(s.Ticket) == 0 || len(s.PSK) == 0 {
		return errors.New("empty session ticket or PSK")
	}
	return nil
}

func pskExtension(session *Session, s suite) ([]byte, error) {
	identity, err := wire.Vec16(nil, session.Ticket)
	if err != nil {
		return nil, err
	}
	age := uint32(time.Since(session.Received)/time.Millisecond) + session.AgeAdd
	identity = wire.Put32(identity, age)
	identities, err := wire.Vec16(nil, identity)
	if err != nil {
		return nil, err
	}
	binder := append([]byte{byte(s.hash().Size())}, make([]byte, s.hash().Size())...)
	binders, err := wire.Vec16(nil, binder)
	if err != nil {
		return nil, err
	}
	return append(identities, binders...), nil
}

func bindHello(session *Session, hello []byte, prefix []byte) ([]byte, error) {
	s, err := selectSuite(session.CipherSuite)
	if err != nil {
		return nil, err
	}
	raw, err := wire.MarshalHandshake(1, hello)
	if err != nil {
		return nil, err
	}
	trunc := 2 + 1 + s.hash().Size()
	if len(raw) < trunc {
		return nil, errors.New("short PSK ClientHello")
	}
	early, err := extract(s, nil, session.PSK)
	if err != nil {
		return nil, err
	}
	binderKey, err := deriveSecret(s, early, "res binder", nil)
	if err != nil {
		return nil, err
	}
	partial := make([]byte, 0, len(prefix)+len(raw)-trunc)
	partial = append(partial, prefix...)
	partial = append(partial, raw[:len(raw)-trunc]...)
	binder, err := finishedMAC(s, binderKey, partial)
	if err != nil {
		return nil, err
	}
	copy(raw[len(raw)-len(binder):], binder)
	return raw[4:], nil
}

func parseTicket(body []byte, s suite, resumptionSecret []byte, serverName string) (*Session, error) {
	c := wire.NewCursor(body)
	lifetime, err := c.U32()
	if err != nil {
		return nil, err
	}
	ageAdd, err := c.U32()
	if err != nil {
		return nil, err
	}
	nonce, err := c.Vec8()
	if err != nil {
		return nil, err
	}
	ticket, err := c.Vec16()
	if err != nil {
		return nil, err
	}
	if _, err = c.Vec16(); err != nil {
		return nil, err
	}
	if err = c.End(); err != nil {
		return nil, err
	}
	if lifetime == 0 || lifetime > 604800 || len(ticket) == 0 {
		return nil, fmt.Errorf("invalid session ticket lifetime or identity")
	}
	psk, err := expandLabel(s, resumptionSecret, "resumption", nonce, s.hash().Size())
	if err != nil {
		return nil, err
	}
	return &Session{Ticket: append([]byte(nil), ticket...), PSK: psk, CipherSuite: s.id, AgeAdd: ageAdd, Lifetime: lifetime, Received: time.Now(), ServerName: serverName}, nil
}

func (c *client) collectTicket(cfg Config, s suite, serverAppSecret, resumptionSecret []byte) (*Session, error) {
	var err error
	c.readCipher, err = newTrafficCipher(s, serverAppSecret)
	if err != nil {
		return nil, err
	}
	wait := cfg.TicketWait
	if wait == 0 {
		wait = 500 * time.Millisecond
	}
	if err = c.conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		if errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) {
			return nil, nil
		}
		return nil, err
	}
	typ, body, _, err := c.nextHandshake()
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return nil, nil
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) {
			return nil, nil
		}
		return nil, err
	}
	if typ != 4 {
		return nil, fmt.Errorf("unexpected post-handshake message %d", typ)
	}
	return parseTicket(body, s, resumptionSecret, cfg.ServerName)
}

package intercept

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/adilalperenciftci/pqdown/internal/groups"
	"github.com/adilalperenciftci/pqdown/internal/wire"
)

func StripPQClientHello(raw []byte) ([]byte, error) {
	typ, body, rest, err := wire.SplitHandshake(raw)
	if err != nil {
		return nil, err
	}
	if typ != 1 || len(rest) != 0 {
		return nil, errors.New("expected one ClientHello")
	}
	h, err := wire.ParseClientHello(body)
	if err != nil {
		return nil, err
	}
	for i, x := range h.Extensions {
		switch x.Type {
		case 10:
			c := wire.NewCursor(x.Data)
			list, e := c.Vec16()
			if e != nil {
				return nil, e
			}
			if e = c.End(); e != nil {
				return nil, e
			}
			if len(list)%2 != 0 {
				return nil, errors.New("invalid supported_groups")
			}
			var kept []byte
			for j := 0; j < len(list); j += 2 {
				id := binary.BigEndian.Uint16(list[j:])
				if !groups.IsPQ(id) {
					kept = wire.Put16(kept, id)
				}
			}
			h.Extensions[i].Data, err = wire.Vec16(nil, kept)
			if err != nil {
				return nil, err
			}
		case 51:
			c := wire.NewCursor(x.Data)
			list, e := c.Vec16()
			if e != nil {
				return nil, e
			}
			if e = c.End(); e != nil {
				return nil, e
			}
			entries := wire.NewCursor(list)
			var kept []byte
			for entries.Remaining() > 0 {
				id, e := entries.U16()
				if e != nil {
					return nil, e
				}
				key, e := entries.Vec16()
				if e != nil {
					return nil, e
				}
				if !groups.IsPQ(id) {
					kept = wire.Put16(kept, id)
					kept, e = wire.Vec16(kept, key)
					if e != nil {
						return nil, e
					}
				}
			}
			h.Extensions[i].Data, err = wire.Vec16(nil, kept)
			if err != nil {
				return nil, err
			}
		}
	}
	updated, err := wire.MarshalClientHello(h)
	if err != nil {
		return nil, err
	}
	return wire.MarshalHandshake(1, updated)
}

type Trace struct {
	Original       []byte
	Edited         []byte
	ServerFirst    []byte
	ForwardedFirst []byte
	ClientSecond   []byte
	Second         []byte
	ServerSelected uint16
	ServerAlert    []byte
	Error          string
}

type Relay struct {
	Address  string
	Done     <-chan Trace
	listener net.Listener
}

func (r *Relay) Close() error { return r.listener.Close() }

func Start(target string, mutate func([]byte) ([]byte, error)) (*Relay, error) {
	return StartWithServerMutation(target, mutate, nil)
}

func StartWithServerMutation(target string, mutateClient, mutateServer func([]byte) ([]byte, error)) (*Relay, error) {
	if _, _, err := net.SplitHostPort(target); err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		return nil, err
	}
	done := make(chan Trace, 1)
	r := &Relay{Address: listener.Addr().String(), Done: done, listener: listener}
	go func() {
		defer close(done)
		defer listener.Close()
		conn, e := listener.Accept()
		if e != nil {
			done <- Trace{Error: e.Error()}
			return
		}
		defer conn.Close()
		done <- relayOnce(conn, target, mutateClient, mutateServer)
	}()
	return r, nil
}

func relayOnce(client net.Conn, target string, mutateClient, mutateServer func([]byte) ([]byte, error)) Trace {
	var t Trace
	server, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		t.Error = err.Error()
		return t
	}
	defer server.Close()
	_ = client.SetDeadline(time.Now().Add(8 * time.Second))
	_ = server.SetDeadline(time.Now().Add(8 * time.Second))
	first, err := wire.ReadRecord(client)
	if err != nil {
		t.Error = err.Error()
		return t
	}
	if first.Type != 22 {
		t.Error = "first client record is not a handshake"
		return t
	}
	t.Original = append([]byte(nil), first.Payload...)
	if mutateClient == nil {
		t.Edited = append([]byte(nil), t.Original...)
	} else {
		t.Edited, err = mutateClient(t.Original)
		if err != nil {
			t.Error = err.Error()
			return t
		}
	}
	if err = wire.WriteRecord(server, 22, t.Edited); err != nil {
		t.Error = err.Error()
		return t
	}
	for {
		rec, e := wire.ReadRecord(server)
		if e != nil {
			t.Error = e.Error()
			return t
		}
		if rec.Type == 22 {
			t.ServerFirst = append([]byte(nil), rec.Payload...)
			typ, body, _, e := wire.SplitHandshake(rec.Payload)
			if e == nil && typ == 2 {
				if sh, e := wire.ParseServerHello(body); e == nil {
					if share, ok := wire.FindExtension(sh.Extensions, 51); ok && len(share) >= 2 {
						t.ServerSelected = binary.BigEndian.Uint16(share[:2])
					}
				}
			}
			if mutateServer != nil {
				rec.Payload, e = mutateServer(rec.Payload)
				if e != nil {
					t.Error = e.Error()
					return t
				}
			}
			t.ForwardedFirst = append([]byte(nil), rec.Payload...)
		}
		if e = wire.WriteRecord(client, rec.Type, rec.Payload); e != nil {
			t.Error = e.Error()
			return t
		}
		if rec.Type == 21 {
			t.ServerAlert = append([]byte(nil), rec.Payload...)
			return t
		}
		if rec.Type == 22 {
			break
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = io.Copy(server, client); _ = server.Close() }()
	go func() { defer wg.Done(); _, _ = io.Copy(client, server); _ = client.Close() }()
	wg.Wait()
	return t
}

func RewriteServerGroup(raw []byte, group uint16) ([]byte, error) {
	typ, body, rest, err := wire.SplitHandshake(raw)
	if err != nil {
		return nil, err
	}
	if typ != 2 || len(rest) != 0 {
		return nil, errors.New("expected one ServerHello")
	}
	h, err := wire.ParseServerHello(body)
	if err != nil {
		return nil, err
	}
	found := false
	for i := range h.Extensions {
		if h.Extensions[i].Type == 51 {
			if len(h.Extensions[i].Data) < 2 {
				return nil, errors.New("short server key share")
			}
			h.Extensions[i].Data = append([]byte(nil), h.Extensions[i].Data...)
			binary.BigEndian.PutUint16(h.Extensions[i].Data[:2], group)
			found = true
		}
	}
	if !found {
		return nil, errors.New("missing server key share")
	}
	b, err := wire.MarshalServerHello(h)
	if err != nil {
		return nil, err
	}
	return wire.MarshalHandshake(2, b)
}

func (t Trace) Summary() string {
	if t.Error != "" {
		return t.Error
	}
	if len(t.ServerAlert) > 0 {
		return fmt.Sprintf("server alert %x", t.ServerAlert)
	}
	return groups.Name(t.ServerSelected)
}

var hrrRandom = [32]byte{0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c}

func StartHRRScript(target, mode string, firstGroup, secondGroup uint16) (*Relay, error) {
	if _, _, err := net.SplitHostPort(target); err != nil {
		return nil, err
	}
	if mode != "forged-classical" && mode != "existing-share" && mode != "replay" && mode != "second" {
		return nil, errors.New("unknown HRR script")
	}
	listener, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		return nil, err
	}
	done := make(chan Trace, 1)
	r := &Relay{Address: listener.Addr().String(), Done: done, listener: listener}
	go func() {
		defer close(done)
		defer listener.Close()
		conn, e := listener.Accept()
		if e != nil {
			done <- Trace{Error: e.Error()}
			return
		}
		defer conn.Close()
		done <- runHRRScript(conn, target, mode, firstGroup, secondGroup)
	}()
	return r, nil
}

func makeHRR(clientHello []byte, group uint16) ([]byte, error) {
	typ, body, rest, err := wire.SplitHandshake(clientHello)
	if err != nil {
		return nil, err
	}
	if typ != 1 || len(rest) != 0 {
		return nil, errors.New("expected one ClientHello")
	}
	h, err := wire.ParseClientHello(body)
	if err != nil {
		return nil, err
	}
	if len(h.CipherSuites) == 0 {
		return nil, errors.New("no cipher suites")
	}
	sh := wire.ServerHello{LegacyVersion: 0x0303, Random: hrrRandom, SessionID: h.SessionID, CipherSuite: 0x1301, Extensions: []wire.Extension{{Type: 43, Data: []byte{3, 4}}, {Type: 51, Data: wire.Put16(nil, group)}}}
	b, err := wire.MarshalServerHello(sh)
	if err != nil {
		return nil, err
	}
	return wire.MarshalHandshake(2, b)
}

func runHRRScript(client net.Conn, target, mode string, firstGroup, secondGroup uint16) Trace {
	var t Trace
	_ = client.SetDeadline(time.Now().Add(8 * time.Second))
	first, err := wire.ReadRecord(client)
	if err != nil {
		t.Error = err.Error()
		return t
	}
	if first.Type != 22 {
		t.Error = "first client record is not a handshake"
		return t
	}
	t.Original = append([]byte(nil), first.Payload...)
	hrr, err := makeHRR(first.Payload, firstGroup)
	if err != nil {
		t.Error = err.Error()
		return t
	}
	t.ServerFirst = hrr
	if err = wire.WriteRecord(client, 22, hrr); err != nil {
		t.Error = err.Error()
		return t
	}
	if mode == "existing-share" {
		return t
	}
	second, err := wire.ReadRecord(client)
	if err != nil {
		t.Error = err.Error()
		return t
	}
	if second.Type != 22 {
		t.Error = fmt.Sprintf("expected second ClientHello; got record %d", second.Type)
		return t
	}
	t.ClientSecond = append([]byte(nil), second.Payload...)
	if mode == "replay" || mode == "second" {
		if mode == "replay" {
			t.Second = hrr
		} else {
			t.Second, err = makeHRR(first.Payload, secondGroup)
			if err != nil {
				t.Error = err.Error()
				return t
			}
		}
		if err = wire.WriteRecord(client, 22, t.Second); err != nil {
			t.Error = err.Error()
		}
		return t
	}
	t.Edited, err = StripPQClientHello(second.Payload)
	if err != nil {
		t.Error = err.Error()
		return t
	}
	server, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		t.Error = err.Error()
		return t
	}
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(8 * time.Second))
	if err = wire.WriteRecord(server, 22, t.Edited); err != nil {
		t.Error = err.Error()
		return t
	}
	for {
		rec, e := wire.ReadRecord(server)
		if e != nil {
			t.Error = e.Error()
			return t
		}
		if rec.Type == 22 {
			t.ForwardedFirst = append([]byte(nil), rec.Payload...)
			typ, body, _, e := wire.SplitHandshake(rec.Payload)
			if e == nil && typ == 2 {
				if sh, e := wire.ParseServerHello(body); e == nil {
					if share, ok := wire.FindExtension(sh.Extensions, 51); ok && len(share) >= 2 {
						t.ServerSelected = binary.BigEndian.Uint16(share[:2])
					}
				}
			}
		}
		if e = wire.WriteRecord(client, rec.Type, rec.Payload); e != nil {
			t.Error = e.Error()
			return t
		}
		if rec.Type == 21 {
			t.ServerAlert = append([]byte(nil), rec.Payload...)
			return t
		}
		if rec.Type == 22 {
			break
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = io.Copy(server, client); _ = server.Close() }()
	go func() { defer wg.Done(); _, _ = io.Copy(client, server); _ = client.Close() }()
	wg.Wait()
	return t
}
